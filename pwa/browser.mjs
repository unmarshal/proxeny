import {
  canonical, decodePhrase, derive, directoryIdentity, generatePhrase, hex, isHex, randomBytes, unhex, utf8ToBytes, validPublicKey,
} from '../sdk/crypto.mjs';
import { authPubkeyQrSvg } from '../sdk/qr.mjs';
import {
  api, ApiError, adminClient, claimAdminGrant, extractAdminGrantCode, claimInvite, extractInviteCode,
  parseRedemptionCode, RedemptionCodeKind, checkMembershipConditional, enrollMember,
  getDirectoryStatusConditional, getManifestConditional, issueMember, lookupMember,
} from '../sdk/member.mjs';
import { communityClient, decryptPadded, encryptPadded } from '../sdk/community.mjs';
import { PostingPolicy, verifying, verifyRosterPinTransition } from '../sdk/history.mjs';
import { rollHandle } from '../sdk/persona.mjs';
import { byId, message, node, renderGuideBlocks } from '../sdk/ui.mjs';
import { openPins, readPin, savePin } from './pins.mjs';
import { canGenerateNewPhrase, OnboardingMode } from '../sdk/config.mjs';
import { parseAnyCommunityConfig } from '../sdk/v2/config.mjs';
import {
  bootV2BrowserRuntime,
  classifyCommunityConfigResponse,
  ConfigLoadOutcome,
  createCrossTabAlarmBus,
  evaluateOriginProtocolStickiness,
  formatV2PostureStatus,
  inspectPersistedV2Origin,
  OriginBootDecision,
  persistOriginDowngradeAlarm,
  resolveV2FeatureGate,
  V2_ORIGIN_BOUND_MARKER_KEY,
  V2_STORAGE_FLAG_KEY,
} from './v2/runtime.mjs';
import { createIndexedDbV2Store } from './v2/storage.mjs';
import {
  emptyCommunityCopy, hasMemberGuideContent, motdDismissalKey, parseFrontDoor, parseGuideBlocks,
} from '../sdk/guide.mjs';
import { communityUi, TermHold } from './community-ui.mjs';
import { classifyCheckFailure, describeCheckFailure, StatusTone } from './check-failure.mjs';
import {
  classifyPasskeyFailure, detectInAppBrowser, InAppBrowserKind, inAppBrowserLabel, nextStepAfterQuickUnlock,
  onboardingProgress, OnboardingStep, recoveryKeyFilename,
} from './onboarding.mjs';
import {
  createLocalPasskeyWrap, isIosNonStandalone, parsePasskeyWrap, passkeyApiAvailable, unlockLocalPasskeyWrap,
} from './passkey.mjs';

let config;
let pendingInvite;
let pendingAdminGrant;
let memberRole = 'member';
let inviteNotice;
let pins;
let entropy;
let confirmation;
let busy = false;
let communityBusy = false;
let passkeyPromptGen = 0;
let passkeyPromptActive = false;
let passkeyPromptAbort;
let activatingRetryTimer;
let refreshTask;
let refreshTimer;
let pendingRefresh;
let refreshDelay = 10_000;
let redeemedEpoch = null;
let storageKey;
let passkeyStorageKey;
let sessionKey;
let frontDoorStorageKey;
let onboardingModeStorageKey;
let statusEtag;
let frontDoor = emptyCommunityCopy().front_door;
let directoryOnboardingMode = null;
let inPersonRegistration = false;
let knownCopyVersion = 0;
let memberGuide = null;
let currentMotd = '';

const effectiveOnboardingMode = () => directoryOnboardingMode ?? config?.onboardingMode ?? OnboardingMode.Manual;
let community;
let communityEpoch;
let manifestCache;
let lastVerifiedAt;
const snapshotCache = new Map();
let zkPrewarmed = false;
const LandingState = Object.freeze({
  Pending: 'pending',
  Settled: 'settled',
});
let landingState = LandingState.Settled;
let keepOnDevice = false;
const boardKeys = new Map();
let handleSalt;
let wizardStep = OnboardingStep.Inactive;
let wizardEntropy;
let wizardPhrase = '';
let wizardClient;
let wizardEpoch;
let wizardPersona;
let wizardTakenHandles = new Set();
let wizardRerollAttempt = 0;
let wizardInviteLinkCode;
let currentPostingPolicy = PostingPolicy.HandleRequired;
const wizardActive = () => wizardStep !== OnboardingStep.Inactive;
const locked = () => !entropy;
function browserEnv() {
  return {
    userAgent: navigator.userAgent,
    maxTouchPoints: navigator.maxTouchPoints,
    standalone: Boolean(navigator.standalone),
    matchStandalone: Boolean(window.matchMedia?.('(display-mode: standalone)')?.matches),
  };
}
const restoreButton = byId('restore').querySelector('button[type=submit]');
function badge(text, tone = StatusTone.Standing) {
  const el = byId('badge');
  el.textContent = text;
  el.classList.toggle('warn', tone === StatusTone.Alarm);
  el.classList.toggle('neutral', tone === StatusTone.Neutral);
}
const THEME_COLORS = { dark: '#0b0c0e', light: '#f7f6f4' };
function resolveEffectiveTheme(attribute, prefersLight) {
  if (attribute === 'dark' || attribute === 'light') return attribute;
  return prefersLight ? 'light' : 'dark';
}
function syncThemeChrome(prefersLight) {
  const effective = resolveEffectiveTheme(document.documentElement.dataset.theme, prefersLight);
  const toggle = byId('theme-toggle');
  if (toggle) toggle.textContent = effective === 'dark' ? 'Light' : 'Dark';
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) {
    const ground = getComputedStyle(document.documentElement).getPropertyValue('--ground').trim();
    meta.setAttribute('content', ground || THEME_COLORS[effective]);
  }
}

function renderFrontDoor() {
  const heading = byId('auth-heading');
  if (heading) heading.textContent = frontDoor.welcome_heading || 'Unlock your membership';
  const blocks = parseGuideBlocks(frontDoor.welcome_body);
  for (const id of ['auth-welcome-body', 'onboarding-welcome-body']) {
    const container = byId(id);
    if (!container) continue;
    renderGuideBlocks(container, blocks);
    container.hidden = blocks.length === 0;
  }
  syncOnboardingControls();
}

function applyFrontDoor(nextFrontDoor) {
  frontDoor = parseFrontDoor(nextFrontDoor ?? {});
  renderFrontDoor();
}

function renderMemberGuide() {
  const show = !locked() && !wizardActive() && hasMemberGuideContent(memberGuide);
  const title = memberGuide?.title || 'About';
  const openBtn = byId('open-guide-btn');
  if (openBtn) {
    openBtn.textContent = title;
    openBtn.hidden = !show;
  }
  const card = byId('membership-guide-card');
  if (card) card.hidden = !show;
  if (byId('membership-guide-title')) byId('membership-guide-title').textContent = title;
  if (byId('member-guide-dialog-title')) byId('member-guide-dialog-title').textContent = title;
  const blocks = show ? parseGuideBlocks(memberGuide.body) : [];
  renderGuideBlocks(byId('membership-guide-body'), blocks);
  renderGuideBlocks(byId('member-guide-dialog-body'), blocks);
  if (!show && byId('member-guide-dialog')?.open) {
    byId('member-guide-dialog').close();
  }
}

function renderMotd() {
  const banner = byId('board-motd');
  const body = byId('board-motd-body');
  if (!banner || !body) return;
  if (locked() || wizardActive() || !currentMotd || !config) {
    banner.hidden = true;
    body.textContent = '';
    return;
  }
  let dismissed = false;
  try {
    dismissed = localStorage.getItem(motdDismissalKey(config.deploymentId, currentMotd)) === '1';
  } catch { /* Ignore unavailable localStorage. */ }
  if (dismissed) {
    banner.hidden = true;
    return;
  }
  body.textContent = currentMotd;
  banner.hidden = false;
}

function applyMemberCopy(copy) {
  if (!copy || typeof copy !== 'object') return;
  if (Number.isInteger(copy.copy_version)) knownCopyVersion = copy.copy_version;
  if (copy.member_guide !== undefined) memberGuide = copy.member_guide;
  if (copy.motd !== undefined) currentMotd = copy.motd;
  renderMemberGuide();
  renderMotd();
}

function persistFrontDoor(nextFrontDoor) {
  const next = parseFrontDoor(nextFrontDoor ?? {});
  try {
    if (next.welcome_heading || next.welcome_body || next.invite_only_note) {
      localStorage.setItem(frontDoorStorageKey, JSON.stringify(next));
    } else {
      localStorage.removeItem(frontDoorStorageKey);
    }
  } catch { /* Ignore unavailable localStorage. */ }
  applyFrontDoor(next);
}

function persistOnboardingMode(mode) {
  const valid = [OnboardingMode.InviteOnly, OnboardingMode.Manual].includes(mode) ? mode : null;
  directoryOnboardingMode = valid;
  if (onboardingModeStorageKey) {
    try {
      if (valid) localStorage.setItem(onboardingModeStorageKey, valid);
      else localStorage.removeItem(onboardingModeStorageKey);
    } catch { /* Ignore unavailable localStorage. */ }
  }
  syncOnboardingControls();
}

async function refreshFrontDoor() {
  if (!config) return;
  try {
    const result = await getDirectoryStatusConditional(config, fetch, statusEtag);
    statusEtag = result.etag;
    if (result.notModified) return;
    if (result.data?.onboarding_mode !== undefined) {
      persistOnboardingMode(result.data.onboarding_mode);
    } else {
      persistOnboardingMode(null);
    }
    persistFrontDoor(result.data?.front_door ?? {});
  } catch {
    // Out-of-contact Directory must not block unlock; cached front-door copy remains visible.
  }
}

function wireInfoDialog(dialogId, openerIds, closeId) {
  const dialog = byId(dialogId);
  if (!dialog) return;
  for (const openerId of openerIds) {
    byId(openerId)?.addEventListener('click', () => {
      if (typeof dialog.showModal === 'function') dialog.showModal();
      else dialog.setAttribute('open', '');
    });
  }
  byId(closeId)?.addEventListener('click', () => dialog.close?.());
  dialog.addEventListener('click', event => {
    if (event.target === dialog) dialog.close?.();
  });
}
function storedWrap() {
  return localStorage.getItem(storageKey);
}
function storedPasskeyWrap() {
  if (!passkeyStorageKey) return null;
  try {
    const raw = localStorage.getItem(passkeyStorageKey);
    return raw ? parsePasskeyWrap(JSON.parse(raw)) : null;
  } catch {
    return null;
  }
}
function passwordUnlockEnabled() {
  return !Array.isArray(config?.unlockMethods) || config.unlockMethods.includes('password');
}
function passkeyUnlockEnabled() {
  return Array.isArray(config?.unlockMethods) && config.unlockMethods.includes('passkey') && passkeyApiAvailable();
}
function requestPersistentStorage() {
  try { void navigator.storage?.persist?.().catch(() => {}); }
  catch { /* Persistent storage hints are optional. */ }
}
function renderPasskeyControls() {
  const section = byId('passkey-section');
  if (!section) return;
  const enabled = passkeyUnlockEnabled();
  section.hidden = !enabled;
  if (!enabled) return;
  const saved = Boolean(storedPasskeyWrap());
  const statusBadge = byId('passkey-status');
  statusBadge.textContent = saved ? 'Passkey saved' : 'Not configured';
  statusBadge.classList.toggle('neutral', !saved);
  byId('save-passkey').textContent = saved ? 'Replace passkey' : 'Save with Face ID / passkey';
  byId('remove-passkey').hidden = !saved;
}
function showUnlock() {
  if (!passwordUnlockEnabled()) {
    byId('unlock').hidden = true;
  } else {
    try { byId('unlock').hidden = !storedWrap(); }
    catch { byId('unlock').hidden = true; }
  }
  const passkeyBox = byId('unlock-passkey');
  if (passkeyBox) {
    passkeyBox.hidden = !(passkeyUnlockEnabled() && storedPasskeyWrap());
  }
}
function resetPhraseForm() {
  byId('phrase').value = '';
  byId('backup').hidden = true;
  byId('words').replaceChildren();
  byId('restore').hidden = false;
  byId('unlock').hidden = true;
  const passkeyBox = byId('unlock-passkey');
  if (passkeyBox) passkeyBox.hidden = true;
  restoreButton.textContent = 'Restore phrase';
}
function parseTabSession(raw, expectedManifest) {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object') return null;
    if (parsed.manifest !== expectedManifest) return null;
    if (!isHex(parsed.entropy, 16) || typeof parsed.saved !== 'boolean') return null;
    return {
      entropy: unhex(parsed.entropy, 16),
      persistence: parsed.saved ? 'saved' : 'ephemeral',
    };
  } catch {
    return null;
  }
}
function saveTabSession(material, persistence) {
  try {
    sessionStorage.setItem(sessionKey, JSON.stringify({
      manifest: config.manifestFingerprint,
      entropy: hex(material),
      saved: persistence === 'saved',
    }));
  } catch { /* Restricted storage falls back to in-memory unlock only. */ }
}
function clearTabSession() {
  try {
    sessionStorage.removeItem(sessionKey);
  } catch { /* Ignore unavailable sessionStorage. */ }
}
function renderAuthKeyQr(authPubkey) {
  const host = byId('auth-key-qr');
  if (!host) return;
  if (!validPublicKey(authPubkey)) {
    host.replaceChildren();
    host.hidden = true;
    return;
  }
  host.innerHTML = authPubkeyQrSvg(authPubkey);
  host.hidden = false;
}

function setupMemberEntropy(material, persistence) {
  entropy = material;
  keepOnDevice = persistence === 'saved';
  saveTabSession(material, persistence);
  inviteNotice = undefined;
  const { seed, auth_pubkey } = directoryIdentity(entropy, config.deploymentId);
  seed.fill(0);
  byId('auth-key').value = auth_pubkey;
  renderAuthKeyQr(auth_pubkey);
  const showManual = !pendingInvite && (effectiveOnboardingMode() !== OnboardingMode.InviteOnly || inPersonRegistration);
  byId('manual-onboarding').hidden = !showManual;
  const toggleBox = byId('in-person-key-toggle');
  if (toggleBox) toggleBox.hidden = Boolean(pendingInvite) || showManual;
  renderPasskeyControls();
  return auth_pubkey;
}
function activate(material, { persistence = 'ephemeral', tab = 'auto' } = {}) {
  const auth_pubkey = setupMemberEntropy(material, persistence);
  resetPhraseForm();
  const wizard = byId('onboarding-wizard');
  if (wizard) wizard.hidden = true;
  byId('auth-screen').hidden = true;
  byId('identity').hidden = false;
  byId('renew').disabled = false;
  let initialTab;
  if (tab === 'restore') {
    landingState = LandingState.Settled;
    initialTab = 'restore';
  } else if (pendingInvite || tab === 'membership') {
    landingState = LandingState.Settled;
    initialTab = 'membership';
  } else {
    landingState = LandingState.Pending;
    initialTab = 'board';
  }
  community.unlock(auth_pubkey, initialTab);
  badge('Checking membership…', StatusTone.Neutral);
  void refresh('background');
}
function clearWizardSecrets() {
  wizardEntropy?.fill(0);
  wizardEntropy = undefined;
  wizardPhrase = '';
  byId('onboarding-words')?.replaceChildren();
}

function clearActivatingRetry() {
  clearTimeout(activatingRetryTimer);
  activatingRetryTimer = undefined;
  const retryBtn = byId('onboarding-retry-activate');
  if (retryBtn) {
    retryBtn.hidden = true;
    retryBtn.disabled = false;
    retryBtn.textContent = 'Check status now';
  }
}

function cancelActivePasskeyPrompt() {
  passkeyPromptGen += 1;
  passkeyPromptActive = false;
  passkeyPromptAbort?.();
  passkeyPromptAbort = undefined;
  const enableBtn = byId('onboarding-enable-passkey');
  if (enableBtn) {
    enableBtn.disabled = false;
    enableBtn.textContent = 'Enable Face ID / Touch ID';
  }
  const saveBtn = byId('save-passkey');
  if (saveBtn) saveBtn.disabled = false;
}

function showWizardError(text) {
  const box = byId('onboarding-error');
  if (!box) return;
  byId('onboarding-error-text').textContent = text;
  box.hidden = false;
}

function clearWizardError() {
  const box = byId('onboarding-error');
  if (!box) return;
  byId('onboarding-error-text').textContent = '';
  box.hidden = true;
}

function renderOnboardingWizard() {
  const wizard = byId('onboarding-wizard');
  if (!wizard) return;
  const active = wizardActive();
  wizard.hidden = !active;
  if (!active) {
    if (locked()) byId('auth-screen').hidden = false;
    return;
  }
  byId('auth-screen').hidden = true;
  const progress = onboardingProgress(wizardStep);
  byId('onboarding-step-label').textContent = progress.label;
  const segments = byId('onboarding-progress').querySelectorAll('.onboarding-meter span');
  segments.forEach((segment, index) => {
    const position = index + 1;
    segment.classList.toggle('is-done', position < progress.index);
    segment.classList.toggle('is-current', position === progress.index);
  });

  const inAppKind = wizardInviteLinkCode ? detectInAppBrowser(browserEnv()) : InAppBrowserKind.None;
  const webviewBanner = byId('onboarding-webview-banner');
  if (inAppKind !== InAppBrowserKind.None && wizardStep === OnboardingStep.Welcome) {
    byId('onboarding-webview-text').textContent = 'Opened inside ' + inAppBrowserLabel(inAppKind)
      + '. For Face ID unlock and saved login, open this link in Safari, or copy it below.';
    webviewBanner.hidden = false;
  } else {
    webviewBanner.hidden = true;
  }

  byId('onboarding-step-welcome').hidden = wizardStep !== OnboardingStep.Welcome;
  byId('onboarding-step-backup').hidden = wizardStep !== OnboardingStep.Backup;
  byId('onboarding-step-unlock').hidden = wizardStep !== OnboardingStep.QuickUnlock;
  byId('onboarding-step-activating').hidden = wizardStep !== OnboardingStep.Activating;
  byId('onboarding-step-handle').hidden = wizardStep !== OnboardingStep.Handle;

  byId('onboarding-enable-passkey').hidden = !passkeyUnlockEnabled();
  byId('onboarding-passphrase-details').hidden = !passwordUnlockEnabled();
  byId('onboarding-skip-handle').hidden = currentPostingPolicy !== PostingPolicy.AllowAnonymous;
}

function startOnboardingWizard() {
  if (!byId('onboarding-wizard') || !config) return;
  clearWizardSecrets();
  clearWizardError();
  wizardClient = undefined;
  wizardEpoch = undefined;
  wizardPersona = undefined;
  wizardTakenHandles = new Set();
  wizardRerollAttempt = 0;
  wizardInviteLinkCode = pendingInvite;
  byId('onboarding-community-name').textContent = config.communityName
    ? 'Join ' + config.communityName
    : "You're invited";
  const tagline = byId('onboarding-tagline');
  tagline.textContent = config.tagline ?? '';
  tagline.hidden = !config.tagline;
  byId('onboarding-copy-code').hidden = !isIosNonStandalone(browserEnv());
  wizardStep = OnboardingStep.Welcome;
  message('');
  renderOnboardingWizard();
}

function exitOnboardingWizardToSignIn() {
  cancelActivePasskeyPrompt();
  clearActivatingRetry();
  wizardStep = OnboardingStep.Inactive;
  clearWizardSecrets();
  wizardClient = undefined;
  wizardEpoch = undefined;
  wizardPersona = undefined;
  wizardTakenHandles = new Set();
  wizardRerollAttempt = 0;
  wizardInviteLinkCode = undefined;
  clearWizardError();
  renderOnboardingWizard();
  showUnlock();
  syncOnboardingControls();
}

function enterBackupStep() {
  clearWizardSecrets();
  clearWizardError();
  const phrase = generatePhrase();
  wizardPhrase = phrase;
  wizardEntropy = decodePhrase(phrase);
  byId('onboarding-words').replaceChildren(...phrase.split(' ').map(word => node('li', word)));
  byId('onboarding-copy-phrase').textContent = 'Copy recovery phrase';
  byId('onboarding-share-phrase').hidden = typeof navigator.share !== 'function';
  byId('onboarding-saved-check').checked = false;
  byId('onboarding-backup-continue').disabled = true;
  wizardStep = OnboardingStep.Backup;
  renderOnboardingWizard();
}

function startWizardActivation() {
  if (!wizardEntropy || busy) return;
  const material = wizardEntropy;
  wizardEntropy = undefined;
  wizardPhrase = '';
  byId('onboarding-words').replaceChildren();
  setupMemberEntropy(material, 'ephemeral');
  byId('onboarding-passkey-error').hidden = true;
  byId('onboarding-passkey-error').textContent = '';
  byId('onboarding-passphrase').value = '';
  byId('onboarding-passphrase-details').open = !passkeyUnlockEnabled();
  clearWizardError();
  wizardStep = OnboardingStep.QuickUnlock;
  renderOnboardingWizard();
  badge('Accepting invitation…', StatusTone.Neutral);
  void refresh('background');
}

async function enterHandleStep() {
  if (locked() || !wizardClient) return;
  clearActivatingRetry();
  wizardStep = OnboardingStep.Handle;
  byId('onboarding-handle-error').hidden = true;
  byId('onboarding-handle-error').textContent = '';
  byId('onboarding-claim-handle').disabled = true;
  byId('onboarding-reroll-handle').disabled = true;
  renderOnboardingWizard();
  try {
    const personas = await wizardClient.personas();
    const mine = await wizardClient.myPersona(personas);
    if (wizardStep !== OnboardingStep.Handle || !wizardClient) return;
    if (mine.status === 'active' && mine.active_in_epoch) {
      finishOnboardingWizard();
      return;
    }
    if (mine.status === 'active' && !mine.active_in_epoch) {
      try { await wizardClient.activatePersona(mine); }
      catch { /* Fall through cleanly if already active or let Boards handle it. */ }
      finishOnboardingWizard();
      return;
    }
    wizardPersona = mine;
    wizardTakenHandles = new Set(personas.map(item => item.handle));
    wizardRerollAttempt = 0;
    byId('onboarding-handle-input').value = mine.handle;
    byId('onboarding-claim-handle').disabled = false;
    byId('onboarding-reroll-handle').disabled = false;
    renderOnboardingWizard();
  } catch (error) {
    byId('onboarding-handle-error').textContent = error.message || 'Could not load available handles.';
    byId('onboarding-handle-error').hidden = false;
    byId('onboarding-claim-handle').disabled = false;
    byId('onboarding-reroll-handle').disabled = false;
  }
}

function advanceAfterQuickUnlock() {
  const next = nextStepAfterQuickUnlock({
    sealed: Boolean(wizardClient),
    hasActiveHandle: Boolean(wizardPersona?.status === 'active' && wizardPersona.active_in_epoch),
  });
  switch (next) {
    case OnboardingStep.Inactive:
      finishOnboardingWizard();
      return;
    case OnboardingStep.Handle:
      void enterHandleStep();
      return;
    case OnboardingStep.Activating:
      clearActivatingRetry();
      wizardStep = OnboardingStep.Activating;
      renderOnboardingWizard();
      activatingRetryTimer = setTimeout(() => {
        if (wizardStep !== OnboardingStep.Activating) return;
        const retryBtn = byId('onboarding-retry-activate');
        if (retryBtn) retryBtn.hidden = false;
      }, 12_000);
      refreshDelay = 3_000;
      scheduleRefresh();
      void refresh('background');
      return;
    default:
      throw new Error('Unexpected onboarding transition: ' + next);
  }
}

function finishOnboardingWizard(targetTab = 'board') {
  cancelActivePasskeyPrompt();
  clearActivatingRetry();
  const readyClient = wizardClient;
  const readyEpoch = wizardEpoch;
  const authPubkey = byId('auth-key').value;
  wizardStep = OnboardingStep.Inactive;
  clearWizardSecrets();
  wizardClient = undefined;
  wizardEpoch = undefined;
  wizardPersona = undefined;
  wizardTakenHandles = new Set();
  wizardRerollAttempt = 0;
  wizardInviteLinkCode = undefined;
  clearWizardError();
  renderOnboardingWizard();
  byId('identity').hidden = false;
  byId('renew').disabled = false;
  landingState = LandingState.Settled;
  // Always call community.unlock() before community.update() so authPubkey is set.
  community.unlock(authPubkey, targetTab);
  if (readyClient) {
    communityEpoch = readyEpoch;
    community.update(readyClient, readyEpoch);
  }
  renderMemberGuide();
  renderMotd();
  message('');
}

function lock() {
  if (busy || communityBusy || locked()) return;
  cancelActivePasskeyPrompt();
  clearActivatingRetry();
  clearTimeout(refreshTimer);
  refreshTask = undefined;
  pendingRefresh = undefined;
  refreshDelay = 10_000;
  landingState = LandingState.Settled;
  wizardStep = OnboardingStep.Inactive;
  clearWizardSecrets();
  wizardClient = undefined;
  wizardEpoch = undefined;
  wizardPersona = undefined;
  wizardTakenHandles = new Set();
  wizardRerollAttempt = 0;
  wizardInviteLinkCode = undefined;
  clearWizardError();
  renderOnboardingWizard();
  clearTabSession();
  entropy.fill(0);
  entropy = undefined;
  keepOnDevice = false;
  boardKeys.clear();
  handleSalt = undefined;
  communityEpoch = undefined;
  manifestCache = undefined;
  snapshotCache.clear();
  memberRole = 'member';
  knownCopyVersion = 0;
  memberGuide = null;
  currentMotd = '';
  community.lock();
  renderMemberGuide();
  renderMotd();
  if (byId('how-it-works-dialog')?.open) byId('how-it-works-dialog').close();
  redeemedEpoch = null;
  byId('identity').hidden = true;
  byId('auth-key').value = '';
  renderAuthKeyQr('');
  inPersonRegistration = false;
  const inPersonDetails = byId('in-person-register');
  if (inPersonDetails) inPersonDetails.open = false;
  const inPersonToggle = byId('in-person-key-toggle');
  if (inPersonToggle) inPersonToggle.hidden = true;
  byId('pseudonym').textContent = 'Awaiting registration';
  byId('auth-screen').hidden = false;
  byId('history').replaceChildren();
  byId('active-epoch').textContent = '';
  byId('history-empty').textContent = 'Unlock to verify the membership record and your entry on the roll.';
  byId('history-empty').hidden = false;
  byId('pin-note').hidden = true;
  byId('renew').disabled = true;
  byId('save').reset();
  byId('redeem-code-form')?.reset();
  showUnlock();
  syncOnboardingControls();
  badge('Locked', StatusTone.Neutral);
  message('');
}
async function wrappingKey(passphrase, salt, usage) {
  const material = await crypto.subtle.importKey('raw', utf8ToBytes(passphrase), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 600000, hash: 'SHA-256' },
    material, { name: 'AES-GCM', length: 256 }, false, [usage]);
}
const wrapContext = () => canonical(['proxeny-device-wrap-v1', config.deploymentId, config.manifestFingerprint]);

async function cachedBoardKey(epoch, boardKey, material = entropy) {
  const context = ['proxeny-board-cache-v1', config.deploymentId, config.manifestFingerprint, String(epoch)];
  const key = derive(material, context, 32);
  const id = storageKey + ':board:' + byId('auth-key').value + ':' + epoch;
  try {
    if (boardKey) {
      if (!keepOnDevice) return;
      const box = await encryptPadded(key, boardKey, 80, context);
      localStorage.setItem(id, JSON.stringify(box));
      return;
    }
    const saved = localStorage.getItem(id);
    if (saved) {
      const recovered = await decryptPadded(key, JSON.parse(saved), 80, context);
      if (isHex(recovered, 32)) return recovered;
    }
  } catch { /* An unavailable cache can be recovered through issuance. */ }
  finally { key.fill(0); }
}

async function cachedHandleSalt(value, material = entropy) {
  const context = ['proxeny-handle-salt-cache-v1', config.deploymentId, config.manifestFingerprint];
  const key = derive(material, context, 32);
  const id = storageKey + ':handle-salt:' + byId('auth-key').value;
  try {
    if (value !== undefined) {
      if (keepOnDevice) {
        const box = await encryptPadded(key, value, 80, context);
        localStorage.setItem(id, JSON.stringify(box));
      }
      return;
    }
    const saved = localStorage.getItem(id);
    if (saved) {
      const recovered = await decryptPadded(key, JSON.parse(saved), 80, context);
      if (isHex(recovered, 32)) return recovered;
    }
  } catch { /* Issuance recovers an absent or invalid cache. */ }
  finally { key.fill(0); }
}

async function pinRoster(manifest) {
  const key = manifest.D + ':roster';
  for (;;) {
    const previous = await readPin(pins, key);
    verifying(() => verifyRosterPinTransition(config, previous === null ? null : JSON.parse(previous), manifest));
    const saved = await savePin(pins, key, previous, JSON.stringify(manifest));
    if (saved !== 'retry') return saved === 'saved';
  }
}
async function checkAndPin(manifest, epoch, material = entropy, { closed = false } = {}) {
  const epochMeta = manifest.epochs.find(entry => entry.epoch === epoch);
  const cached = snapshotCache.get(epoch);
  // Closed epochs cannot accept new admissions; once verified and pinned, skip re-fetch and replay.
  if (closed && cached && epochMeta && cached.fingerprint === epochMeta.fingerprint && cached.persisted) {
    return { epoch, ...cached.verified, persisted: true };
  }
  const key = manifest.D + ':epoch:' + epoch;
  for (;;) {
    const previous = await readPin(pins, key);
    const pin = previous === null ? null : JSON.parse(previous);
    if (previous !== null && !pin) throw new Error('Invalid saved checkpoint.');
    const result = await checkMembershipConditional(config, manifest, material, epoch, pin, cached);
    const nextCheckpoint = JSON.stringify(result.checkpoint);
    const unchangedPin = previous === nextCheckpoint && cached?.persisted;
    const saved = unchangedPin ? 'saved' : await savePin(pins, key, previous, nextCheckpoint);
    if (saved !== 'retry') {
      const persisted = saved === 'saved';
      const verified = { ...result };
      delete verified.etag;
      snapshotCache.set(epoch, {
        fingerprint: epochMeta?.fingerprint,
        etag: result.etag,
        verified,
        persisted,
      });
      return { epoch, ...verified, persisted };
    }
  }
}
function renderHistory(results, active) {
  byId('active-epoch').textContent = active ? 'Present term: Term ' + active : 'No term open';
  byId('history-empty').hidden = results.length > 0;
  byId('history-empty').textContent = 'No term is open yet.';
  byId('history').replaceChildren(...results.map(result => {
    const row = node('li');
    const details = node('div');
    // Record code: the term, its entry count and the head of the signed record, grouped for reading aloud.
    const recordCode = result.checkpointId.slice(0, 16).match(/.{4}/gu).join(' ');
    const checkpoint = node('small', 'Term ' + result.epoch + ' · ' + result.count + (result.count === 1 ? ' entry · ' : ' entries · ') + recordCode, 'muted');
    checkpoint.title = result.checkpointId;
    details.append(node('strong', 'Term ' + result.epoch), checkpoint);
    row.append(details, node('span', result.included ? 'Your entry is on the roll' : 'Not on this roll', result.included ? 'badge' : 'badge neutral'));
    return row;
  }));
}
function membershipMessage(text, error = false) {
  if (wizardActive()) return;
  message([inviteNotice, text].filter(Boolean).join(' '), error || Boolean(inviteNotice));
}
function scheduleRefresh() {
  clearTimeout(refreshTimer);
  if (!locked()) refreshTimer = setTimeout(() => void refresh('background'), refreshDelay);
}
async function refresh(refreshMode) {
  if (!['manual', 'background'].includes(refreshMode)) throw new Error('Invalid refresh mode');
  if (locked()) return;
  if (busy) {
    if (refreshMode === 'manual') pendingRefresh = 'manual';
    else scheduleRefresh();
    return;
  }
  if (refreshTask) {
    if (refreshMode === 'manual') pendingRefresh = 'manual';
    else if (wizardStep === OnboardingStep.Activating) pendingRefresh ??= 'background';
    return;
  }
  clearTimeout(refreshTimer);
  const task = {};
  refreshTask = task;
  // Lock may interrupt background work. Keep its key material isolated and discard late results.
  const material = entropy.slice();
  const awaitCurrent = async promise => {
    try { return await promise; }
    finally {
      if (refreshTask !== task) throw new Error('Membership session changed');
    }
  };
  if (refreshMode === 'manual') {
    busy = true;
    byId('renew').disabled = true;
    byId('lock').disabled = true;
  }
  refreshDelay = 10_000;
  try {
    // Run directory lookup in parallel with manifest + snapshot verification to eliminate 2 sequential RTTs.
    const lookupPromise = lookupMember(config, material, undefined, { knownCopyVersion });
    // Attach a noop catch so an early rejection while manifest is still awaiting never triggers unhandledrejection.
    lookupPromise.catch(() => {});
    const manifestResult = await awaitCurrent(getManifestConditional(config, manifestCache));
    const manifest = manifestResult.manifest;
    currentPostingPolicy = manifest.posting_policy ?? PostingPolicy.HandleRequired;
    community.setPostingPolicy(currentPostingPolicy);
    const rosterPinned = manifestResult.notModified && manifestCache?.rosterPinned
      ? true
      : await awaitCurrent(pinRoster(manifest));
    manifestCache = { etag: manifestResult.etag, manifest, rosterPinned };
    const active = manifest.active_epoch;
    const [results, initialMember] = await awaitCurrent(Promise.all([
      Promise.all(manifest.epochs.filter(({ epoch }) => epoch <= active)
        .map(({ epoch }) => checkAndPin(manifest, epoch, material, { closed: epoch < active }))),
      lookupPromise,
    ]));
    renderHistory(results, active);
    lastVerifiedAt = new Date();
    const persisted = rosterPinned && results.every(result => result.persisted);
    byId('pin-note').textContent = persisted ? 'This device keeps the records it has verified and rejects any that contradict them.' :
      'Local pin storage is unavailable. Verification applies to the history just fetched.';
    byId('pin-note').hidden = false;
    let member = initialMember;
    if (pendingInvite) {
      try {
        member = await awaitCurrent(claimInvite(config, material, pendingInvite));
        pendingInvite = undefined;
        byId('invite-banner').hidden = true;
        syncOnboardingControls();
      } catch (error) {
        const terminal = error instanceof ApiError && (error.status === 403 ||
          (error.status === 409 && ['Directory public key already registered', 'Invite already used'].includes(error.message)));
        if (terminal) {
          pendingInvite = undefined;
          if (error.status === 409 && error.message === 'Directory public key already registered') {
            member = await awaitCurrent(lookupMember(config, material, undefined, { knownCopyVersion }));
          }
          inviteNotice = error.message + '. ' + (member.standing === 'unregistered'
            ? 'Ask the person who invited you for a new invitation.' : 'Continuing with your existing membership.');
          if (wizardActive() && member.standing === 'unregistered') {
            showWizardError(inviteNotice);
          }
          byId('invite-banner').hidden = true;
          syncOnboardingControls();
        } else {
          throw error;
        }
      }
    }
    let claimedAdmin = false;
    if (pendingAdminGrant && member.standing === 'active') {
      try {
        const grant = await awaitCurrent(claimAdminGrant(config, material, pendingAdminGrant));
        member = { ...member, role: grant.role };
        pendingAdminGrant = undefined;
        byId('admin-invite-banner').hidden = true;
        claimedAdmin = true;
      } catch (error) {
        if (!(error instanceof ApiError) || ![403, 409].includes(error.status)) throw error;
        pendingAdminGrant = undefined;
        byId('admin-invite-banner').hidden = true;
        inviteNotice = error.message;
      }
    }
    memberRole = member.standing === 'active' && member.role === 'admin' ? 'admin' : 'member';
    if (member.standing === 'active') {
      inPersonRegistration = false;
      if (member.copy_version !== undefined) applyMemberCopy(member);
    } else {
      knownCopyVersion = 0;
      memberGuide = null;
      currentMotd = '';
      renderMemberGuide();
      renderMotd();
    }
    community.setMemberRole(memberRole, memberRole === 'admin' ? adminClient(config, entropy) : undefined);
    byId('pseudonym').textContent = member.pseudonym_id ?? 'Awaiting registration';
    const inviteOnly = effectiveOnboardingMode() === OnboardingMode.InviteOnly;
    byId('manual-onboarding').hidden = member.standing !== 'unregistered'
      || (inviteOnly && !inPersonRegistration);
    const keyToggle = byId('in-person-key-toggle');
    if (keyToggle) keyToggle.hidden = member.standing !== 'unregistered' || !inviteOnly || inPersonRegistration;
    if (!active) {
      if (wizardActive() && wizardStep === OnboardingStep.Activating && memberRole === 'admin') {
        finishOnboardingWizard('admin');
        badge('Registered · no term open', StatusTone.Neutral);
        membershipMessage('No term is open. As an administrator, you open the first term in Administration.');
        return;
      }
      badge('Registered · no term open', StatusTone.Neutral);
      membershipMessage(memberRole === 'admin'
        ? 'No term is open. As an administrator, you open the first term in Administration.'
        : 'Your registration is recorded. No term is open yet; the community’s administrators open terms.');
      if (landingState === LandingState.Pending) {
        landingState = LandingState.Settled;
        community.selectIfIdle('membership');
      }
      return;
    }

    const current = results.at(-1);
    const included = current.included;
    if (!included && !wizardActive() && communityEpoch !== undefined && communityEpoch !== active) {
      // Keep the previous term readable and its drafts intact; writing waits for this member's entry on the new roll.
      community.holdForTerm(active, member.standing === 'active' ? TermHold.Renewing : TermHold.NotRenewed);
    }
    const status = included
      ? 'Enrolled · Term ' + active
      : null;
    if (included) {
      landingState = LandingState.Settled;
      if (persisted) refreshDelay = 60_000;
      badge(status);
      membershipMessage(member.standing === 'revoked'
        ? 'The Directory reports that your standing has been withdrawn. You remain on the roll for Term ' + active
          + ' and will not be renewed into the next.'
        : claimedAdmin ? 'You are now an administrator.' : '');
      for (let e = 1; e <= active; e++) {
        if (!boardKeys.has(e)) {
          const cached = await awaitCurrent(cachedBoardKey(e, undefined, material));
          if (cached) boardKeys.set(e, cached);
        }
      }
      handleSalt ??= await awaitCurrent(cachedHandleSalt(undefined, material));
      const missingKey = Array.from({ length: active }, (_, index) => index + 1).some(e => !boardKeys.has(e));
      if ((!boardKeys.has(active) || !handleSalt || missingKey) && member.standing === 'active') {
        const issued = await awaitCurrent(issueMember(config, manifest, material, member.pseudonym_id));
        handleSalt = issued.handle_salt;
        await awaitCurrent(cachedHandleSalt(handleSalt, material));
        for (const [epochStr, keyHex] of Object.entries(issued.epoch_keys)) {
          const epochNum = Number(epochStr);
          boardKeys.set(epochNum, keyHex);
          await awaitCurrent(cachedBoardKey(epochNum, keyHex, material));
        }
      }
      if (boardKeys.has(active)) {
        if (wizardActive()) {
          if (wizardEpoch !== active || !wizardClient) {
            wizardEpoch = active;
            wizardClient = communityClient(config, manifest, entropy, boardKeys.get(active), undefined,
              { handleSalt, archiveKeys: boardKeys, membership: () => checkAndPin(manifest, active) });
          }
          if (wizardStep === OnboardingStep.Activating) {
            void enterHandleStep();
          }
        } else if (communityEpoch !== active) {
          communityEpoch = active;
          const client = communityClient(config, manifest, entropy, boardKeys.get(active), undefined,
            { handleSalt, archiveKeys: boardKeys, membership: () => checkAndPin(manifest, active) });
          community.update(client, active);
        }
      }
      if (!zkPrewarmed) {
        zkPrewarmed = true;
        void import('../sdk/zk.mjs').then(zk => zk.prewarmZkArtifacts()).catch(() => { zkPrewarmed = false; });
      }
    } else if (member.standing === 'unregistered') {
      badge('Not yet registered', StatusTone.Neutral);
      membershipMessage(inviteNotice ? '' : (inPersonRegistration || effectiveOnboardingMode() !== OnboardingMode.InviteOnly)
        ? 'Show your QR code or give your key to an administrator to be registered.'
        : 'Use an invitation below to join.');
      if (wizardActive() && !pendingInvite) {
        showWizardError(inviteNotice || 'This invitation link is invalid or already used.');
      }
      if (!wizardActive() && landingState === LandingState.Pending) {
        landingState = LandingState.Settled;
        community.selectIfIdle('membership');
      }
    } else if (member.standing === 'revoked') {
      badge('Standing withdrawn · not on the roll for Term ' + active);
      membershipMessage('');
      if (wizardActive()) {
        showWizardError('This membership standing is revoked.');
      }
      if (!wizardActive() && landingState === LandingState.Pending) {
        landingState = LandingState.Settled;
        community.selectIfIdle('membership');
      }
    } else {
      if (!wizardActive() && landingState === LandingState.Pending) {
        landingState = LandingState.Settled;
        community.selectIfIdle('membership');
      }
      let redemption = 'accepted';
      if (refreshMode === 'manual' || redeemedEpoch !== active) {
        try {
          const result = await awaitCurrent(enrollMember(config, manifest, material, member.pseudonym_id));
          redemption = result.status;
          handleSalt = result.handle_salt;
          await awaitCurrent(cachedHandleSalt(handleSalt, material));
          for (const [epochStr, keyHex] of Object.entries(result.epoch_keys)) {
            const epochNum = Number(epochStr);
            boardKeys.set(epochNum, keyHex);
            await awaitCurrent(cachedBoardKey(epochNum, keyHex, material));
          }
        }
        catch (error) {
          if (error instanceof ApiError && error.status === 403 && error.message === 'revoked') {
            badge('Standing withdrawn · not on the roll for Term ' + active);
            if (wizardActive()) showWizardError('This membership standing is revoked.');
            return;
          }
          throw error;
        }
      }
      if (redemption !== 'accepted' && redemption !== 'already-enrolled') throw new Error('Redemption returned ' + redemption);
      redeemedEpoch = active;
      refreshDelay = wizardActive() ? 3_000 : 5_000;
      badge('Awaiting the roll · Term ' + active);
      membershipMessage('Your renewal for Term ' + active + ' is accepted and waits to be added to the roll. '
        + 'The community’s administrators add waiting members, or it happens automatically if the community has arranged it. Reading continues.');
    }
  } catch (error) {
    if (refreshTask !== task) return;
    const failure = describeCheckFailure(classifyCheckFailure(error), error, lastVerifiedAt);
    badge(failure.status, failure.tone);
    if (wizardActive()) showWizardError(failure.text);
    else membershipMessage(failure.text, failure.tone === StatusTone.Alarm);
  } finally {
    material.fill(0);
    if (refreshTask === task) {
      refreshTask = undefined;
      if (refreshMode === 'manual') {
        busy = false;
        byId('renew').disabled = locked();
        byId('lock').disabled = communityBusy;
      }
      if (pendingRefresh) {
        const next = pendingRefresh;
        pendingRefresh = undefined;
        void refresh(next);
      } else scheduleRefresh();
    }
  }
}

function beginPhraseGeneration() {
  confirmation?.fill(0);
  const phrase = generatePhrase();
  confirmation = decodePhrase(phrase);
  byId('words').replaceChildren(...phrase.split(' ').map(word => node('li', word)));
  byId('backup').hidden = false;
  byId('restore').hidden = true;
  byId('unlock').hidden = true;
  const passkeyBox = byId('unlock-passkey');
  if (passkeyBox) passkeyBox.hidden = true;
  message('');
}

byId('generate').addEventListener('click', () => {
  beginPhraseGeneration();
});
byId('generate-in-person')?.addEventListener('click', () => {
  inPersonRegistration = true;
  const details = byId('in-person-register');
  if (details) details.open = false;
  beginPhraseGeneration();
});
byId('show-in-person-key')?.addEventListener('click', () => {
  inPersonRegistration = true;
  byId('manual-onboarding').hidden = false;
  const toggleBox = byId('in-person-key-toggle');
  if (toggleBox) toggleBox.hidden = true;
  renderAuthKeyQr(byId('auth-key').value);
});
byId('copy-phrase').addEventListener('click', async () => {
  const words = [...byId('words').children].map(item => item.textContent).join(' ');
  if (!words) return;
  try {
    await navigator.clipboard.writeText(words);
    message('Recovery phrase copied. Store it safely before confirming.');
  } catch {
    message('Could not access clipboard. Write down the 12 words in order.', true);
  }
});
byId('confirm').addEventListener('click', () => {
  resetPhraseForm();
  restoreButton.textContent = 'Confirm phrase';
  byId('phrase').focus();
});
byId('restore').addEventListener('submit', event => {
  event.preventDefault();
  if (!locked() || busy) return;
  try {
    const material = decodePhrase(byId('phrase').value);
    if (confirmation && !confirmation.every((byte, i) => byte === material[i])) {
      material.fill(0);
      throw new Error('These words do not match the generated phrase.');
    }
    confirmation?.fill(0);
    confirmation = undefined;
    message('');
    activate(material, { persistence: 'ephemeral', tab: 'auto' });
  } catch (error) {
    message(error.message, true);
  }
});
byId('unlock').addEventListener('submit', async event => {
  event.preventDefault();
  if (!locked() || busy) return;
  busy = true;
  const input = byId('unlock-passphrase');
  const passphrase = input.value;
  input.value = '';
  let material;
  try {
    const record = JSON.parse(storedWrap());
    const salt = unhex(record.salt, 16);
    const iv = unhex(record.iv, 12);
    const key = await wrappingKey(passphrase, salt, 'decrypt');
    const bytes = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: wrapContext() }, key, unhex(record.wrapped, 32));
    material = new Uint8Array(bytes);
    message('');
  } catch {
    message('Could not open the locked copy. Check the passphrase, or restore with your recovery phrase.', true);
  } finally {
    busy = false;
  }
  if (material && locked()) activate(material, { persistence: 'saved', tab: 'auto' });
  else material?.fill(0);
});
async function savePassphraseOnDevice(passphrase) {
  if (locked()) return false;
  const material = entropy;
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const key = await wrappingKey(passphrase, salt, 'encrypt');
  if (material !== entropy) return false;
  const bytes = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: wrapContext() }, key, material);
  if (material !== entropy) return false;
  localStorage.setItem(storageKey, JSON.stringify({ salt: hex(salt), iv: hex(iv), wrapped: hex(new Uint8Array(bytes)) }));
  keepOnDevice = true;
  requestPersistentStorage();
  saveTabSession(material, 'saved');
  await Promise.all([...boardKeys].map(([epoch, boardKey]) => cachedBoardKey(epoch, boardKey)));
  if (handleSalt) await cachedHandleSalt(handleSalt);
  return material === entropy;
}

function awaitPasskeyPrompt(promise, gen) {
  return new Promise((resolve, reject) => {
    let settled = false;
    let sawBackground = false;
    let returnTimer;
    const stallTimer = setTimeout(() => {
      finishError(Object.assign(new Error('Passkey setup timed out'), { stalled: true }));
    }, 45_000);

    const cleanup = () => {
      clearTimeout(returnTimer);
      clearTimeout(stallTimer);
      window.removeEventListener('blur', onBackground);
      window.removeEventListener('focus', onForeground);
      document.removeEventListener('visibilitychange', onVisibility);
      if (passkeyPromptAbort === onCancel) passkeyPromptAbort = undefined;
    };
    const finishResolve = value => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(value);
    };
    const finishError = error => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(error);
    };
    const onBackground = () => {
      sawBackground = true;
      clearTimeout(returnTimer);
    };
    const onForeground = () => {
      if (!sawBackground || settled) return;
      clearTimeout(returnTimer);
      returnTimer = setTimeout(() => {
        if (gen === passkeyPromptGen) {
          finishError(Object.assign(new Error('Passkey setup stalled'), { stalled: true }));
        }
      }, 1500);
    };
    const onVisibility = () => {
      if (document.visibilityState === 'hidden') onBackground();
      else onForeground();
    };
    const onCancel = () => {
      finishError(Object.assign(new Error('Passkey prompt superseded'), { name: 'AbortError', cancelledByUi: true }));
    };

    passkeyPromptAbort = onCancel;
    window.addEventListener('blur', onBackground);
    window.addEventListener('focus', onForeground);
    document.addEventListener('visibilitychange', onVisibility);

    promise.then(finishResolve, finishError);
  });
}

// Keep passkey WebAuthn prompts decoupled from global `busy` so a hung browser
// credential dialog never stalls background seal polling or lock recovery.
async function savePasskeyOnDevice() {
  if (locked() || passkeyPromptActive || !passkeyUnlockEnabled()) return false;
  const gen = ++passkeyPromptGen;
  passkeyPromptActive = true;
  const material = entropy;
  try {
    const record = await awaitPasskeyPrompt(createLocalPasskeyWrap({ config, entropy: material }), gen);
    if (gen !== passkeyPromptGen || material !== entropy) return false;
    localStorage.setItem(passkeyStorageKey, JSON.stringify(record));
    keepOnDevice = true;
    requestPersistentStorage();
    saveTabSession(material, 'saved');
    await Promise.all([...boardKeys].map(([epoch, boardKey]) => cachedBoardKey(epoch, boardKey)));
    if (handleSalt) await cachedHandleSalt(handleSalt);
    if (gen !== passkeyPromptGen || material !== entropy) return false;
    renderPasskeyControls();
    return true;
  } finally {
    if (gen === passkeyPromptGen) {
      passkeyPromptActive = false;
      passkeyPromptAbort = undefined;
    }
  }
}

byId('save').addEventListener('submit', async event => {
  event.preventDefault();
  if (locked()) return;
  const input = byId('save-passphrase');
  const passphrase = input.value;
  input.value = '';
  try {
    if (await savePassphraseOnDevice(passphrase)) {
      message('A locked copy of your membership is saved on this device.');
    }
  } catch (error) {
    message(error.message, true);
  }
});
byId('save-passkey')?.addEventListener('click', async () => {
  if (locked() || passkeyPromptActive || !passkeyUnlockEnabled()) return;
  const btn = byId('save-passkey');
  btn.disabled = true;
  try {
    if (await savePasskeyOnDevice()) {
      message('Passkey saved on this device. You can unlock with Face ID or Touch ID next time.');
    }
  } catch (error) {
    if (!error?.cancelledByUi) {
      const classified = classifyPasskeyFailure({
        errorName: error?.name,
        errorMessage: error?.message,
        stalled: Boolean(error?.stalled),
      });
      message(classified.message, true);
    }
  } finally {
    if (!passkeyPromptActive) btn.disabled = false;
  }
});
byId('remove-passkey')?.addEventListener('click', () => {
  if (locked() || !passkeyStorageKey) return;
  try { localStorage.removeItem(passkeyStorageKey); }
  catch { /* Ignore unavailable localStorage. */ }
  renderPasskeyControls();
  message('Saved passkey removed from this device.');
});
byId('unlock-passkey-btn')?.addEventListener('click', async () => {
  if (!locked() || busy || !passkeyUnlockEnabled()) return;
  const record = storedPasskeyWrap();
  if (!record) {
    showUnlock();
    return;
  }
  busy = true;
  const btn = byId('unlock-passkey-btn');
  btn.disabled = true;
  let material;
  try {
    material = await unlockLocalPasskeyWrap({ config, record });
    message('');
  } catch (error) {
    message(error.message || 'Could not unlock with passkey. Use your passphrase or 12-word recovery phrase.', true);
  } finally {
    busy = false;
    btn.disabled = false;
  }
  if (material && locked()) activate(material, { persistence: 'saved', tab: 'auto' });
  else material?.fill(0);
});
byId('lock').addEventListener('click', lock);
byId('renew').addEventListener('click', () => refresh('manual'));
byId('copy').addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(byId('auth-key').value);
    message('Public key copied.');
  } catch {
    byId('auth-key').select();
    message('Key selected. Copy it and give it to an administrator.');
  }
});
function syncOnboardingControls() {
  if (!config) return;
  const mode = effectiveOnboardingMode();
  const allowGenerate = canGenerateNewPhrase({
    onboardingMode: mode,
    hasPendingInvite: Boolean(pendingInvite),
  });
  const generateBtn = byId('generate');
  if (generateBtn) generateBtn.hidden = !allowGenerate;
  const inviteOnlyActive = mode === OnboardingMode.InviteOnly && !pendingInvite;
  const customInviteNote = frontDoor.invite_only_note;
  const authInviteNote = byId('auth-invite-only-note');
  if (authInviteNote) {
    authInviteNote.textContent = customInviteNote;
    authInviteNote.hidden = !inviteOnlyActive || !customInviteNote;
  }
  const inviteOnlyNote = byId('invite-only-note');
  if (inviteOnlyNote) {
    inviteOnlyNote.hidden = !inviteOnlyActive || Boolean(customInviteNote);
  }
  const inPersonRegister = byId('in-person-register');
  if (inPersonRegister) {
    inPersonRegister.hidden = !inviteOnlyActive;
    if (!inviteOnlyActive) inPersonRegister.open = false;
  }
}

function applyParsedCode(parsed) {
  switch (parsed.kind) {
    case RedemptionCodeKind.Invite:
      pendingInvite = parsed.code;
      byId('invite-banner').hidden = false;
      syncOnboardingControls();
      return;
    case RedemptionCodeKind.AdminGrant:
      pendingAdminGrant = parsed.code;
      byId('admin-invite-banner').hidden = false;
      return;
    default:
      throw new Error('Unknown redemption code kind');
  }
}

function captureInvitation() {
  const adminCode = extractAdminGrantCode(window.location.hash);
  const inviteCode = extractInviteCode(window.location.hash);
  if (!adminCode && !inviteCode) return;
  history.replaceState(null, '', window.location.pathname + window.location.search);
  if (adminCode) applyParsedCode({ kind: RedemptionCodeKind.AdminGrant, code: adminCode });
  if (inviteCode) applyParsedCode({ kind: RedemptionCodeKind.Invite, code: inviteCode });
}

byId('copy-invite-code')?.addEventListener('click', async () => {
  if (!pendingInvite) return;
  const value = '#invite=' + pendingInvite;
  try {
    await navigator.clipboard.writeText(value);
    message('Invitation code copied. Open the installed application and paste it into the invitation field.');
  } catch {
    message('Copy this invitation code into the installed application: ' + value);
  }
});

byId('copy-admin-code')?.addEventListener('click', async () => {
  if (!pendingAdminGrant) return;
  const value = '#admin=' + pendingAdminGrant;
  try {
    await navigator.clipboard.writeText(value);
    message('Appointment code copied. Open the installed application, go to Membership, and paste it under Use an invitation or appointment link.');
  } catch {
    message('Copy this appointment code into the installed application: ' + value);
  }
});

byId('onboarding-accept')?.addEventListener('click', enterBackupStep);
byId('onboarding-signin-link')?.addEventListener('click', exitOnboardingWizardToSignIn);
byId('onboarding-error-exit')?.addEventListener('click', () => {
  if (!locked()) lock();
  else exitOnboardingWizardToSignIn();
});
byId('onboarding-copy-link')?.addEventListener('click', async () => {
  const code = wizardInviteLinkCode ?? pendingInvite;
  if (!code) return;
  const inviteUrl = window.location.origin + window.location.pathname + '#invite=' + code;
  const btn = byId('onboarding-copy-link');
  try {
    await navigator.clipboard.writeText(inviteUrl);
    btn.textContent = 'Copied ✓';
  } catch {
    showWizardError('Copy this invitation link into Safari: ' + inviteUrl);
  }
});
byId('onboarding-copy-code')?.addEventListener('click', async () => {
  const code = wizardInviteLinkCode ?? pendingInvite;
  if (!code) return;
  const value = '#invite=' + code;
  const btn = byId('onboarding-copy-code');
  try {
    await navigator.clipboard.writeText(value);
    btn.textContent = 'Code copied ✓';
  } catch {
    showWizardError('Paste this invitation code into the installed application: ' + value);
  }
});
byId('onboarding-copy-phrase')?.addEventListener('click', async () => {
  if (!wizardPhrase) return;
  const btn = byId('onboarding-copy-phrase');
  try {
    await navigator.clipboard.writeText(wizardPhrase);
    btn.textContent = 'Copied ✓';
  } catch {
    showWizardError('Clipboard access was blocked. Copy or write down the 12 words in order.');
  }
});
byId('onboarding-share-phrase')?.addEventListener('click', async () => {
  if (!wizardPhrase || typeof navigator.share !== 'function') return;
  const title = (config?.communityName || 'Community') + ' recovery phrase';
  const filename = recoveryKeyFilename(config?.communityName);
  const file = typeof File === 'function' ? new File([wizardPhrase + '\n'], filename, { type: 'text/plain' }) : null;
  try {
    if (file && typeof navigator.canShare === 'function' && navigator.canShare({ files: [file] })) {
      await navigator.share({ title, files: [file] });
    } else {
      await navigator.share({ title, text: wizardPhrase });
    }
  } catch (error) {
    if (error?.name !== 'AbortError') {
      showWizardError('Could not open the system share sheet. Use Copy recovery phrase instead.');
    }
  }
});
byId('onboarding-saved-check')?.addEventListener('change', event => {
  byId('onboarding-backup-continue').disabled = !event.currentTarget.checked;
});
byId('onboarding-backup-continue')?.addEventListener('click', () => {
  if (!byId('onboarding-saved-check').checked) return;
  startWizardActivation();
});
byId('onboarding-enable-passkey')?.addEventListener('click', async () => {
  if (locked() || passkeyPromptActive || !passkeyUnlockEnabled()) return;
  const btn = byId('onboarding-enable-passkey');
  const errBox = byId('onboarding-passkey-error');
  btn.disabled = true;
  btn.textContent = 'Waiting for Face ID…';
  errBox.hidden = true;
  errBox.textContent = '';
  try {
    if (await savePasskeyOnDevice()) {
      advanceAfterQuickUnlock();
    }
  } catch (error) {
    if (!error?.cancelledByUi) {
      const classified = classifyPasskeyFailure({
        errorName: error?.name,
        errorMessage: error?.message,
        stalled: Boolean(error?.stalled),
      });
      errBox.textContent = classified.message;
      errBox.hidden = false;
      if (!byId('onboarding-passphrase-details').hidden) {
        byId('onboarding-passphrase-details').open = true;
      }
    }
  } finally {
    if (!passkeyPromptActive) {
      btn.disabled = false;
      btn.textContent = 'Enable Face ID / Touch ID';
    }
  }
});
byId('onboarding-passphrase-form')?.addEventListener('submit', async event => {
  event.preventDefault();
  if (locked()) return;
  cancelActivePasskeyPrompt();
  const input = byId('onboarding-passphrase');
  const passphrase = input.value;
  input.value = '';
  const errBox = byId('onboarding-passkey-error');
  errBox.hidden = true;
  errBox.textContent = '';
  try {
    if (await savePassphraseOnDevice(passphrase)) {
      advanceAfterQuickUnlock();
    }
  } catch (error) {
    errBox.textContent = error.message || 'Could not save device passphrase.';
    errBox.hidden = false;
  }
});
byId('onboarding-skip-unlock')?.addEventListener('click', () => {
  cancelActivePasskeyPrompt();
  advanceAfterQuickUnlock();
});
byId('onboarding-retry-activate')?.addEventListener('click', () => {
  if (wizardStep !== OnboardingStep.Activating || locked()) return;
  const btn = byId('onboarding-retry-activate');
  btn.disabled = true;
  btn.textContent = 'Checking…';
  void refresh('background');
  setTimeout(() => {
    if (wizardStep === OnboardingStep.Activating) {
      btn.disabled = false;
      btn.textContent = 'Check status now';
    }
  }, 1000);
});
byId('onboarding-reroll-handle')?.addEventListener('click', () => {
  if (!wizardPersona) return;
  const input = byId('onboarding-handle-input');
  let candidate = rollHandle(wizardPersona.persona_pk, ++wizardRerollAttempt);
  while (wizardTakenHandles.has(candidate) || candidate === input.value) {
    candidate = rollHandle(wizardPersona.persona_pk, ++wizardRerollAttempt);
  }
  input.value = candidate;
});
byId('onboarding-handle-form')?.addEventListener('submit', async event => {
  event.preventDefault();
  if (locked() || !wizardClient) return;
  const btn = byId('onboarding-claim-handle');
  const errBox = byId('onboarding-handle-error');
  btn.disabled = true;
  errBox.hidden = true;
  errBox.textContent = '';
  try {
    await wizardClient.claimPersona({ handle: byId('onboarding-handle-input').value });
    finishOnboardingWizard();
  } catch (error) {
    errBox.textContent = error.message || 'Could not claim that handle.';
    errBox.hidden = false;
  } finally {
    btn.disabled = false;
  }
});
byId('onboarding-skip-handle')?.addEventListener('click', () => {
  if (currentPostingPolicy === PostingPolicy.AllowAnonymous) {
    finishOnboardingWizard();
  }
});

byId('redeem-invite-form')?.addEventListener('submit', event => {
  event.preventDefault();
  const input = byId('redeem-invite-input');
  const parsed = parseRedemptionCode(input.value, { defaultKind: RedemptionCodeKind.Invite });
  if (!parsed) {
    message('Paste a valid invitation or appointment link, or a 32-character code.', true);
    return;
  }
  applyParsedCode(parsed);
  input.value = '';
  if (parsed.kind === RedemptionCodeKind.Invite && locked()) {
    startOnboardingWizard();
    return;
  }
  message(parsed.kind === RedemptionCodeKind.AdminGrant
    ? 'Appointment loaded. Unlock your membership to accept it.'
    : 'Invitation loaded. Create or restore your recovery phrase to join.');
});

byId('redeem-code-form')?.addEventListener('submit', async event => {
  event.preventDefault();
  if (locked()) return;
  const input = byId('redeem-code-input');
  const defaultKind = byId('pseudonym').textContent === 'Awaiting registration'
    ? RedemptionCodeKind.Invite
    : RedemptionCodeKind.AdminGrant;
  const parsed = parseRedemptionCode(input.value, { defaultKind });
  if (!parsed) {
    message('Paste a valid invitation or appointment link, or a 32-character code.', true);
    return;
  }
  applyParsedCode(parsed);
  input.value = '';
  message(parsed.kind === RedemptionCodeKind.AdminGrant ? 'Accepting the appointment…' : 'Redeeming invitation…');
  await refresh('manual');
});
window.addEventListener('hashchange', () => {
  captureInvitation();
  if (pendingInvite && locked() && !wizardActive()) {
    startOnboardingWizard();
    return;
  }
  if (community && !locked()) void refresh('manual');
});
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState !== 'visible' || locked() || busy) return;
  void refresh('background');
  community?.refreshVisible();
});
async function fetchRawCommunityConfig() {
  // Send same-origin cookies for static community.json (supports access-gated PWA origins)
  // while cross-origin api() calls keep credentials: 'omit'.
  let response;
  try {
    response = await fetch('./community.json', {
      cache: 'no-store',
      credentials: 'same-origin',
      redirect: 'error',
      signal: AbortSignal.timeout(10000),
    });
  } catch (err) {
    return {
      outcome: ConfigLoadOutcome.TransientError,
      detectedVersion: null,
      raw: null,
      reason: err?.message || 'Network error fetching community.json',
    };
  }
  const bodyText = response.ok ? await response.text() : '';
  return classifyCommunityConfigResponse({
    ok: response.ok,
    status: response.status,
    bodyText,
  });
}

function applyCommunityChrome(activeConfig) {
  const root = document.documentElement;
  const themeStorageKey = 'proxeny-theme:' + activeConfig.deploymentId;
  let savedTheme = null;
  try {
    const raw = localStorage.getItem(themeStorageKey);
    if (raw === 'dark' || raw === 'light') savedTheme = raw;
  } catch { /* Ignore unavailable localStorage. */ }
  const appliedMode = savedTheme ?? activeConfig.theme.mode;
  if (appliedMode === 'auto') delete root.dataset.theme;
  else root.dataset.theme = appliedMode;
  root.style.setProperty('--accent-light', activeConfig.theme.accent);
  root.style.setProperty('--accent-dark', activeConfig.theme.accentDark);
  const lightMedia = window.matchMedia('(prefers-color-scheme: light)');
  syncThemeChrome(lightMedia.matches);
  lightMedia.addEventListener('change', event => syncThemeChrome(event.matches));
  byId('theme-toggle')?.addEventListener('click', () => {
    const current = resolveEffectiveTheme(root.dataset.theme, lightMedia.matches);
    const next = current === 'dark' ? 'light' : 'dark';
    root.dataset.theme = next;
    try { localStorage.setItem(themeStorageKey, next); }
    catch { /* Ignore unavailable localStorage. */ }
    syncThemeChrome(lightMedia.matches);
  });
  byId('tagline').textContent = activeConfig.tagline ?? '';
  byId('tagline').hidden = !activeConfig.tagline;
  if (activeConfig.branding.favicon) byId('community-favicon').href = activeConfig.branding.favicon;
  const image = byId('community-image');
  image.alt = activeConfig.branding.imageAlt;
  image.hidden = !activeConfig.branding.image;
  if (activeConfig.branding.image) image.src = activeConfig.branding.image;
  byId('community').textContent = activeConfig.communityName;
  document.title = activeConfig.communityName;
}

function hideV1Controls() {
  for (const id of [
    'auth-screen',
    'onboarding-wizard',
    'board-panel',
    'introductions-panel',
    'polls-panel',
    'membership-panel',
    'admin-panel',
    'jobs-panel',
    'member-tabs',
    'lock',
  ]) {
    const el = byId(id);
    if (el) el.hidden = true;
  }
}

function renderSecurityAlarm(alarmMessage) {
  hideV1Controls();
  badge('Security Alarm', StatusTone.Alarm);
  message(alarmMessage, true);
}

function renderV2Posture(posture) {
  hideV1Controls();
  const view = formatV2PostureStatus(posture);
  const tone = view.tone === 'alarm'
    ? StatusTone.Alarm
    : (view.tone === 'standing' ? StatusTone.Standing : StatusTone.Neutral);
  badge(view.badgeText, tone);
  if (view.bannerText) {
    message(view.bannerText, view.isError);
  } else {
    message('');
  }
}

async function initialize({ bundledWasmBindings = null } = {}) {
  captureInvitation();

  // Check origin-wide v2 stickiness FIRST so a v1 community.json, ?v2=0, or disabled flag
  // can never downgrade a v2 origin or mask a persisted security alarm.
  const v2Store = await createIndexedDbV2Store();
  let storageTarget = null;
  try { storageTarget = localStorage; } catch { /* Ignore unavailable localStorage. */ }
  const persistedState = await inspectPersistedV2Origin(v2Store, { storageTarget });

  if (persistedState.isV2Sticky) {
    hideV1Controls();
    try { storageTarget?.setItem(V2_ORIGIN_BOUND_MARKER_KEY, '1'); } catch { /* Ignore unavailable localStorage. */ }
  }

  let storageFlag = null;
  try {
    storageFlag = storageTarget?.getItem(V2_STORAGE_FLAG_KEY) ?? null;
  } catch { /* Ignore unavailable localStorage. */ }
  const featureGate = resolveV2FeatureGate({
    buildEnabled: typeof __PROXENY_V2_PWA_ENABLED__ !== 'undefined' ? Boolean(__PROXENY_V2_PWA_ENABLED__) : false,
    search: window.location.search,
    storageFlag,
  });

  if (persistedState.persistedAlarm) {
    const alarmMsg = persistedState.persistedAlarm.message || `Persisted compromise alarm (${persistedState.persistedAlarm.kind}). Session halted.`;
    renderSecurityAlarm(alarmMsg);
    globalThis.__proxenyV2Runtime = Object.freeze({
      gate: 'halted_compromise',
      decision: OriginBootDecision.HaltPersistedAlarm,
      getPosture: () => ({ gate: 'halted_compromise', alarmEvidence: persistedState.persistedAlarm }),
    });
    return;
  }

  if (persistedState.isV2Sticky && persistedState.storageUnavailable) {
    const storageMsg = 'Strict IndexedDB storage is unavailable on this v2-bound origin. Session halted to prevent rollback.';
    hideV1Controls();
    badge('v2 Halted', StatusTone.Alarm);
    message(storageMsg, true);
    globalThis.__proxenyV2Runtime = Object.freeze({
      gate: 'halted_pin_unavailable',
      decision: OriginBootDecision.HaltDowngradeAlarm,
      getPosture: () => ({ gate: 'halted_pin_unavailable', alarmEvidence: null }),
    });
    return;
  }

  const loaded = await fetchRawCommunityConfig();
  const decision = evaluateOriginProtocolStickiness({
    detectedVersion: loaded.detectedVersion,
    configOutcome: loaded.outcome,
    persistedState,
    featureGate,
  });

  if (decision === OriginBootDecision.HaltDowngradeAlarm) {
    const alarmBus = createCrossTabAlarmBus();
    const alarmRecord = await persistOriginDowngradeAlarm({
      store: v2Store,
      nowSec: Math.floor(Date.now() / 1000),
      alarmBus,
      reason: loaded.reason,
    });
    alarmBus.close();
    renderSecurityAlarm(alarmRecord.message);
    globalThis.__proxenyV2Runtime = Object.freeze({
      gate: 'halted_compromise',
      decision,
      getPosture: () => ({ gate: 'halted_compromise', alarmEvidence: alarmRecord }),
    });
    return;
  }

  if (decision === OriginBootDecision.V2ConfigOffline) {
    hideV1Controls();
    badge('v2 Offline', StatusTone.Neutral);
    message(`Unable to reach community configuration (${loaded.reason}). Reload when back online.`);
    globalThis.__proxenyV2Runtime = Object.freeze({
      gate: 'not_synced',
      decision,
      getPosture: () => ({ gate: 'not_synced', alarmEvidence: null }),
    });
    return;
  }

  if (decision === OriginBootDecision.V2Disabled) {
    hideV1Controls();
    if (typeof loaded.raw?.communityName === 'string' && loaded.raw.communityName.trim()) {
      const title = loaded.raw.communityName.trim();
      byId('community').textContent = title;
      document.title = title;
    }
    if ('serviceWorker' in navigator) navigator.serviceWorker.register('./sw.js', { updateViaCache: 'none' }).catch(() => {});
    let externalAlarm = null;
    const alarmBus = createCrossTabAlarmBus({
      onAlarm: alarmRecord => {
        externalAlarm = alarmRecord;
        renderSecurityAlarm(alarmRecord.message || `Compromise alarm (${alarmRecord.kind}). Session halted.`);
      },
    });
    window.addEventListener('pagehide', () => alarmBus.close(), { once: true });
    badge('v2 Disabled', StatusTone.Neutral);
    message('This v2 community is behind a feature flag. Append ?v2=1 to enable the v2 session runtime.');
    globalThis.__proxenyV2Runtime = Object.freeze({
      gate: 'disabled',
      decision,
      getPosture: () => (externalAlarm ? { gate: 'halted_compromise', alarmEvidence: externalAlarm } : null),
    });
    return;
  }

  if (decision === OriginBootDecision.BootV2) {
    hideV1Controls();
    try { storageTarget?.setItem(V2_ORIGIN_BOUND_MARKER_KEY, '1'); } catch { /* Ignore unavailable localStorage. */ }
    if (typeof loaded.raw?.communityName === 'string' && loaded.raw.communityName.trim()) {
      const title = loaded.raw.communityName.trim();
      byId('community').textContent = title;
      document.title = title;
    }
    if ('serviceWorker' in navigator) navigator.serviceWorker.register('./sw.js', { updateViaCache: 'none' }).catch(() => {});
    let v2Runtime;
    try {
      v2Runtime = await bootV2BrowserRuntime({
        config: loaded.raw,
        search: window.location.search,
        storageFlag,
        bindings: bundledWasmBindings,
        store: v2Store,
        onPosture: renderV2Posture,
      });
    } catch (bootErr) {
      const errMsg = bootErr?.message || 'WASM integrity or v2 runtime verification failed.';
      if (bootErr instanceof TypeError) {
        hideV1Controls();
        badge('v2 Offline', StatusTone.Neutral);
        message(errMsg, false);
        globalThis.__proxenyV2Runtime = Object.freeze({
          gate: 'not_synced',
          decision,
          error: errMsg,
          getPosture: () => null,
        });
        return;
      }
      renderSecurityAlarm(`Security check failed: ${errMsg}`);
      globalThis.__proxenyV2Runtime = Object.freeze({
        gate: 'halted_integrity',
        decision,
        error: errMsg,
        getPosture: () => null,
      });
      return;
    }
    config = v2Runtime.config;
    applyCommunityChrome(config);
    globalThis.__proxenyV2Runtime = Object.freeze({
      gate: v2Runtime.gate,
      decision,
      wasmSha256: v2Runtime.wasm.sha256,
      getPosture: () => v2Runtime.getPosture(),
      getEffectiveOpenId: () => v2Runtime.session.getEffectiveOpenId(),
      getTreeSize: () => {
        const s = v2Runtime.session.getState();
        return s ? String(s.treeSize) : null;
      },
      sync: nextNowSec => v2Runtime.sync(nextNowSec),
      beatHeartbeat: () => v2Runtime.heartbeat.beat(),
      dispose: () => v2Runtime.dispose(),
    });
    return;
  }

  if (loaded.outcome !== ConfigLoadOutcome.OkV1) {
    throw new Error(loaded.reason || 'Could not parse community configuration');
  }
  const parsedV1 = parseAnyCommunityConfig(loaded.raw);
  config = parsedV1.config;
  applyCommunityChrome(config);

  pins = await openPins();
  storageKey = 'introducer-wrap:' + config.deploymentId;
  passkeyStorageKey = 'proxeny-passkey-wrap:' + config.deploymentId;
  sessionKey = 'proxeny-session:' + config.deploymentId;
  frontDoorStorageKey = 'proxeny-front-door:' + config.deploymentId;
  onboardingModeStorageKey = 'proxeny-onboarding-mode:' + config.deploymentId;
  try {
    const cachedOnboardingMode = localStorage.getItem(onboardingModeStorageKey);
    if ([OnboardingMode.InviteOnly, OnboardingMode.Manual].includes(cachedOnboardingMode)) {
      directoryOnboardingMode = cachedOnboardingMode;
    }
  } catch { /* Ignore unavailable localStorage cache. */ }
  try {
    const cachedFrontDoor = localStorage.getItem(frontDoorStorageKey);
    if (cachedFrontDoor) applyFrontDoor(JSON.parse(cachedFrontDoor));
  } catch { /* Ignore unavailable or malformed localStorage cache. */ }
  wireInfoDialog('how-it-works-dialog', ['auth-how-it-works', 'onboarding-how-it-works', 'membership-how-it-works'], 'how-it-works-close');
  wireInfoDialog('member-guide-dialog', ['open-guide-btn'], 'member-guide-close');
  byId('board-motd-dismiss')?.addEventListener('click', () => {
    if (currentMotd && config) {
      try { localStorage.setItem(motdDismissalKey(config.deploymentId, currentMotd), '1'); }
      catch { /* Ignore unavailable localStorage. */ }
    }
    byId('board-motd').hidden = true;
  });
  community = communityUi(config, working => {
    communityBusy = working;
    byId('lock').disabled = busy || communityBusy;
  }, () => void refresh('manual'), {
    onCopyChange: saved => {
      if (saved?.front_door) persistFrontDoor(saved.front_door);
      applyMemberCopy({
        copy_version: saved?.version,
        member_guide: saved?.member_guide,
        motd: saved?.motd,
      });
    },
    onOnboardingModeChange: mode => persistOnboardingMode(mode),
  });
  void refreshFrontDoor();
  byId('generate').disabled = false;
  if (byId('generate-in-person')) byId('generate-in-person').disabled = false;
  restoreButton.disabled = false;
  syncOnboardingControls();
  byId('save').hidden = !passwordUnlockEnabled();
  const nonStandaloneIos = isIosNonStandalone(browserEnv());
  const iosHint = byId('ios-install-hint');
  if (iosHint) iosHint.hidden = !nonStandaloneIos;
  const iosHomescreenCard = byId('ios-homescreen-card');
  if (iosHomescreenCard) iosHomescreenCard.hidden = !nonStandaloneIos;
  renderPasskeyControls();
  showUnlock();
  if (pendingInvite) {
    startOnboardingWizard();
  } else {
    let rawSession = null;
    try { rawSession = sessionStorage.getItem(sessionKey); }
    catch { /* Ignore unavailable sessionStorage. */ }
    const restored = parseTabSession(rawSession, config.manifestFingerprint);
    if (restored) {
      activate(restored.entropy, { persistence: restored.persistence, tab: 'restore' });
    }
  }

  if ('serviceWorker' in navigator) navigator.serviceWorker.register('./sw.js', { updateViaCache: 'none' }).catch(() => {});
}

export function startPwa(options = {}) {
  return initialize(options).catch(error => message('Could not load community settings. ' + error.message, true));
}
