import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';
import { entropyToMnemonic } from '@scure/bip39';
import { wordlist as englishWordlist } from '@scure/bip39/wordlists/english.js';
import qrcode from 'qrcode-generator';
import { pickRandomWrapBatchSlot } from '../../sdk/v2/client.mjs';
import { deriveReadToken } from '../../sdk/v2/crypto.mjs';
import { wasmNormalizeHandle, wasmValidateHandle } from '../../sdk/v2/wasm.mjs';
import {
  computeDirectAdmitSas,
  deriveAdminSigningActor,
  deriveModeratorSigningKeypairs,
  encodeDirectAdmitQr,
  parseDirectAdmitChallenge,
  parseDirectAdmitConfirm,
  resolvePersonaModeratorStatus,
} from './admin.mjs';
import {
  canGenerateNewPhrase,
  canUseInPersonDirectAdmit,
  canUseInviteCode,
  parseGuideBlocks,
  renderGuideBlocks,
  resolveAllowedUnlockMethods,
} from './guide.mjs';
import {
  checkHandleAvailability,
  deriveOnboardingView,
  HandleAvailability,
  isRetryablePeerWrapBatchError,
  OnboardingStep,
  resolveClaimRolloverMode,
} from './onboarding.mjs';
import {
  classifyPasskeyFailure,
  detectInAppBrowser,
  generateRandomHandle,
  inAppBrowserLabel,
  InAppBrowserKind,
  isIosNonStandalone,
  MIN_PASSPHRASE_LENGTH,
  passkeyApiAvailable,
  recoveryKeyFilename,
} from './passkey.mjs';
import { MAX_WRAPS_PER_OPEN, RolloverMode, selectUnwrappedPeerClaims } from './rollover.mjs';
import { createReportsQueueController } from './reports_ui.mjs';
import {
  isServerMutedPersona,
  mergeSeenObjectIds,
  parseTabSession,
  serializeTabSession,
  shouldAllowTabSession,
} from './unread.mjs';
import {
  createProtectedMemberVault,
  deriveRolloverPersonaKeypair,
  generateRecoveryMnemonic,
  parseInviteBundle,
  parseRecoveryMnemonic,
  RolloverHandleChoice,
  VaultStatus,
  VaultUnlockMethod,
} from './vault.mjs';

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [key, val] of Object.entries(attrs)) {
    if (val === undefined || val === null || val === false) continue;
    if (key === 'className') node.className = val;
    else if (key === 'textContent') node.textContent = val;
    else if (key === 'hidden') node.hidden = Boolean(val);
    else if (key.startsWith('on') && typeof val === 'function') {
      node.addEventListener(key.slice(2).toLowerCase(), val);
    } else {
      node.setAttribute(key, String(val));
    }
  }
  for (const child of Array.isArray(children) ? children : [children]) {
    if (child == null) continue;
    node.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
  }
  return node;
}

function buildStatusRow(text) {
  return el('div', { className: 'onboarding-status', role: 'status' }, [
    el('span', { className: 'onboarding-spinner', 'aria-hidden': 'true' }),
    el('span', { textContent: text }),
  ]);
}

function buildQrSvgNode(text) {
  const qr = qrcode(0, 'M');
  qr.addData(String(text));
  qr.make();
  const count = qr.getModuleCount();
  const margin = 4;
  const size = count + margin * 2;
  const svgNs = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(svgNs, 'svg');
  svg.setAttribute('viewBox', `0 0 ${size} ${size}`);
  svg.setAttribute('width', '168');
  svg.setAttribute('height', '168');
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', 'Directory ID QR code');
  const bg = document.createElementNS(svgNs, 'rect');
  bg.setAttribute('width', String(size));
  bg.setAttribute('height', String(size));
  bg.setAttribute('fill', '#ffffff');
  svg.appendChild(bg);
  let d = '';
  for (let r = 0; r < count; r += 1) {
    for (let c = 0; c < count; c += 1) {
      if (qr.isDark(r, c)) {
        d += `M${c + margin},${r + margin}h1v1h-1z`;
      }
    }
  }
  const path = document.createElementNS(svgNs, 'path');
  path.setAttribute('d', d);
  path.setAttribute('fill', '#111111');
  svg.appendChild(path);
  return svg;
}

function buildProgressMeter(stepIndex, labelText) {
  const spans = [];
  for (let i = 1; i <= 4; i += 1) {
    const cls = i < stepIndex ? 'is-done' : (i === stepIndex ? 'is-current' : '');
    spans.push(el('span', { className: cls }));
  }
  return el('div', { className: 'onboarding-progress' }, [
    el('div', { className: 'onboarding-meter', 'aria-hidden': 'true' }, spans),
    el('span', { className: 'eyebrow', textContent: labelText }),
  ]);
}

function readHashInvite() {
  try {
    const hash = window.location.hash || '';
    if (!hash.startsWith('#invite=')) return '';
    const value = hash;
    window.history?.replaceState?.(null, '', window.location.pathname + window.location.search);
    return value;
  } catch {
    return '';
  }
}

function detectBrowserContext() {
  const ua = typeof navigator !== 'undefined' ? navigator.userAgent : '';
  const maxTouchPoints = typeof navigator !== 'undefined' ? (navigator.maxTouchPoints ?? 0) : 0;
  const standalone = typeof navigator !== 'undefined' ? Boolean(navigator.standalone) : false;
  const matchStandalone = typeof window !== 'undefined' && typeof window.matchMedia === 'function'
    ? window.matchMedia('(display-mode: standalone)').matches
    : false;
  const inAppKind = detectInAppBrowser({ userAgent: ua, maxTouchPoints, standalone, matchStandalone });
  const iosNonStandalone = isIosNonStandalone({ userAgent: ua, maxTouchPoints, standalone, matchStandalone });
  const canShareFile = typeof navigator !== 'undefined' && typeof navigator.share === 'function';
  return { inAppKind, iosNonStandalone, canShareFile };
}

/**
 * Mounts the v1-parity Member Auth / Guided Invite Wizard / Passkey & Passphrase Vault /
 * and `4 Membership` controller backed by v2's `ownerEpoch`-fenced session.
 */
export function buildOnboardingCardRenderKey({
  view,
  vaultRecord,
  config,
  hasPendingInvite,
  inviteModeDismissed,
  quickUnlockPending,
  quickUnlockError,
  busyMessage,
  errorMessage,
  rolloverHandleChoice,
  directAdmitState,
  hasPasskey,
  hasPassphrase,
}) {
  return JSON.stringify({
    step: view?.step ?? null,
    targetEpoch: view?.targetEpoch ?? null,
    isBanned: Boolean(view?.isBanned),
    rolloverBlocked: Boolean(view?.rolloverSeparationBlocked),
    isZeroLead: Boolean(view?.isZeroLeadEpoch),
    hasBoardKey: Boolean(view?.boardKeyHex),
    claimSeq: view?.standing?.confirmedClaimSeq ?? null,
    ownedHandle: view?.standing?.ownedHandle ?? null,
    directoryId: view?.identity?.directoryId ?? null,
    personaPk: view?.identity?.personaPk0Hex ?? null,
    hasVault: Boolean(vaultRecord),
    backedUp: Boolean(vaultRecord?.backedUp),
    hasPendingInvite: Boolean(hasPendingInvite),
    inviteModeDismissed: Boolean(inviteModeDismissed),
    quickUnlockPending: Boolean(quickUnlockPending),
    quickUnlockError: quickUnlockError ?? null,
    busyMessage: busyMessage ?? null,
    errorMessage: errorMessage ?? null,
    rolloverHandleChoice: rolloverHandleChoice ?? null,
    directAdmitKey: directAdmitState
      ? `${directAdmitState.deploymentId ?? ''}|${directAdmitState.directoryId ?? ''}|${directAdmitState.sas ?? ''}|${directAdmitState.qrText ? 1 : 0}`
      : null,
    hasPasskey: Boolean(hasPasskey),
    hasPassphrase: Boolean(hasPassphrase),
    deploymentId: config?.deploymentId ?? null,
    communityName: config?.communityName ?? null,
    frontDoorCopy: config?.front_door_copy ?? null,
    onboardingMode: config?.onboardingMode ?? null,
  });
}

export async function waitForConfirmedHandle({
  syncFn,
  isConfirmedFn,
  maxAttempts = 10,
  delayMs = 2000,
  sleepFn = ms => new Promise(resolve => setTimeout(resolve, ms)),
  onWaiting = () => {},
}) {
  await syncFn();
  if (isConfirmedFn()) return true;
  onWaiting();
  for (let attempt = 1; attempt < maxAttempts; attempt += 1) {
    await sleepFn(delayMs);
    await syncFn();
    if (isConfirmedFn()) return true;
  }
  return false;
}

export function mountOnboardingController({
  rootEl,
  membershipRootEl = null,
  handleEl,
  lockBtnEl = null,
  getRuntime,
  getCommunitySettings = () => null,
  openQrScanner = null,
  onOpenHowItWorks = () => {},
  onStatusError = () => {},
  onStateChange = () => {},
}) {
  let activeVault = null;
  let activeSessionRef = null;
  let busyMessage = null;
  let errorMessage = null;
  let pendingModAcceptPkHex = null;
  let autoFocusedUnlockPassphrase = false;
  let sealPollTimer = null;
  const modReportsQueue = createReportsQueueController({
    getContext: () => buildContextSnapshot(),
    onChange: () => render(),
    onModerationApplied: async () => {
      await getRuntime()?.sync?.();
      render();
    },
  });
  let pauseCountdownTimer = null;
  let draftInvite = readHashInvite();
  let inviteModeDismissed = false;
  let quickUnlockPending = false;
  let quickUnlockError = null;
  let draftHandle = '';
  let rolloverHandleChoice = RolloverHandleChoice.KeepExisting;
  // Ephemeral in-person Direct-Admit handshake state: { deploymentId, directoryId, keypair, qrText, sas, draftChallenge, draftConfirm }
  let directAdmitState = null;
  let lastView = null;
  let resolvedHandles = null;
  let resolvedHandlesCacheKey = null;
  let resolveHandlesInFlight = null;
  let wrapRecoverAttemptedKey = null;
  let wrapRecoverInFlight = null;
  let adminKeyAttemptedKey = null;
  let adminKeyInFlight = null;
  let autoRedeemAttemptedInvite = null;
  let autoRedeemInFlight = null;
  let peerWrapAttemptedKey = null;
  let peerWrapInFlight = null;
  const usedPeerWrapSlotsByEpoch = new Map();
  let suppressCard = false;
  let showMembershipTab = false;
  let membershipMessage = null;
  let tabSessionRestoredFor = null;
  let lastRenderedCardKey = null;

  const browserCtx = detectBrowserContext();

  function onHashChange() {
    const nextInvite = readHashInvite();
    if (!nextInvite) return;
    draftInvite = nextInvite;
    inviteModeDismissed = false;
    errorMessage = null;
    render();
  }
  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    window.addEventListener('hashchange', onHashChange);
  }

  function tabSessionKey(config) {
    return config?.deploymentId ? `proxeny-v2-session:${config.deploymentId}` : null;
  }

  function persistTabSession(config, vault, entropyHex) {
    const key = tabSessionKey(config);
    if (!key || !config?.genesisHash || !vault) return;
    if (!shouldAllowTabSession({
      hasSavedPasskey: vault.hasSavedPasskey(),
      hasSavedPassphrase: vault.hasSavedPassphrase(),
    })) {
      clearTabSession(config);
      return;
    }
    if (typeof entropyHex !== 'string' || !entropyHex) return;
    try {
      sessionStorage.setItem(key, serializeTabSession({ entropyHex, genesisHash: config.genesisHash }));
    } catch { /* Ignore unavailable sessionStorage. */ }
  }

  function clearTabSession(config) {
    const key = tabSessionKey(config);
    if (!key) return;
    try { sessionStorage.removeItem(key); } catch { /* Ignore unavailable sessionStorage. */ }
  }

  function tryRestoreTabSession(vault, config) {
    const key = tabSessionKey(config);
    if (!key || !config?.genesisHash || vault.isUnlocked()) return;
    // Never bypass passkey or device passphrase unlock via sessionStorage.
    if (!shouldAllowTabSession({
      hasSavedPasskey: vault.hasSavedPasskey(),
      hasSavedPassphrase: vault.hasSavedPassphrase(),
    })) {
      clearTabSession(config);
      return;
    }
    if (tabSessionRestoredFor === key) return;
    tabSessionRestoredFor = key;
    try {
      const raw = sessionStorage.getItem(key);
      const parsed = parseTabSession(raw, config.genesisHash);
      if (!parsed) return;
      vault.unlockInMemory({
        version: 1,
        entropyHex: parsed.entropyHex,
        backedUp: true,
        boardKeys: {},
        handle: null,
        handleClaimSeq: null,
        mutedPks: [],
      });
    } catch { /* Ignore unavailable or invalid sessionStorage. */ }
  }

  function stopSealPoll() {
    if (sealPollTimer !== null) {
      window.clearInterval(sealPollTimer);
      sealPollTimer = null;
    }
  }

  function stopPauseCountdown() {
    if (pauseCountdownTimer !== null) {
      window.clearInterval(pauseCountdownTimer);
      pauseCountdownTimer = null;
    }
  }

  function formatPauseCountdown(remainingSecs) {
    const secs = Math.max(0, Math.ceil(Number(remainingSecs) || 0));
    const mins = Math.floor(secs / 60);
    const rem = secs % 60;
    return mins > 0 ? `${mins}m ${String(rem).padStart(2, '0')}s` : `${rem}s`;
  }

  function computePauseRemainingSecs(session) {
    const info = session?.getOpenLeaseInfo?.();
    if (!info || typeof info.lastActiveAtSec !== 'number' || typeof info.ttlSecs !== 'number') {
      return null;
    }
    const now = Math.floor(Date.now() / 1000);
    return Math.max(0, info.lastActiveAtSec + info.ttlSecs - now + 1);
  }

  async function ensureVault(runtime) {
    const session = runtime?.session;
    if (!session || !runtime?.config) {
      activeVault = null;
      activeSessionRef = null;
      directAdmitState = null;
      return null;
    }
    if (activeSessionRef === session && activeVault) {
      return activeVault;
    }
    const rawVault = createProtectedMemberVault({
      config: runtime.config,
      readPasskeyEnvelope: () => session.readPasskeyEnvelope(),
      savePasskeyEnvelope: (prev, next) => session.savePasskeyEnvelope(prev, next),
      readPassphraseEnvelope: () => session.readPassphraseEnvelope(),
      savePassphraseEnvelope: (prev, next) => session.savePassphraseEnvelope(prev, next),
      readVaultEnvelope: () => session.readVaultEnvelope(),
      saveVaultEnvelope: (prev, next) => session.saveVaultEnvelope(prev, next),
    });
    const vault = {
      ...rawVault,
      async enablePasskey(opts) {
        const res = await rawVault.enablePasskey(opts);
        if (res.status === VaultStatus.Saved) {
          clearTabSession(runtime.config);
        }
        return res;
      },
      async enablePassphrase(passphrase) {
        const res = await rawVault.enablePassphrase(passphrase);
        if (res.status === VaultStatus.Saved) {
          clearTabSession(runtime.config);
        }
        return res;
      },
      async save(nextRecord) {
        const res = await rawVault.save(nextRecord);
        const latest = rawVault.getCached();
        if (res.status === VaultStatus.Saved && latest?.backedUp) {
          persistTabSession(runtime.config, rawVault, latest.entropyHex);
        }
        return res;
      },
    };
    await vault.inspectSavedMethods();
    tryRestoreTabSession(vault, runtime.config);
    activeVault = vault;
    activeSessionRef = session;
    return vault;
  }

  async function ensureResolvedHandles(runtime, { force = false } = {}) {
    const session = runtime?.session;
    const config = runtime?.config;
    const protocolState = session?.getState?.();
    const vaultRecord = activeVault?.getCached?.();
    if (!session || !config || !protocolState || !vaultRecord) {
      resolvedHandles = null;
      resolvedHandlesCacheKey = null;
      return null;
    }
    const targetEpoch = protocolState.liveEpoch ?? protocolState.latestEpoch ?? null;
    if (targetEpoch == null) return null;
    const boardKeyHex = vaultRecord.boardKeys?.[String(targetEpoch)] ?? null;
    if (!boardKeyHex) {
      resolvedHandles = null;
      resolvedHandlesCacheKey = null;
      return null;
    }
    const cacheKey = `${config.deploymentId}:${String(targetEpoch)}:${String(protocolState.treeSize)}:${String(protocolState.names?.size ?? 0)}`;
    if (!force && resolvedHandles && resolvedHandlesCacheKey === cacheKey) {
      return resolvedHandles;
    }
    if (resolveHandlesInFlight && !force) {
      return resolveHandlesInFlight;
    }
    const boardKey = hexToBytes(boardKeyHex);
    const ep = BigInt(targetEpoch);
    const readCred = { kind: 'read-token', token: deriveReadToken(boardKey, config.deploymentId, ep) };
    const run = session.resolveHandles({ epoch: ep, boardKey, credential: readCred })
      .then(result => {
        resolvedHandles = result;
        resolvedHandlesCacheKey = cacheKey;
        return result;
      })
      .finally(() => {
        if (resolveHandlesInFlight === run) {
          resolveHandlesInFlight = null;
        }
      });
    resolveHandlesInFlight = run;
    return run;
  }

  async function tryRecoverBoardKeyFromWrap(runtime, view, vaultRecord) {
    const session = runtime?.session;
    const config = runtime?.config;
    const protocolState = session?.getState?.();
    if (!session || !config || !vaultRecord || !view?.targetEpoch) {
      return false;
    }
    const ep = BigInt(view.targetEpoch);
    const entropy = hexToBytes(vaultRecord.entropyHex);

    // If this member is an active Admin, unwrap K_board(e) directly from OpenEpoch's AdminWrap.
    if (protocolState) {
      const adminInfo = deriveAdminSigningActor({
        entropy,
        deploymentId: config.deploymentId,
        adminSet: protocolState.adminSet,
      });
      if (adminInfo.isAdmin) {
        try {
          const bk = await session.unwrapAdminEpochKey({ epoch: ep, entropy });
          const nextBoardKeys = { ...vaultRecord.boardKeys, [view.targetEpoch]: bytesToHex(bk) };
          if (typeof protocolState.unwrapBackchainKeys === 'function') {
            try {
              const chain = protocolState.unwrapBackchainKeys(ep, bk);
              for (const [kEp, kBytes] of chain.entries()) {
                nextBoardKeys[String(kEp)] = bytesToHex(kBytes);
              }
            } catch { /* Keep current epoch key. */ }
          }
          const saved = await activeVault.save({
            ...vaultRecord,
            boardKeys: nextBoardKeys,
            ...(view.standing?.confirmedClaimSeq ? { handleClaimSeq: view.standing.confirmedClaimSeq } : {}),
          });
          if (saved.status !== VaultStatus.Saved) {
            throw new Error(`Could not save administrator term key (${saved.status})`);
          }
          await ensureResolvedHandles(runtime, { force: true });
          return true;
        } catch {
          // Fall through to wrap batch recovery if admin wrap is unavailable.
        }
      }
    }

    if (!view?.standing?.confirmedClaimSeq) {
      return false;
    }
    const claimSeq = BigInt(view.standing.confirmedClaimSeq);
    // Reuse any held board key within the Coordinator's read-token window to avoid PoW during rollover.
    let priorCredential;
    const heldEpochs = Object.entries(vaultRecord.boardKeys ?? {})
      .filter(([, hex]) => typeof hex === 'string' && hex.length === 64)
      .sort((a, b) => (BigInt(b[0]) > BigInt(a[0]) ? 1 : -1));
    if (heldEpochs.length > 0) {
      const [priorEpStr, priorKeyHex] = heldEpochs[0];
      priorCredential = {
        kind: 'read-token',
        token: deriveReadToken(hexToBytes(priorKeyHex), config.deploymentId, BigInt(priorEpStr)),
      };
    }
    const result = await session.fetchWrapForClaim({
      epoch: ep,
      claimSeq,
      entropy,
      ...(priorCredential ? { credential: priorCredential } : {}),
    });
    if (result?.status !== 'found' || !(result.boardKey instanceof Uint8Array)) {
      return false;
    }
    const nextBoardKeys = { ...vaultRecord.boardKeys, [view.targetEpoch]: bytesToHex(result.boardKey) };
    if (result.boardKeys instanceof Map) {
      for (const [kEp, kBytes] of result.boardKeys.entries()) {
        if (kBytes instanceof Uint8Array && kBytes.length === 32) {
          nextBoardKeys[String(kEp)] = bytesToHex(kBytes);
        }
      }
    }
    const saved = await activeVault.save({
      ...vaultRecord,
      boardKeys: nextBoardKeys,
      handleClaimSeq: view.standing.confirmedClaimSeq,
    });
    if (saved.status !== VaultStatus.Saved) {
      throw new Error(`Could not save unwrapped board key (${saved.status})`);
    }
    await ensureResolvedHandles(runtime, { force: true });
    return true;
  }

  async function deliverPeerWrapsForEpoch(runtime, view, vaultRecord, { maxCount = MAX_WRAPS_PER_OPEN } = {}) {
    const session = runtime?.session;
    const config = runtime?.config;
    const protocolState = session?.getState?.();
    if (!session || !config || !protocolState || !vaultRecord || !view?.targetEpoch || !view?.boardKeyHex) {
      return { wrappedCount: 0, reason: 'not_ready' };
    }
    const ep = BigInt(view.targetEpoch);
    const epStr = String(ep);
    const boardKey = hexToBytes(view.boardKeyHex);
    const credential = { kind: 'read-token', token: deriveReadToken(boardKey, config.deploymentId, ep) };

    const progress = session.getProgress?.();
    const openId = session.getEffectiveOpenId?.();
    const alreadyUsed = progress?.peerWrapEpoch === epStr && progress?.peerWrapSessionId === openId
      ? (progress.peerWrapsInSession ?? 0)
      : 0;
    const remainingBudget = Math.max(0, MAX_WRAPS_PER_OPEN - alreadyUsed);
    if (remainingBudget < 1) {
      return { wrappedCount: 0, reason: 'session_cap_reached' };
    }

    const bitmapResp = await session.fetchWrapBitmap({ epoch: ep, credential });
    const claimSeqs = selectUnwrappedPeerClaims({
      protocolState,
      epoch: ep,
      bitmapBytes: bitmapResp.bitmap,
      excludeClaimSeq: view.standing?.confirmedClaimSeq ?? null,
      maxCount: Math.min(maxCount, remainingBudget),
    });
    if (claimSeqs.length === 0) {
      return { wrappedCount: 0, reason: 'none_pending' };
    }

    let usedSlots = usedPeerWrapSlotsByEpoch.get(epStr);
    if (!usedSlots) {
      usedSlots = new Set();
      usedPeerWrapSlotsByEpoch.set(epStr, usedSlots);
    }
    const entropy = hexToBytes(vaultRecord.entropyHex);
    while (usedSlots.size < 16) {
      const batchSlot = pickRandomWrapBatchSlot(usedSlots);
      usedSlots.add(batchSlot);
      try {
        await session.uploadMemberWrapBatch({
          epoch: ep,
          batchSlot,
          claimSeqs,
          boardKey,
          entropy,
          credential,
        });
        return { wrappedCount: claimSeqs.length, reason: 'uploaded' };
      } catch (err) {
        if (isRetryablePeerWrapBatchError(err)) {
          if (usedSlots.size < 16) {
            continue;
          }
          return { wrappedCount: 0, reason: 'slots_exhausted' };
        }
        throw err;
      }
    }
    return { wrappedCount: 0, reason: 'slots_exhausted' };
  }

  function setBusy(label) {
    busyMessage = label;
    render();
  }

  function formatOnboardingError(err) {
    const raw = err?.message || String(err);
    if (/BanChunkCheck|ForceNotEqual/u.test(raw)) {
      return 'This membership is on the community ban list and cannot enroll in this term.';
    }
    return raw;
  }

  async function runBusy(label, fn) {
    busyMessage = label;
    errorMessage = null;
    render();
    try {
      await fn(setBusy);
    } catch (err) {
      errorMessage = formatOnboardingError(err);
      onStatusError(errorMessage);
    } finally {
      busyMessage = null;
      render();
    }
  }

  function buildInAppBanner(inviteText) {
    if (browserCtx.inAppKind === InAppBrowserKind.None) return null;
    const label = inAppBrowserLabel(browserCtx.inAppKind);
    return el('div', { className: 'notice onboarding-webview-banner', role: 'status' }, [
      el('p', {
        textContent: `Opened inside ${label}. For Face ID / passkeys and persistent storage, copy this link and open it in Safari or your main browser.`,
      }),
      inviteText
        ? el('button', {
          type: 'button',
          className: 'secondary compact',
          textContent: 'Copy invitation link',
          onClick: () => void navigator.clipboard?.writeText?.(window.location.origin + window.location.pathname + window.location.search + inviteText).catch(() => {}),
        })
        : null,
    ]);
  }

  function renderMembershipPanel({ view, vaultRecord, config, runtime }) {
    if (!membershipRootEl) return;
    if (!showMembershipTab || !vaultRecord || !view || view.step === OnboardingStep.SessionNotReady) {
      membershipRootEl.hidden = true;
      membershipRootEl.replaceChildren();
      return;
    }

    membershipRootEl.hidden = false;
    const disabled = Boolean(busyMessage);
    const hasPasskey = activeVault?.hasSavedPasskey?.() ?? false;
    const hasPassphrase = activeVault?.hasSavedPassphrase?.() ?? false;
    const unlockMethod = activeVault?.getUnlockMethod?.() ?? VaultUnlockMethod.MemoryOnly;
    const mnemonic = entropyToMnemonic(hexToBytes(vaultRecord.entropyHex), englishWordlist);
    const mutedPks = vaultRecord.mutedPks ?? [];

    // Resolve muted PKs to handles where known.
    const handleByPk = new Map();
    if (resolvedHandles?.owners instanceof Map) {
      for (const [h, owner] of resolvedHandles.owners.entries()) {
        if (owner?.personaPk instanceof Uint8Array) {
          handleByPk.set(bytesToHex(owner.personaPk).toLowerCase(), h);
        }
      }
    }

    const passphraseInput = el('input', {
      id: 'membership-passphrase',
      type: 'password',
      minlength: String(MIN_PASSPHRASE_LENGTH),
      autocomplete: 'new-password',
      placeholder: `At least ${MIN_PASSPHRASE_LENGTH} characters`,
    });

    const inviteInput = el('input', {
      id: 'membership-invite-input',
      type: 'text',
      autocomplete: 'off',
      spellcheck: 'false',
      placeholder: 'Paste an invitation link or JSON bundle',
    });

    const protocolState = runtime?.session?.getState?.() ?? null;
    const modStatus = resolvePersonaModeratorStatus({
      protocolState,
      personaPkHex: view.identity?.personaPk0Hex,
    });
    if (modStatus.isAccepted || modStatus.isActive) {
      pendingModAcceptPkHex = null;
    }
    const modAcceptPending = Boolean(
      pendingModAcceptPkHex
      && pendingModAcceptPkHex === view.identity?.personaPk0Hex
      && !modStatus.isAccepted
      && !modStatus.isActive,
    );
    const isServerMuted = isServerMutedPersona({
      protocolState,
      personaPkHex: view.identity?.personaPk0Hex,
    });
    const isBanned = Boolean(view.standing?.bannedInEpoch);
    const modStatusLabel = modStatus.isActive
      ? 'Active moderator'
      : (modStatus.isAccepted
        ? 'Eligible to moderate'
        : (modAcceptPending ? 'Confirming (~15s)…' : 'Not registered'));

    const unlockPolicy = resolveAllowedUnlockMethods(config?.unlockMethods);
    const onboardingMode = config?.onboardingMode ?? 'InviteAndQr';
    const allowInPerson = canUseInPersonDirectAdmit({ onboardingMode });
    const allowInvite = canUseInviteCode({ onboardingMode });
    const liveSettings = getCommunitySettings();
    const guideTitle = liveSettings?.guideTitle || 'Community guide';
    const guideBlocks = parseGuideBlocks(liveSettings?.guideBody ?? config?.member_guide ?? '');
    const guideCard = guideBlocks.length > 0
      ? (() => {
        const prose = el('div', { className: 'community-prose' });
        renderGuideBlocks(prose, guideBlocks);
        return el('section', { className: 'card', id: 'membership-guide-card' }, [
          el('div', { className: 'panel-head' }, [el('h3', { textContent: guideTitle })]),
          el('div', { className: 'panel-body' }, [prose]),
        ]);
      })()
      : null;

    const isAdminForReports = Boolean(
      vaultRecord && config && protocolState
      && deriveAdminSigningActor({
        entropy: hexToBytes(vaultRecord.entropyHex),
        deploymentId: config.deploymentId,
        adminSet: protocolState.adminSet,
      }).isAdmin,
    );
    const modReportsCard = (modStatus.isActive && !isAdminForReports)
      ? modReportsQueue.buildSection()
      : null;

    const leftStack = el('div', { className: 'panel-stack' }, [
      modReportsCard,
      guideCard,
      el('section', { className: 'card' }, [
        el('div', { className: 'panel-head' }, [el('h3', { textContent: 'Community handle' })]),
        el('div', { className: 'panel-body stack' }, [
          el('div', { className: 'field-row' }, [
            el('span', { className: 'eyebrow', textContent: 'Active handle' }),
            el('strong', {
              textContent: view.handleCollision
                ? 'Handle collision'
                : (view.handle ? `@${view.handle}` : 'Unnamed persona'),
            }),
          ]),
          el('div', { className: 'field-row' }, [
            el('span', { className: 'eyebrow', textContent: 'Unlock session' }),
            el('span', {
              className: 'badge neutral',
              textContent: unlockMethod === VaultUnlockMethod.Passkey
                ? 'Passkey'
                : (unlockMethod === VaultUnlockMethod.Passphrase
                  ? 'Passphrase'
                  : (hasPasskey || hasPassphrase ? 'Tab session' : 'In-memory only')),
            }),
          ]),
          el('div', { className: 'stack divider' }, [
            el('div', { className: 'field-row' }, [
              el('span', { className: 'eyebrow', textContent: 'Moderator eligibility' }),
              el('span', {
                className: `badge ${modStatus.isActive || modStatus.isAccepted ? 'standing' : 'neutral'}`,
                textContent: modStatusLabel,
              }),
            ]),
            !modStatus.isAccepted && !modAcceptPending && view.standing?.confirmedClaimSeq
              ? el('div', { className: 'actions' }, [
                el('button', {
                  id: 'btn-submit-mod-accept',
                  type: 'button',
                  className: 'secondary compact',
                  disabled,
                  textContent: 'Register as eligible moderator',
                  onClick: () => void runBusy('Registering moderator eligibility…', async () => {
                    const modKeys = deriveModeratorSigningKeypairs(view.identity.personaSeed0, config.deploymentId);
                    await runtime.session.submitModAccept({
                      personaSeed: view.identity.personaSeed0,
                      moderator: modKeys,
                    });
                    pendingModAcceptPkHex = view.identity.personaPk0Hex;
                    await runtime.sync();
                    const freshModStatus = resolvePersonaModeratorStatus({
                      protocolState: runtime?.session?.getState?.() ?? null,
                      personaPkHex: view.identity.personaPk0Hex,
                    });
                    if (freshModStatus.isAccepted || freshModStatus.isActive) {
                      pendingModAcceptPkHex = null;
                      membershipMessage = 'You are now registered as an eligible moderator. An administrator can appoint you.';
                    } else {
                      membershipMessage = 'Moderator eligibility submitted. Confirming shortly (~15s)…';
                    }
                  }),
                }),
              ])
              : (modAcceptPending
                ? el('p', {
                  id: 'mod-accept-pending-hint',
                  className: 'hint',
                  textContent: 'Confirming your moderator eligibility (~15s)…',
                })
                : null),
          ]),
        ]),
      ]),

      el('section', { className: 'card' }, [
        el('div', { className: 'panel-head' }, [el('h3', { textContent: 'Device protection & identity' })]),
        el('div', { className: 'panel-body stack' }, [
          unlockPolicy.allowPasskey
            ? el('div', { className: 'stack' }, [
              el('div', { className: 'field-row' }, [
                el('span', { className: 'eyebrow', textContent: 'Passkey unlock' }),
                el('span', {
                  className: `badge ${hasPasskey ? 'standing' : 'neutral'}`,
                  textContent: hasPasskey ? 'Configured' : 'Not configured',
                }),
              ]),
              el('p', {
                className: 'hint',
                textContent: 'Wrap your recovery phrase locally with Face ID, Touch ID, or a platform passkey (WebAuthn PRF). Nothing is sent to any server.',
              }),
              el('div', { className: 'actions' }, [
                el('button', {
                  id: 'btn-save-passkey',
                  type: 'button',
                  className: 'compact',
                  disabled: disabled || !passkeyApiAvailable(),
                  textContent: hasPasskey ? 'Replace passkey' : 'Save with Face ID / passkey',
                  onClick: () => void runBusy('Creating local passkey…', async () => {
                    const res = await activeVault.enablePasskey();
                    if (res.status !== VaultStatus.Saved) {
                      throw new Error(`Could not save passkey (${res.status})`);
                    }
                    membershipMessage = 'Passkey unlock enabled on this device.';
                  }),
                }),
                hasPasskey
                  ? el('button', {
                    id: 'btn-remove-passkey',
                    type: 'button',
                    className: 'danger compact',
                    disabled,
                    textContent: 'Remove passkey',
                    onClick: () => void runBusy('Removing passkey…', async () => {
                      const res = await activeVault.removePasskey();
                      if (res.status !== VaultStatus.Saved) {
                        throw new Error(`Could not remove passkey (${res.status})`);
                      }
                      membershipMessage = 'Passkey removed from this device.';
                    }),
                  })
                  : null,
              ]),
            ])
            : null,

          unlockPolicy.allowPassword
            ? el('form', {
              className: 'stack divider',
              onSubmit: ev => {
                ev.preventDefault();
                if (disabled) return;
                void runBusy('Encrypting with device passphrase…', async () => {
                  const res = await activeVault.enablePassphrase(passphraseInput.value);
                  if (res.status !== VaultStatus.Saved) {
                    throw new Error(`Could not save passphrase (${res.status})`);
                  }
                  passphraseInput.value = '';
                  membershipMessage = 'Device passphrase saved.';
                });
              },
            }, [
              el('div', { className: 'field-row' }, [
                el('span', { className: 'eyebrow', textContent: 'Device passphrase' }),
                el('span', {
                  className: `badge ${hasPassphrase ? 'standing' : 'neutral'}`,
                  textContent: hasPassphrase ? 'Configured' : 'Not configured',
                }),
              ]),
              el('label', {}, [
                hasPassphrase ? 'Change device passphrase' : 'Save with a device passphrase (optional)',
                passphraseInput,
              ]),
              el('div', { className: 'actions' }, [
                el('button', {
                  id: 'btn-save-passphrase',
                  type: 'submit',
                  className: 'secondary compact',
                  disabled,
                  textContent: hasPassphrase ? 'Update passphrase' : 'Save passphrase',
                }),
                hasPassphrase
                  ? el('button', {
                    id: 'btn-remove-passphrase',
                    type: 'button',
                    className: 'danger compact',
                    disabled,
                    textContent: 'Remove passphrase',
                    onClick: () => void runBusy('Removing saved passphrase…', async () => {
                      const res = await activeVault.removePassphrase();
                      if (res.status !== VaultStatus.Saved) {
                        throw new Error(`Could not remove passphrase (${res.status})`);
                      }
                      membershipMessage = 'Saved passphrase removed.';
                    }),
                  })
                  : null,
              ]),
            ])
            : null,

          allowInPerson
            ? el('details', { className: 'divider' }, [
              el('summary', { textContent: 'Show Directory ID & QR for in-person registration' }),
              el('div', { className: 'stack details-body' }, [
                el('div', { className: 'auth-key-qr' }, [buildQrSvgNode(view.identity.directoryId)]),
                el('code', { className: 'wrap', textContent: view.identity.directoryId }),
                el('div', { className: 'actions' }, [
                  el('button', {
                    type: 'button',
                    className: 'secondary compact',
                    textContent: 'Copy Directory ID',
                    onClick: () => void navigator.clipboard?.writeText?.(view.identity.directoryId).catch(() => {}),
                  }),
                ]),
              ]),
            ])
            : null,

          mutedPks.length > 0
            ? el('div', { className: 'stack divider' }, [
              el('span', { className: 'eyebrow', textContent: `Muted handles (${mutedPks.length})` }),
              ...mutedPks.map(pk => {
                const label = handleByPk.has(pk) ? `@${handleByPk.get(pk)}` : `key:${pk.slice(0, 10)}…`;
                return el('div', { className: 'field-row' }, [
                  el('span', { className: 'mono', textContent: label }),
                  el('button', {
                    type: 'button',
                    className: 'ghost compact',
                    disabled,
                    textContent: 'Unmute',
                    onClick: () => void runBusy(`Unmuting ${label}…`, async () => {
                      const nextMuted = mutedPks.filter(m => m !== pk);
                      const saved = await activeVault.save({ ...vaultRecord, mutedPks: nextMuted });
                      if (saved.status !== VaultStatus.Saved) {
                        throw new Error(`Could not update mute list (${saved.status})`);
                      }
                    }),
                  }),
                ]);
              }),
            ])
            : null,

          allowInvite
            ? el('div', { className: 'stack divider' }, [
              el('label', {}, [
                'Apply an invitation link or bundle',
                el('div', { className: 'input-action' }, [
                  inviteInput,
                  el('button', {
                    type: 'button',
                    className: 'secondary compact',
                    disabled,
                    textContent: 'Redeem',
                    onClick: () => void runBusy('Verifying invitation…', async () => {
                      const bundle = parseInviteBundle(inviteInput.value);
                      const { boardKey, mintEpoch } = await runtime.session.claimInviteAndAck({
                        epoch: BigInt(view.targetEpoch),
                        code: bundle.code,
                        cert: bundle.cert,
                        entropy: hexToBytes(vaultRecord.entropyHex),
                        expectedDirectoryId: BigInt(view.identity.directoryId),
                      });
                      const saved = await activeVault.save({
                        ...vaultRecord,
                        boardKeys: {
                          ...vaultRecord.boardKeys,
                          [String(mintEpoch)]: bytesToHex(boardKey),
                          [view.targetEpoch]: bytesToHex(boardKey),
                        },
                      });
                      if (saved.status !== VaultStatus.Saved) {
                        throw new Error(`Could not save board key (${saved.status})`);
                      }
                      inviteInput.value = '';
                      await runtime.sync();
                      membershipMessage = 'Invitation applied.';
                    }),
                  }),
                ]),
              ]),
              el('p', {
                className: 'hint',
                textContent: 'Useful if an invitation link opened in Safari instead of your installed Home Screen app.',
              }),
            ])
            : null,
        ]),
      ]),

      browserCtx.iosNonStandalone
        ? el('section', { className: 'card' }, [
          el('div', { className: 'panel-head' }, [el('h3', { textContent: 'Add to Home Screen (optional)' })]),
          el('div', { className: 'panel-body' }, [
            el('p', {
              className: 'hint',
              textContent: 'Tap the Safari Share button and choose Add to Home Screen for one-tap app access. Keep your recovery phrase handy first — Home Screen apps keep separate browser storage on iPhone.',
            }),
          ]),
        ])
        : null,
    ]);

    const treeSize = runtime?.session?.getState?.()?.treeSize;
    const rightCard = el('section', { className: 'card' }, [
      el('div', { className: 'panel-head' }, [el('h3', { textContent: 'Membership record' })]),
      el('div', { className: 'panel-body stack' }, [
        el('div', { className: 'field-row' }, [
          el('span', { className: 'eyebrow', textContent: 'Current term' }),
          el('strong', { textContent: `Term ${view.targetEpoch}` }),
        ]),
        el('div', { className: 'field-row' }, [
          el('span', { className: 'eyebrow', textContent: 'Standing' }),
          el('span', {
            id: 'membership-standing-badge',
            className: `badge ${isBanned || isServerMuted ? 'danger' : (view.standing.confirmedClaimSeq ? 'standing' : 'neutral')}`,
            textContent: isBanned
              ? 'Suspended (banned)'
              : (isServerMuted
                ? 'Muted by moderation'
                : (view.standing.confirmedClaimSeq ? 'Active on roll' : 'Pending')),
          }),
        ]),
        isServerMuted
          ? el('p', {
            id: 'membership-server-muted-notice',
            className: 'notice error',
            role: 'status',
            textContent: 'Your handle is currently muted by moderation. You can read boards and messages, but posting is disabled until a moderator unmutes you.',
          })
          : null,
        el('div', { className: 'field-row' }, [
          el('span', { className: 'eyebrow', textContent: 'Community key' }),
          el('strong', { textContent: view.boardKeyHex ? 'Verified' : 'Awaiting wrap' }),
        ]),
        el('div', { className: 'field-row' }, [
          el('span', { className: 'eyebrow', textContent: 'Verified log entries' }),
          el('code', { textContent: treeSize != null ? String(treeSize) : '—' }),
        ]),
        el('div', { className: 'actions' }, [
          el('button', {
            id: 'btn-sync-now',
            type: 'button',
            className: 'secondary compact',
            disabled,
            textContent: 'Check now',
            onClick: () => void runBusy('Checking for updates…', async () => {
              await runtime.sync();
              await ensureResolvedHandles(runtime, { force: true });
            }),
          }),
          view.boardKeyHex && view.standing?.confirmedClaimSeq
            ? el('button', {
              id: 'btn-help-peer-wraps',
              type: 'button',
              className: 'secondary compact',
              disabled,
              textContent: 'Deliver term key to new members',
              onClick: () => void runBusy('Checking new members & preparing encrypted term key…', async () => {
                const res = await deliverPeerWrapsForEpoch(runtime, view, vaultRecord);
                if (res.wrappedCount > 0) {
                  membershipMessage = `Delivered this term’s encrypted community key to ${res.wrappedCount} member${res.wrappedCount === 1 ? '' : 's'}.`;
                } else if (res.reason === 'session_cap_reached') {
                  membershipMessage = `Already delivered the maximum ${MAX_WRAPS_PER_OPEN} term keys for this session.`;
                } else if (res.reason === 'slots_exhausted') {
                  membershipMessage = 'All term-key delivery slots for this term have already been used.';
                } else {
                  membershipMessage = 'All active members in this term already have the community key.';
                }
              }),
            })
            : null,
        ]),
        el('details', { className: 'divider' }, [
          el('summary', { textContent: 'View 12-word recovery phrase' }),
          el('div', { className: 'stack details-body' }, [
            el('p', {
              className: 'hint',
              textContent: 'Keep these 12 words private. Anyone with them can recover your membership on another device.',
            }),
            el('ol', { className: 'words onboarding-words' }, mnemonic.split(' ').map(w => el('li', { textContent: w }))),
            el('div', { className: 'actions' }, [
              el('button', {
                type: 'button',
                className: 'secondary compact',
                textContent: 'Copy recovery phrase',
                onClick: () => void navigator.clipboard?.writeText?.(mnemonic).catch(() => {}),
              }),
            ]),
          ]),
        ]),
      ]),
    ]);

    const children = [
      el('div', { className: 'view-head' }, [
        el('div', {}, [
          el('span', {
            className: 'eyebrow',
            textContent: config?.features?.jobs ? '05 / Standing and terms' : '04 / Standing and terms',
          }),
          el('h2', { textContent: 'Membership' }),
        ]),
        el('div', { className: 'view-actions' }, [
          el('span', { className: 'eyebrow', textContent: `Term ${view.targetEpoch}` }),
          el('button', {
            type: 'button',
            className: 'ghost compact',
            textContent: 'How does this work?',
            onClick: () => onOpenHowItWorks(),
          }),
        ]),
      ]),
    ];

    if (membershipMessage) {
      children.push(el('p', { className: 'notice', role: 'status', textContent: membershipMessage }));
    }
    if (errorMessage) {
      children.push(el('p', { className: 'notice error', role: 'alert', textContent: errorMessage }));
    }
    if (busyMessage) {
      children.push(buildStatusRow(busyMessage));
    }
    children.push(el('div', { className: 'panel-grid' }, [leftStack, rightCard]));

    membershipRootEl.replaceChildren(...children);
  }

  function render() {
    if (!rootEl) return;
    const runtime = getRuntime();
    const session = runtime?.session ?? null;
    const config = runtime?.config ?? null;
    const posture = runtime?.getPosture?.() ?? null;
    const protocolState = session?.getState?.() ?? null;
    const progress = session?.getProgress?.() ?? null;
    const vaultRecord = activeVault?.getCached?.() ?? null;

    const view = deriveOnboardingView({
      deploymentId: config?.deploymentId ?? '',
      initialEpoch: BigInt(config?.genesis?.initial_epoch ?? 1),
      vault: vaultRecord,
      protocolState,
      progress,
      sessionPosture: posture,
      resolvedHandles,
      effectiveOpenId: session?.getEffectiveOpenId?.() ?? null,
    });
    lastView = view;

    if (handleEl) {
      handleEl.textContent = view.handle ? `@${view.handle}` : '';
      handleEl.hidden = !view.handle;
    }
    if (lockBtnEl) {
      lockBtnEl.hidden = !vaultRecord || view.step === OnboardingStep.SessionNotReady;
    }

    const adminInfo = (vaultRecord && config && protocolState)
      ? deriveAdminSigningActor({
        entropy: hexToBytes(vaultRecord.entropyHex),
        deploymentId: config.deploymentId,
        adminSet: protocolState.adminSet,
      })
      : { isAdmin: false, index: -1, actor: null, ed25519PkHex: null };

    if (
      adminInfo.isAdmin
      && !view.boardKeyHex
      && view.targetEpoch
      && !busyMessage
      && !adminKeyInFlight
    ) {
      const adminAttemptKey = `${config.deploymentId}:${view.targetEpoch}`;
      if (adminKeyAttemptedKey !== adminAttemptKey) {
        adminKeyAttemptedKey = adminAttemptKey;
        adminKeyInFlight = runBusy('Unwrapping administrator term key…', async () => {
          const bk = await session.unwrapAdminEpochKey({
            epoch: BigInt(view.targetEpoch),
            entropy: hexToBytes(vaultRecord.entropyHex),
          });
          const saved = await activeVault.save({
            ...vaultRecord,
            boardKeys: { ...vaultRecord.boardKeys, [view.targetEpoch]: bytesToHex(bk) },
          });
          if (saved.status !== VaultStatus.Saved) {
            throw new Error(`Could not save administrator term key (${saved.status})`);
          }
          await ensureResolvedHandles(runtime, { force: true });
        }).finally(() => {
          adminKeyInFlight = null;
        });
      }
    }

    onStateChange({ view, resolvedHandles, vaultRecord, unlocked: Boolean(vaultRecord), admin: adminInfo });

    if (view.step === OnboardingStep.SessionNotReady) {
      stopSealPoll();
      stopPauseCountdown();
      runtime?.setLeaseRenewalPaused?.(false);
      rootEl.hidden = true;
      rootEl.replaceChildren();
      lastRenderedCardKey = null;
      renderMembershipPanel({ view, vaultRecord: null, config, runtime });
      return;
    }

    // Pause background lease heartbeats & periodic sync while waiting out RolloverSeparation
    // so an open tab does not indefinitely slide its own 5-minute open-lease TTL forward.
    if (view.rolloverSeparationBlocked) {
      runtime?.setLeaseRenewalPaused?.(true);
      if (pauseCountdownTimer === null) {
        pauseCountdownTimer = window.setInterval(() => {
          if (busyMessage) return;
          const rt = getRuntime();
          const sess = rt?.session;
          const rem = computePauseRemainingSecs(sess);
          if (rem !== null && rem <= 0 && typeof sess?.tryRotateExpiredOpenLease === 'function') {
            void sess.tryRotateExpiredOpenLease()
              .then(res => {
                if (res?.rotated) {
                  stopPauseCountdown();
                  rt?.setLeaseRenewalPaused?.(false);
                }
                render();
              })
              .catch(() => {});
          } else {
            const label = document.getElementById('privacy-pause-countdown');
            if (label && rem !== null) {
              label.textContent = `Fresh session ready in ${formatPauseCountdown(rem)}…`;
            }
          }
        }, 1000);
      }
    } else {
      stopPauseCountdown();
      runtime?.setLeaseRenewalPaused?.(false);
    }

    let modAcceptAwaitingCheckpoint = false;
    if (pendingModAcceptPkHex && view.identity?.personaPk0Hex === pendingModAcceptPkHex) {
      const currentModStatus = resolvePersonaModeratorStatus({
        protocolState: runtime?.session?.getState?.() ?? null,
        personaPkHex: pendingModAcceptPkHex,
      });
      if (currentModStatus.isAccepted || currentModStatus.isActive) {
        pendingModAcceptPkHex = null;
        membershipMessage = 'You are now registered as an eligible moderator. An administrator can appoint you.';
      } else {
        modAcceptAwaitingCheckpoint = true;
      }
    }

    const shouldPollCheckpoint = (
      view.step === OnboardingStep.AwaitEnrollmentSeal
      || view.step === OnboardingStep.AwaitClaimConfirmation
      || view.step === OnboardingStep.AwaitRolloverWrap
      || (view.step === OnboardingStep.AwaitAdmission && Boolean(view.boardKeyHex))
      || modAcceptAwaitingCheckpoint
    );
    if (shouldPollCheckpoint) {
      if (sealPollTimer === null) {
        sealPollTimer = window.setInterval(() => {
          if (busyMessage) return;
          void runtime.sync()
            .then(async () => {
              if (lastView?.step === OnboardingStep.AwaitRolloverWrap && activeVault?.getCached?.()) {
                await tryRecoverBoardKeyFromWrap(runtime, lastView, activeVault.getCached()).catch(() => {});
              }
              await ensureResolvedHandles(runtime);
            })
            .then(() => render())
            .catch(() => {});
        }, 3000);
      }
    } else {
      stopSealPoll();
    }

    if (
      view.step === OnboardingStep.AwaitAdmission
      && !quickUnlockPending
      && !view.boardKeyHex
      && draftInvite
      && !busyMessage
      && !autoRedeemInFlight
      && autoRedeemAttemptedInvite !== draftInvite
    ) {
      let parsedPending = null;
      try { parsedPending = parseInviteBundle(draftInvite); } catch { parsedPending = null; }
      if (parsedPending) {
        autoRedeemAttemptedInvite = draftInvite;
        autoRedeemInFlight = runBusy('Redeeming invitation & verifying community key…', async () => {
          const entropy = hexToBytes(vaultRecord.entropyHex);
          const { boardKey, mintEpoch } = await session.claimInviteAndAck({
            epoch: BigInt(view.targetEpoch),
            code: parsedPending.code,
            cert: parsedPending.cert,
            entropy,
            expectedDirectoryId: BigInt(view.identity.directoryId),
          });
          const nextBoardKeys = {
            ...vaultRecord.boardKeys,
            [String(mintEpoch)]: bytesToHex(boardKey),
            [view.targetEpoch]: bytesToHex(boardKey),
          };
          const saved = await activeVault.save({ ...vaultRecord, boardKeys: nextBoardKeys });
          if (saved.status !== VaultStatus.Saved) {
            throw new Error(`Could not persist community key (${saved.status})`);
          }
          draftInvite = '';
          await runtime.sync();
        }).finally(() => {
          autoRedeemInFlight = null;
        });
      }
    }

    if (
      !view.boardKeyHex
      && view.standing?.confirmedClaimSeq
      && (view.step === OnboardingStep.EnrolledReady
        || view.step === OnboardingStep.NameHandle
        || view.step === OnboardingStep.AwaitRolloverWrap)
      && !busyMessage
      && !wrapRecoverInFlight
    ) {
      const attemptKey = `${config?.deploymentId ?? ''}:${view.targetEpoch}:${view.standing.confirmedClaimSeq}`;
      if (wrapRecoverAttemptedKey !== attemptKey) {
        wrapRecoverAttemptedKey = attemptKey;
        wrapRecoverInFlight = runBusy('Recovering encrypted community key…', async () => {
          await tryRecoverBoardKeyFromWrap(runtime, view, vaultRecord);
        }).finally(() => {
          wrapRecoverInFlight = null;
        });
      }
    }

    if (
      view.boardKeyHex
      && (view.step === OnboardingStep.ClaimHandle
        || view.step === OnboardingStep.NameHandle
        || view.step === OnboardingStep.EnrolledReady)
      && !resolveHandlesInFlight
    ) {
      const expectedKey = `${config?.deploymentId ?? ''}:${view.targetEpoch}:${String(protocolState?.treeSize ?? 0)}:${String(protocolState?.names?.size ?? 0)}`;
      if (resolvedHandlesCacheKey !== expectedKey) {
        void ensureResolvedHandles(runtime)
          .then(() => render())
          .catch(() => {});
      }
    }

    if (
      view.step === OnboardingStep.EnrolledReady
      && view.boardKeyHex
      && view.standing?.confirmedClaimSeq
      && !busyMessage
      && !peerWrapInFlight
      && protocolState?.claims instanceof Map
    ) {
      const openId = session?.getEffectiveOpenId?.() ?? '';
      const attemptKey = `${config?.deploymentId ?? ''}:${view.targetEpoch}:${openId}:${String(protocolState.claims.size)}`;
      const otherPrimaryCount = [...protocolState.claims.entries()].filter(
        ([seq, claim]) => BigInt(claim.epoch) === BigInt(view.targetEpoch)
          && Number(claim.slot) === 0
          && String(seq) !== view.standing.confirmedClaimSeq,
      ).length;
      if (otherPrimaryCount > 0 && peerWrapAttemptedKey !== attemptKey) {
        peerWrapAttemptedKey = attemptKey;
        peerWrapInFlight = deliverPeerWrapsForEpoch(runtime, view, vaultRecord)
          .catch(() => {
            // Peer wrap delivery is best-effort; never interrupt active reading/posting.
          })
          .finally(() => {
            peerWrapInFlight = null;
          });
      }
    }

    // Render 4 Membership panel when active; hide onboarding wizard once enrolled & tabs take over.
    renderMembershipPanel({ view, vaultRecord, config, runtime });

    if (suppressCard && view.step === OnboardingStep.EnrolledReady && Boolean(view.boardKeyHex)) {
      stopSealPoll();
      rootEl.hidden = true;
      rootEl.replaceChildren();
      lastRenderedCardKey = null;
      return;
    }

    rootEl.hidden = false;
    const hasPendingInvite = Boolean(draftInvite && !inviteModeDismissed);
    const unlockPolicyForKey = resolveAllowedUnlockMethods(config?.unlockMethods);
    const nextCardKey = buildOnboardingCardRenderKey({
      view,
      vaultRecord,
      config,
      hasPendingInvite,
      inviteModeDismissed,
      quickUnlockPending,
      quickUnlockError,
      busyMessage,
      errorMessage,
      rolloverHandleChoice,
      directAdmitState,
      hasPasskey: unlockPolicyForKey.allowPasskey && (activeVault?.hasSavedPasskey?.() ?? false),
      hasPassphrase: unlockPolicyForKey.allowPassword && (activeVault?.hasSavedPassphrase?.() ?? false),
    });
    // Preserve live form DOM (e.g. 12-word restore textarea, passphrase, handle input) across
    // periodic background syncs when no onboarding card state actually changed.
    if (lastRenderedCardKey === nextCardKey && rootEl.childElementCount > 0) {
      return;
    }

    const children = [];

    // Step progress meter for guided onboarding steps (matching v1's 4-step meter).
    if (quickUnlockPending && vaultRecord) {
      children.push(buildProgressMeter(3, 'Step 3 of 4 · Quick unlock'));
    } else if (view.step === OnboardingStep.CreateOrRestoreSeed && hasPendingInvite) {
      children.push(buildProgressMeter(1, 'Step 1 of 4 · Invitation'));
    } else if (view.step === OnboardingStep.ConfirmSeedBackup) {
      children.push(buildProgressMeter(2, 'Step 2 of 4 · Recovery phrase'));
    } else if (
      view.step === OnboardingStep.AwaitAdmission
      || view.step === OnboardingStep.ReadyToJoinEpoch
      || view.step === OnboardingStep.AwaitEnrollmentSeal
      || view.step === OnboardingStep.ClaimRolloverPersona
      || view.step === OnboardingStep.AwaitRolloverWrap
    ) {
      children.push(buildProgressMeter(4, 'Step 4 of 4 · Activating pass'));
    } else if (view.step === OnboardingStep.ClaimHandle || view.step === OnboardingStep.NameHandle || view.step === OnboardingStep.RetryPendingClaim || view.step === OnboardingStep.AwaitClaimConfirmation) {
      children.push(buildProgressMeter(4, 'Step 4 of 4 · Choose @handle'));
    }

    const webviewBanner = buildInAppBanner(draftInvite);
    if (webviewBanner && !vaultRecord) children.push(webviewBanner);

    const isUnlockFrontDoor = view.step === OnboardingStep.CreateOrRestoreSeed && !hasPendingInvite && !quickUnlockPending;
    if (errorMessage && !isUnlockFrontDoor) {
      children.push(el('p', { className: 'notice error onboarding-error', role: 'alert', textContent: errorMessage }));
    }

    const card = buildStepCard({
      view,
      vaultRecord,
      config,
      runtime,
      session,
      hasPendingInvite,
    });
    if (card) {
      if (busyMessage) {
        const body = card.querySelector('.panel-body');
        if (body) body.appendChild(buildStatusRow(busyMessage));
      }
      children.push(card);
    }
    rootEl.replaceChildren(...children);
    lastRenderedCardKey = nextCardKey;
    if (view.step === OnboardingStep.CreateOrRestoreSeed && !busyMessage) {
      const unlockInput = rootEl.querySelector?.('#unlock-passphrase') ?? null;
      if (unlockInput && !autoFocusedUnlockPassphrase) {
        autoFocusedUnlockPassphrase = true;
        queueMicrotask(() => unlockInput.focus?.());
      }
    } else {
      autoFocusedUnlockPassphrase = false;
    }
  }

  function buildStepCard({ view, vaultRecord, config, runtime, session, hasPendingInvite }) {
    const disabled = Boolean(busyMessage);

    // Step 3 of 4: Quick Unlock (Passkey / Passphrase / Skip) right after backup confirmation.
    const unlockPolicy = resolveAllowedUnlockMethods(config?.unlockMethods);
    const onboardingMode = config?.onboardingMode ?? 'InviteAndQr';
    if (quickUnlockPending && vaultRecord && !unlockPolicy.allowPasskey && !unlockPolicy.allowPassword) {
      quickUnlockPending = false;
    }
    if (quickUnlockPending && vaultRecord) {
      const passphraseInput = el('input', {
        id: 'onboarding-passphrase',
        type: 'password',
        required: 'true',
        minlength: String(MIN_PASSPHRASE_LENGTH),
        autocomplete: 'new-password',
        placeholder: `At least ${MIN_PASSPHRASE_LENGTH} characters`,
      });
      const canPasskey = unlockPolicy.allowPasskey && passkeyApiAvailable();

      const passphraseForm = el('form', {
        className: canPasskey ? 'stack details-body' : 'stack',
        onSubmit: ev => {
          ev.preventDefault();
          if (disabled) return;
          void runBusy('Encrypting with device passphrase…', async () => {
            const res = await activeVault.enablePassphrase(passphraseInput.value);
            if (res.status !== VaultStatus.Saved) {
              throw new Error(`Could not save passphrase (${res.status})`);
            }
            quickUnlockPending = false;
            quickUnlockError = null;
          });
        },
      }, [
        el('label', {}, ['Device passphrase', passphraseInput]),
        el('button', {
          id: 'onboarding-save-passphrase',
          type: 'submit',
          className: canPasskey ? 'secondary onboarding-cta' : 'onboarding-cta',
          disabled,
          textContent: 'Save passphrase & continue',
        }),
      ]);

      return el('div', { className: 'card onboarding-card' }, [
        el('div', { className: 'panel-head' }, [el('h3', { textContent: 'Quick unlock' })]),
        el('div', { className: 'panel-body stack' }, [
          el('div', { className: 'onboarding-intro' }, [
            el('h2', { textContent: 'Unlock faster next time' }),
            el('p', {
              className: 'hint',
              textContent: canPasskey
                ? 'Protect your saved key on this device with Face ID or Touch ID so you don’t need to re-enter your 12 words.'
                : 'Protect your saved key on this device with a local passphrase so you don’t need to re-enter your 12 words.',
            }),
          ]),
          canPasskey
            ? el('button', {
              id: 'onboarding-enable-passkey',
              type: 'button',
              className: 'onboarding-cta',
              disabled,
              textContent: 'Enable Face ID / Touch ID',
              onClick: () => void runBusy('Waiting for passkey…', async () => {
                quickUnlockError = null;
                try {
                  const res = await activeVault.enablePasskey();
                  if (res.status !== VaultStatus.Saved) {
                    throw new Error(`Could not save passkey (${res.status})`);
                  }
                  quickUnlockPending = false;
                } catch (err) {
                  const classified = classifyPasskeyFailure({
                    errorName: err?.name,
                    errorMessage: err?.message,
                  });
                  quickUnlockError = classified.message;
                }
              }),
            })
            : null,
          quickUnlockError
            ? el('p', { className: 'notice error', role: 'alert', textContent: quickUnlockError })
            : null,
          unlockPolicy.allowPassword
            ? (canPasskey
              ? el('details', { className: 'onboarding-details' }, [
                el('summary', { textContent: 'Use a device passphrase instead' }),
                passphraseForm,
              ])
              : passphraseForm)
            : null,
          el('div', { className: 'onboarding-footer' }, [
            el('button', {
              id: 'onboarding-skip-unlock',
              type: 'button',
              className: 'ghost compact',
              disabled,
              textContent: 'Skip for now',
              onClick: () => {
                quickUnlockPending = false;
                quickUnlockError = null;
                render();
              },
            }),
          ]),
        ]),
      ]);
    }

    switch (view.step) {
      case OnboardingStep.CreateOrRestoreSeed: {
        const frontDoorBlocks = parseGuideBlocks(config?.front_door_copy ?? '');
        const makeFrontDoorProse = () => {
          if (frontDoorBlocks.length === 0) return null;
          const prose = el('div', { className: 'community-prose' });
          renderGuideBlocks(prose, frontDoorBlocks);
          return prose;
        };
        const allowGenerate = canGenerateNewPhrase({ onboardingMode, hasPendingInvite });
        const allowInPerson = canUseInPersonDirectAdmit({ onboardingMode });
        const allowInvite = canUseInviteCode({ onboardingMode });

        // Path A: Guided Invite Welcome (when arriving via #invite=... link or pasted invite).
        if (hasPendingInvite && allowInvite) {
          return el('div', { className: 'card onboarding-card' }, [
            el('div', { className: 'panel-head' }, [el('h3', { textContent: 'Private invitation' })]),
            el('div', { className: 'panel-body stack' }, [
              el('div', { className: 'onboarding-intro' }, [
                el('h2', { textContent: config?.communityName || 'You’re invited' }),
                config?.tagline ? el('p', { className: 'hint', textContent: config.tagline }) : null,
                makeFrontDoorProse(),
              ]),
              el('ul', { className: 'onboarding-list' }, [
                el('li', { textContent: 'Other members know you by a handle you choose, never by your name.' }),
                el('li', { textContent: 'Your membership is a twelve-word recovery phrase. No email or phone number is asked for, and no one can reset it.' }),
                el('li', { textContent: 'Setup takes about 30 seconds.' }),
              ]),
              el('button', {
                id: 'btn-create-seed',
                type: 'button',
                className: 'onboarding-cta',
                disabled,
                textContent: 'Accept invitation',
                onClick: () => void runBusy('Generating 12-word recovery phrase…', async () => {
                  const vault = await ensureVault(runtime);
                  const { entropy } = generateRecoveryMnemonic();
                  vault.unlockInMemory({
                    version: 1,
                    entropyHex: bytesToHex(entropy),
                    backedUp: false,
                    boardKeys: {},
                    handle: null,
                    handleClaimSeq: null,
                    mutedPks: [],
                  });
                }),
              }),
              el('div', { className: 'onboarding-footer' }, [
                el('button', {
                  type: 'button',
                  className: 'ghost compact',
                  textContent: 'Already a member? Unlock',
                  onClick: () => {
                    inviteModeDismissed = true;
                    render();
                  },
                }),
                el('button', {
                  type: 'button',
                  className: 'ghost compact',
                  textContent: 'How does this work?',
                  onClick: () => onOpenHowItWorks(),
                }),
                browserCtx.iosNonStandalone
                  ? el('button', {
                    id: 'onboarding-copy-code',
                    type: 'button',
                    className: 'ghost compact',
                    textContent: 'Using the Home Screen app? Copy code',
                    onClick: () => void navigator.clipboard?.writeText?.(draftInvite).catch(() => {}),
                  })
                  : null,
              ]),
            ]),
          ]);
        }

        // Path B: v1 Front Door / Unlock Screen (#auth-screen).
        const hasPasskey = unlockPolicy.allowPasskey && (activeVault?.hasSavedPasskey?.() ?? false);
        const hasPassphrase = unlockPolicy.allowPassword && (activeVault?.hasSavedPassphrase?.() ?? false);
        const passphraseInput = el('input', {
          id: 'unlock-passphrase',
          type: 'password',
          autocomplete: 'current-password',
          placeholder: 'Enter your device passphrase',
        });
        const restoreInput = el('textarea', {
          id: 'restore-mnemonic-input',
          rows: '3',
          spellcheck: 'false',
          autocomplete: 'off',
          autocapitalize: 'off',
          placeholder: 'Type the twelve words in order',
        });
        const applyInviteInput = el('input', {
          id: 'redeem-invite-input',
          type: 'text',
          autocomplete: 'off',
          autocapitalize: 'off',
          spellcheck: 'false',
          placeholder: 'Paste an invitation link or JSON bundle',
        });

        const bodyChildren = [];
        if (errorMessage) {
          bodyChildren.push(el('p', { className: 'notice error onboarding-error', role: 'alert', textContent: errorMessage }));
        }
        if (browserCtx.iosNonStandalone) {
          bodyChildren.push(el('p', {
            className: 'hint',
            textContent: 'On iPhone, Safari tabs and Home Screen apps keep separate local storage. Keep your 12-word phrase handy if you also add this app to your Home Screen.',
          }));
        }
        if (hasPasskey) {
          bodyChildren.push(el('div', { className: 'stack passkey-unlock' }, [
            el('button', {
              id: 'unlock-passkey-btn',
              type: 'button',
              disabled,
              textContent: 'Unlock with passkey',
              onClick: () => void runBusy('Unlocking with passkey…', async () => {
                const vault = await ensureVault(runtime);
                await vault.unlockWithPasskey();
                clearTabSession(config);
                await ensureResolvedHandles(runtime, { force: true });
              }),
            }),
            el('p', {
              className: 'hint',
              textContent: 'Uses Face ID, Touch ID, or your device passkey to decrypt your locally saved recovery phrase.',
            }),
          ]));
        }
        if (hasPassphrase) {
          bodyChildren.push(el('form', {
            className: 'stack passkey-unlock',
            onSubmit: ev => {
              ev.preventDefault();
              if (disabled) return;
              void runBusy('Unlocking saved membership…', async () => {
                const vault = await ensureVault(runtime);
                await vault.unlockWithPassphrase(passphraseInput.value);
                passphraseInput.value = '';
                clearTabSession(config);
                await ensureResolvedHandles(runtime, { force: true });
              });
            },
          }, [
            el('label', {}, ['Device passphrase', passphraseInput]),
            el('div', { className: 'actions' }, [
              el('button', {
                id: 'unlock-passphrase-btn',
                type: 'submit',
                className: hasPasskey ? 'secondary' : '',
                disabled,
                textContent: 'Unlock saved membership',
              }),
            ]),
          ]));
        }

        bodyChildren.push(
          el('div', { className: 'stack' }, [
            el('label', {}, ['12-word recovery phrase', restoreInput]),
            el('div', { className: 'actions' }, [
              el('button', {
                id: 'btn-restore-seed',
                type: 'button',
                className: (hasPasskey || hasPassphrase) ? 'secondary' : '',
                disabled,
                textContent: 'Restore phrase',
                onClick: () => void runBusy('Restoring phrase and checking standing…', async () => {
                  const { entropy } = parseRecoveryMnemonic(restoreInput.value);
                  const vault = await ensureVault(runtime);
                  const entropyHex = bytesToHex(entropy);
                  vault.unlockInMemory({
                    version: 1,
                    entropyHex,
                    backedUp: true,
                    boardKeys: {},
                    handle: null,
                    handleClaimSeq: null,
                    mutedPks: [],
                  });
                  persistTabSession(config, vault, entropyHex);
                  await ensureResolvedHandles(runtime, { force: true });
                }),
              }),
              allowGenerate
                ? el('button', {
                  id: 'btn-create-seed',
                  type: 'button',
                  className: 'secondary',
                  disabled,
                  textContent: 'Generate a phrase',
                  onClick: () => void runBusy('Generating 12-word recovery phrase…', async () => {
                    const vault = await ensureVault(runtime);
                    const { entropy } = generateRecoveryMnemonic();
                    vault.unlockInMemory({
                      version: 1,
                      entropyHex: bytesToHex(entropy),
                      backedUp: false,
                      boardKeys: {},
                      handle: null,
                      handleClaimSeq: null,
                      mutedPks: [],
                    });
                  }),
                })
                : null,
            ]),
          ]),
          allowInvite
            ? el('form', {
              className: 'stack divider',
              onSubmit: ev => {
                ev.preventDefault();
                if (disabled) return;
                try {
                  parseInviteBundle(applyInviteInput.value);
                  draftInvite = applyInviteInput.value.trim();
                  inviteModeDismissed = false;
                  errorMessage = null;
                  render();
                } catch (err) {
                  errorMessage = err?.message || 'Invalid invitation link or bundle.';
                  render();
                }
              },
            }, [
              !allowGenerate
                ? el('p', {
                  className: 'hint',
                  textContent: config?.invite_only_note?.trim()
                    || 'Membership here is by invitation. Paste an invitation link or bundle below to join, or restore your recovery phrase above.',
                })
                : null,
              el('label', {}, [
                'Have an invitation link?',
                el('div', { className: 'input-action' }, [
                  applyInviteInput,
                  el('button', {
                    type: 'submit',
                    className: 'secondary',
                    disabled,
                    textContent: 'Apply code',
                  }),
                ]),
              ]),
              el('p', {
                className: 'hint',
                textContent: 'Useful if an invitation link opened in Safari instead of your installed Home Screen app.',
              }),
            ])
            : null,
          allowInPerson
            ? el('details', { className: 'divider' }, [
              el('summary', { textContent: 'Registering in person with an administrator?' }),
              el('div', { className: 'stack details-body' }, [
                el('p', {
                  className: 'hint',
                  textContent: 'Generate your 12-word recovery phrase on this device, then show your Direct-Admit QR or Directory ID to an administrator.',
                }),
                el('div', { className: 'actions' }, [
                  el('button', {
                    type: 'button',
                    className: 'secondary',
                    disabled,
                    textContent: 'Generate a phrase for in-person registration',
                    onClick: () => void runBusy('Generating 12-word recovery phrase…', async () => {
                      const vault = await ensureVault(runtime);
                      const { entropy } = generateRecoveryMnemonic();
                      vault.unlockInMemory({
                        version: 1,
                        entropyHex: bytesToHex(entropy),
                        backedUp: false,
                        boardKeys: {},
                        handle: null,
                        handleClaimSeq: null,
                        mutedPks: [],
                      });
                    }),
                  }),
                ]),
              ]),
            ])
            : null,
        );

        return el('div', { className: 'auth-screen' }, [
          el('div', { className: 'auth-intro' }, [
            el('span', { className: 'eyebrow', textContent: 'Private Community Access' }),
            el('h2', { textContent: 'Unlock your membership' }),
            makeFrontDoorProse(),
            !allowGenerate && config?.invite_only_note?.trim()
              ? el('p', { className: 'hint', textContent: config.invite_only_note.trim() })
              : null,
            el('p', {
              className: 'hint',
              textContent: 'Keys stay on your device. Unlock with Face ID, a device passphrase, or your 12-word recovery phrase.',
            }),
            el('div', { className: 'auth-intro-actions' }, [
              el('button', {
                type: 'button',
                className: 'ghost compact',
                textContent: 'How does this work?',
                onClick: () => onOpenHowItWorks(),
              }),
            ]),
          ]),
          el('section', { className: 'card' }, [
            el('div', { className: 'panel-head' }, [el('h3', { textContent: 'Unlock' })]),
            el('div', { className: 'panel-body stack' }, bodyChildren),
          ]),
        ]);
      }

      case OnboardingStep.ConfirmSeedBackup: {
        const mnemonic = entropyToMnemonic(hexToBytes(vaultRecord.entropyHex), englishWordlist);
        const words = mnemonic.split(' ');
        const checkbox = el('input', { id: 'chk-seed-backed-up', type: 'checkbox' });
        const continueBtn = el('button', {
          id: 'btn-confirm-backup',
          type: 'button',
          className: 'onboarding-cta',
          disabled: true,
          textContent: 'Continue',
          onClick: () => void runBusy('Saving backup confirmation…', async () => {
            const saved = await activeVault.save({ ...vaultRecord, backedUp: true });
            if (saved.status !== VaultStatus.Saved) {
              throw new Error(`Could not update vault (${saved.status})`);
            }
            persistTabSession(config, activeVault, vaultRecord.entropyHex);
            quickUnlockPending = unlockPolicy.allowPasskey || unlockPolicy.allowPassword;
            quickUnlockError = null;
          }),
        });
        checkbox.addEventListener('change', () => {
          continueBtn.disabled = disabled || !checkbox.checked;
        });

        return el('div', { className: 'card onboarding-card' }, [
          el('div', { className: 'panel-head' }, [el('h3', { textContent: 'Save your recovery phrase' })]),
          el('div', { className: 'panel-body stack' }, [
            el('div', { className: 'onboarding-intro' }, [
              el('h2', { textContent: 'Save these 12 words' }),
              el('p', {
                className: 'hint',
                textContent: 'This is the only way to sign back in on a new phone or if browser storage is cleared. Save it in a locked Note, password manager, or on paper.',
              }),
            ]),
            el('ol', { className: 'words onboarding-words' }, words.map(w => el('li', { textContent: w }))),
            el('div', { className: 'stack' }, [
              el('button', {
                type: 'button',
                className: 'secondary onboarding-cta',
                textContent: 'Copy recovery phrase',
                onClick: () => void navigator.clipboard?.writeText?.(mnemonic).catch(() => {}),
              }),
              browserCtx.canShareFile
                ? el('button', {
                  type: 'button',
                  className: 'ghost onboarding-cta',
                  textContent: 'Save to Notes / Files',
                  onClick: () => {
                    const filename = recoveryKeyFilename(config?.communityName);
                    const text = `${config?.communityName || 'Community'} recovery phrase\n\n${mnemonic}\n`;
                    void navigator.share({ title: filename, text }).catch(() => {});
                  },
                })
                : null,
            ]),
            el('label', { className: 'onboarding-check' }, [
              checkbox,
              el('span', { textContent: 'I have saved my recovery phrase' }),
            ]),
            continueBtn,
          ]),
        ]);
      }

      case OnboardingStep.AwaitAdmission: {
        if (view.boardKeyHex) {
          return el('div', { className: 'card onboarding-card' }, [
            el('div', { className: 'panel-head' }, [el('h3', { textContent: 'Activating' })]),
            el('div', { className: 'panel-body stack' }, [
              el('div', { className: 'onboarding-intro' }, [
                el('span', { className: 'eyebrow', textContent: `Term ${view.targetEpoch} admission` }),
                el('h2', { textContent: 'Invitation accepted — activating pass' }),
                el('p', {
                  className: 'hint',
                  textContent: 'Your invitation certificate and community key are verified. Waiting for the next signed checkpoint (~15s)…',
                }),
              ]),
              buildStatusRow('Waiting for verified admission checkpoint…'),
              el('div', { className: 'actions' }, [
                el('button', {
                  id: 'btn-check-admission',
                  type: 'button',
                  className: 'secondary compact',
                  disabled,
                  textContent: 'Check now',
                  onClick: () => void runBusy('Checking for updates…', () => runtime.sync()),
                }),
              ]),
            ]),
          ]);
        }

        const inviteInput = el('textarea', {
          id: 'invite-bundle-input',
          rows: '3',
          placeholder: 'Paste the invitation link (#invite=…) or JSON bundle from an administrator…',
        });
        inviteInput.value = draftInvite;
        inviteInput.addEventListener('input', () => { draftInvite = inviteInput.value; });

        if (
          directAdmitState
          && (directAdmitState.deploymentId !== config?.deploymentId
            || directAdmitState.directoryId !== view.identity.directoryId)
        ) {
          directAdmitState = null;
        }

        const applyChallengeText = raw => {
          if (!directAdmitState) return;
          directAdmitState.draftChallenge = String(raw ?? '').trim();
          const parsed = parseDirectAdmitChallenge(directAdmitState.draftChallenge, config?.deploymentId);
          if (!parsed.ok) {
            directAdmitState.sas = null;
            errorMessage = parsed.error;
            render();
            return;
          }
          directAdmitState.sas = computeDirectAdmitSas({
            deploymentId: config.deploymentId,
            directoryId: view.identity.directoryId,
            publicKey: directAdmitState.keypair.publicKey,
            adminNonce: parsed.adminNonce,
          });
          errorMessage = null;
          render();
        };

        const redeemDirectAdmitConfirm = raw => {
          if (!directAdmitState) return;
          directAdmitState.draftConfirm = String(raw ?? '').trim();
          const parsed = parseDirectAdmitConfirm(directAdmitState.draftConfirm, {
            expectedDeploymentId: config?.deploymentId,
            expectedDirectoryId: view.identity.directoryId,
          });
          if (!parsed.ok) {
            errorMessage = parsed.error;
            render();
            return;
          }
          const keypair = directAdmitState.keypair;
          void runBusy('Unwrapping & verifying Direct-Admit community key…', async () => {
            const boardKey = await session.fetchDirectAdmit({
              epoch: BigInt(parsed.epoch),
              cert: parsed.cert,
              keypair,
            });
            const nextBoardKeys = {
              ...vaultRecord.boardKeys,
              [String(parsed.epoch)]: bytesToHex(boardKey),
              [view.targetEpoch]: bytesToHex(boardKey),
            };
            const saved = await activeVault.save({ ...vaultRecord, boardKeys: nextBoardKeys });
            if (saved.status !== VaultStatus.Saved) {
              throw new Error(`Could not persist community key (${saved.status})`);
            }
            directAdmitState = null;
            await runtime.sync();
          });
        };

        const directAdmitNodes = [];
        if (!directAdmitState) {
          directAdmitNodes.push(
            el('p', {
              className: 'hint',
              textContent: 'Meeting an administrator in person? Generate an encrypted Direct-Admit QR with 6-digit SAS verification, or share your bare Directory ID below.',
            }),
            el('div', { className: 'actions' }, [
              el('button', {
                id: 'btn-start-direct-admit',
                type: 'button',
                className: 'secondary compact',
                disabled,
                textContent: 'Show Direct-Admit QR (in-person)',
                onClick: () => {
                  const keypair = xwing.keygen();
                  const qrText = encodeDirectAdmitQr({
                    deploymentId: config.deploymentId,
                    directoryId: view.identity.directoryId,
                    publicKey: keypair.publicKey,
                  });
                  directAdmitState = {
                    deploymentId: config.deploymentId,
                    directoryId: view.identity.directoryId,
                    keypair,
                    qrText,
                    sas: null,
                    draftChallenge: '',
                    draftConfirm: '',
                  };
                  errorMessage = null;
                  render();
                },
              }),
            ]),
          );
        } else {
          const challengeInput = el('input', {
            id: 'direct-admit-challenge-input',
            type: 'text',
            className: 'mono',
            autocomplete: 'off',
            spellcheck: 'false',
            placeholder: 'Paste or scan Admin’s SAS challenge',
          });
          challengeInput.value = directAdmitState.draftChallenge;
          challengeInput.addEventListener('input', () => {
            if (directAdmitState) directAdmitState.draftChallenge = challengeInput.value;
          });

          const confirmInput = el('input', {
            id: 'direct-admit-confirm-input',
            type: 'text',
            className: 'mono',
            autocomplete: 'off',
            spellcheck: 'false',
            placeholder: 'Paste or scan Admin’s completion code',
          });
          confirmInput.value = directAdmitState.draftConfirm;
          confirmInput.addEventListener('input', () => {
            if (directAdmitState) directAdmitState.draftConfirm = confirmInput.value;
          });

          directAdmitNodes.push(
            el('div', { className: 'stack' }, [
              el('span', { className: 'eyebrow', textContent: '1. Show this QR to the administrator' }),
              el('div', { className: 'auth-key-qr' }, [buildQrSvgNode(directAdmitState.qrText)]),
              el('div', { className: 'actions' }, [
                el('button', {
                  id: 'btn-copy-direct-admit-qr',
                  type: 'button',
                  className: 'secondary compact',
                  textContent: 'Copy Direct-Admit QR',
                  onClick: () => void navigator.clipboard?.writeText?.(directAdmitState.qrText).catch(() => {}),
                }),
                el('button', {
                  type: 'button',
                  className: 'ghost compact',
                  disabled,
                  textContent: 'Reset QR',
                  onClick: () => {
                    directAdmitState = null;
                    render();
                  },
                }),
              ]),
            ]),
            el('div', { className: 'stack divider' }, [
              el('span', { className: 'eyebrow', textContent: '2. Verify 6-digit SAS aloud' }),
              el('div', { className: 'input-action' }, [
                challengeInput,
                openQrScanner
                  ? el('button', {
                    id: 'btn-scan-direct-challenge',
                    type: 'button',
                    className: 'secondary compact',
                    disabled,
                    textContent: 'Scan',
                    onClick: () => openQrScanner(applyChallengeText),
                  })
                  : null,
                el('button', {
                  id: 'btn-apply-direct-challenge',
                  type: 'button',
                  className: 'secondary compact',
                  disabled,
                  textContent: 'Compute SAS',
                  onClick: () => applyChallengeText(challengeInput.value),
                }),
              ]),
              directAdmitState.sas
                ? el('div', { className: 'notice', role: 'status' }, [
                  el('strong', {
                    id: 'member-direct-admit-sas',
                    textContent: `Your 6-digit SAS: ${directAdmitState.sas.slice(0, 3)} ${directAdmitState.sas.slice(3)}`,
                  }),
                ])
                : null,
            ]),
            el('div', { className: 'stack divider' }, [
              el('span', { className: 'eyebrow', textContent: '3. Complete admission after digits match' }),
              el('div', { className: 'input-action' }, [
                confirmInput,
                openQrScanner
                  ? el('button', {
                    id: 'btn-scan-direct-confirm',
                    type: 'button',
                    className: 'secondary compact',
                    disabled,
                    textContent: 'Scan',
                    onClick: () => openQrScanner(redeemDirectAdmitConfirm),
                  })
                  : null,
                el('button', {
                  id: 'btn-fetch-direct-admit',
                  type: 'button',
                  className: 'compact',
                  disabled,
                  textContent: 'Fetch community key',
                  onClick: () => redeemDirectAdmitConfirm(confirmInput.value),
                }),
              ]),
            ]),
          );
        }

        return el('div', { className: 'card onboarding-card' }, [
          el('div', { className: 'panel-head' }, [el('h3', { textContent: 'Redeem invitation' })]),
          el('div', { className: 'panel-body stack' }, [
            el('div', { className: 'onboarding-intro' }, [
              el('span', { className: 'eyebrow', textContent: `Term ${view.targetEpoch} admission` }),
              el('h2', { textContent: 'Redeem your invitation' }),
              el('p', {
                className: 'hint',
                textContent: 'Paste your invitation bundle below, use in-person Direct-Admit QR, or share your Directory ID with an administrator.',
              }),
            ]),
            el('label', {}, ['Invitation link or bundle', inviteInput]),
            el('div', { className: 'actions' }, [
              el('button', {
                id: 'btn-redeem-invite',
                type: 'button',
                className: 'onboarding-cta',
                disabled,
                textContent: 'Redeem invitation',
                onClick: () => void runBusy('Verifying admission certificate & community key…', async () => {
                  const bundle = parseInviteBundle(inviteInput.value);
                  const entropy = hexToBytes(vaultRecord.entropyHex);
                  const { boardKey, mintEpoch } = await session.claimInviteAndAck({
                    epoch: BigInt(view.targetEpoch),
                    code: bundle.code,
                    cert: bundle.cert,
                    entropy,
                    expectedDirectoryId: BigInt(view.identity.directoryId),
                  });
                  const nextBoardKeys = {
                    ...vaultRecord.boardKeys,
                    [String(mintEpoch)]: bytesToHex(boardKey),
                    [view.targetEpoch]: bytesToHex(boardKey),
                  };
                  const saved = await activeVault.save({ ...vaultRecord, boardKeys: nextBoardKeys });
                  if (saved.status !== VaultStatus.Saved) {
                    throw new Error(`Could not persist community key (${saved.status})`);
                  }
                  draftInvite = '';
                  directAdmitState = null;
                  await runtime.sync();
                }),
              }),
            ]),
            el('details', { className: 'divider', open: !draftInvite ? 'open' : undefined }, [
              el('summary', { textContent: 'In-person Direct-Admit QR & Directory ID' }),
              el('div', { className: 'stack details-body' }, [
                ...directAdmitNodes,
                el('div', { className: 'stack divider' }, [
                  el('span', { className: 'eyebrow', textContent: 'Directory ID (for signed invite bundle)' }),
                  el('div', { className: 'auth-key-qr' }, [buildQrSvgNode(view.identity.directoryId)]),
                  el('code', { id: 'member-directory-id', className: 'wrap', textContent: view.identity.directoryId }),
                  el('div', { className: 'actions' }, [
                    el('button', {
                      id: 'btn-copy-directory-id',
                      type: 'button',
                      className: 'secondary compact',
                      textContent: 'Copy Directory ID',
                      onClick: () => void navigator.clipboard?.writeText?.(view.identity.directoryId).catch(() => {}),
                    }),
                    el('button', {
                      type: 'button',
                      className: 'ghost compact',
                      disabled,
                      textContent: 'Check status now',
                      onClick: () => void runBusy('Checking for updates…', () => runtime.sync()),
                    }),
                  ]),
                ]),
              ]),
            ]),
          ]),
        ]);
      }

      case OnboardingStep.BannedFromEpoch: {
        return el('div', { className: 'card onboarding-card' }, [
          el('div', { className: 'panel-head' }, [el('h3', { textContent: 'Access suspended' })]),
          el('div', { className: 'panel-body stack' }, [
            el('div', { className: 'onboarding-intro' }, [
              el('span', { className: 'eyebrow', textContent: `Term ${view.targetEpoch}` }),
              el('h2', { textContent: `Your membership was suspended for Term ${view.targetEpoch}` }),
              el('p', {
                className: 'hint',
                textContent: `This recovery phrase is on the community’s ban list for Term ${view.targetEpoch} and cannot enroll in new terms unless an administrator revokes the ban.`,
              }),
            ]),
            el('div', { className: 'actions' }, [
              el('button', {
                id: 'btn-check-ban-status',
                type: 'button',
                className: 'secondary compact',
                disabled,
                textContent: 'Check status',
                onClick: () => void runBusy('Checking community state…', () => runtime.sync()),
              }),
            ]),
          ]),
        ]);
      }

      case OnboardingStep.ReadyToJoinEpoch: {
        if (view.rolloverSeparationBlocked) {
          const remSecs = computePauseRemainingSecs(session);
          const countdownText = remSecs === null
            ? 'Waiting for the 5-minute session window to expire…'
            : (remSecs === 0 ? 'Fresh session ready — click Check status to continue.' : `Fresh session ready in ${formatPauseCountdown(remSecs)}…`);
          const pauseActions = [
            el('button', {
              type: 'button',
              className: 'secondary compact',
              disabled,
              textContent: 'Check status',
              onClick: () => void runBusy('Checking session window…', async () => {
                const res = await session.tryRotateExpiredOpenLease?.();
                if (res?.rotated) {
                  runtime?.setLeaseRenewalPaused?.(false);
                  await runtime.sync();
                }
              }),
            }),
          ];
          if (view.isZeroLeadEpoch) {
            pauseActions.push(el('button', {
              id: 'btn-join-epoch-override',
              type: 'button',
              className: 'compact',
              disabled,
              textContent: `Join Term ${view.targetEpoch} now (zero-lead override)`,
              onClick: () => void runBusy('Generating zero-knowledge enrollment proof…', async () => {
                const entropy = hexToBytes(vaultRecord.entropyHex);
                runtime?.setLeaseRenewalPaused?.(false);
                await session.joinEpoch({
                  epoch: BigInt(view.targetEpoch),
                  entropy,
                  expectedJoinCommitment: view.identity.epochCommitment,
                  modeOverride: RolloverMode.EmergencyZeroLead,
                });
                await runtime.sync();
              }),
            }));
          }
          return el('div', { className: 'card onboarding-card' }, [
            el('div', { className: 'panel-head' }, [el('h3', { textContent: `Term ${view.targetEpoch} privacy pause` })]),
            el('div', { className: 'panel-body stack' }, [
              el('div', { className: 'onboarding-intro' }, [
                el('span', { className: 'eyebrow', textContent: `Term ${view.targetEpoch} rollover` }),
                el('h2', { textContent: 'Waiting for a fresh session to join' }),
                el('p', {
                  className: 'hint',
                  textContent: `To prevent the server from linking your previous term’s handle to your Term ${view.targetEpoch} pass, enrollment runs in a fresh session after the 5-minute cooldown expires.`,
                }),
              ]),
              el('p', {
                id: 'privacy-pause-countdown',
                className: 'hint mono',
                textContent: countdownText,
              }),
              view.isZeroLeadEpoch
                ? el('p', {
                  className: 'hint',
                  textContent: 'This community permits zero-lead rollovers: you can wait out the countdown above (recommended for privacy) or use the manual override below, which may let the server correlate timing with your previous action.',
                })
                : null,
              el('div', { className: 'actions' }, pauseActions),
            ]),
          ]);
        }

        return el('div', { className: 'card onboarding-card' }, [
          el('div', { className: 'panel-head' }, [el('h3', { textContent: 'Join term roll' })]),
          el('div', { className: 'panel-body stack' }, [
            el('div', { className: 'onboarding-intro' }, [
              el('h2', { textContent: 'Add your anonymous pass to the roll' }),
              el('p', {
                className: 'hint',
                textContent: 'Your admission is verified. Generate a zero-knowledge proof to join this term’s roll without linking your handle to your invitation.',
              }),
            ]),
            el('button', {
              id: 'btn-join-epoch',
              type: 'button',
              className: 'onboarding-cta',
              disabled,
              textContent: `Join Term ${view.targetEpoch}`,
              onClick: () => void runBusy('Generating zero-knowledge enrollment proof…', async () => {
                const entropy = hexToBytes(vaultRecord.entropyHex);
                const isInitialEpoch = view.targetEpoch === String(config?.genesis?.initial_epoch ?? 1);
                await session.joinEpoch({
                  epoch: BigInt(view.targetEpoch),
                  entropy,
                  expectedJoinCommitment: view.identity.epochCommitment,
                  ...(isInitialEpoch ? { modeOverride: RolloverMode.Day1Onboarding } : {}),
                });
                await runtime.sync();
              }),
            }),
          ]),
        ]);
      }

      case OnboardingStep.ClaimRolloverPersona: {
        const initialEp = BigInt(config?.genesis?.initial_epoch ?? 1);
        const isInitialEpoch = BigInt(view.targetEpoch) === initialEp;
        const canRotateHandle = !isInitialEpoch && Boolean(view.standing?.hasPublishedName);
        const activeHandleLabel = view.verifiedHandle?.handle
          ? `@${view.verifiedHandle.handle}`
          : (view.handle ? `@${view.handle}` : 'your current handle');
        const viewerModStatus = resolvePersonaModeratorStatus({
          protocolState: session?.getState?.() ?? null,
          personaPkHex: view.identity?.personaPk0Hex,
        });

        const buildHandleChoiceBox = () => {
          if (!canRotateHandle) return null;
          const keepRadio = el('input', {
            type: 'radio',
            name: 'rollover-handle-choice',
            value: RolloverHandleChoice.KeepExisting,
          });
          keepRadio.checked = rolloverHandleChoice === RolloverHandleChoice.KeepExisting;
          keepRadio.addEventListener('change', () => {
            rolloverHandleChoice = RolloverHandleChoice.KeepExisting;
            render();
          });

          const rotateRadio = el('input', {
            type: 'radio',
            name: 'rollover-handle-choice',
            value: RolloverHandleChoice.RotateFresh,
          });
          rotateRadio.checked = rolloverHandleChoice === RolloverHandleChoice.RotateFresh;
          rotateRadio.addEventListener('change', () => {
            rolloverHandleChoice = RolloverHandleChoice.RotateFresh;
            render();
          });

          return el('div', { className: 'stack divider', id: 'rollover-handle-choice-group' }, [
            el('span', { className: 'eyebrow', textContent: 'Handle for this term' }),
            el('label', { className: 'onboarding-check' }, [
              keepRadio,
              el('span', { textContent: `Keep ${activeHandleLabel} (keeps your handle and message history)` }),
            ]),
            el('label', { className: 'onboarding-check' }, [
              rotateRadio,
              el('span', { textContent: `Rotate to a fresh @handle (unlinkable new identity for Term ${view.targetEpoch})` }),
            ]),
            rolloverHandleChoice === RolloverHandleChoice.RotateFresh && viewerModStatus.isAccepted
              ? el('p', {
                className: 'hint',
                textContent: 'Note: your moderator standing is bound to your current handle and will not carry over if you rotate.',
              })
              : null,
          ]);
        };

        const runRolloverClaim = async ({ override = false } = {}) => {
          const entropy = hexToBytes(vaultRecord.entropyHex);
          const choice = canRotateHandle ? rolloverHandleChoice : RolloverHandleChoice.KeepExisting;
          const { personaSeed } = deriveRolloverPersonaKeypair({
            entropy,
            deploymentId: config.deploymentId,
            targetEpoch: BigInt(view.targetEpoch),
            choice,
            currentIdentity: view.identity,
          });
          if (override) {
            runtime?.setLeaseRenewalPaused?.(false);
          }
          const modeOverride = resolveClaimRolloverMode({
            targetEpoch: view.targetEpoch,
            initialEpoch: initialEp,
            emergencyOverride: override,
          });
          await session.claimPersona({
            epoch: BigInt(view.targetEpoch),
            slot: 0,
            entropy,
            personaSeed,
            ...(modeOverride ? { modeOverride } : {}),
          });
          if (choice === RolloverHandleChoice.RotateFresh) {
            draftHandle = '';
            const saved = await activeVault.save({ ...vaultRecord, handle: null, handleClaimSeq: null });
            if (saved.status !== VaultStatus.Saved) {
              throw new Error(`Could not update vault handle state (${saved.status})`);
            }
          }
          rolloverHandleChoice = RolloverHandleChoice.KeepExisting;
          await runtime.sync();
        };

        if (view.rolloverSeparationBlocked) {
          const remSecs = computePauseRemainingSecs(session);
          const countdownText = remSecs === null
            ? 'Waiting for the 5-minute session window to expire…'
            : (remSecs === 0 ? 'Fresh session ready — click Check status to continue.' : `Fresh session ready in ${formatPauseCountdown(remSecs)}…`);
          const pauseActions = [
            el('button', {
              type: 'button',
              className: 'secondary compact',
              disabled,
              textContent: 'Check status',
              onClick: () => void runBusy('Checking session window…', async () => {
                const res = await session.tryRotateExpiredOpenLease?.();
                if (res?.rotated) {
                  runtime?.setLeaseRenewalPaused?.(false);
                  await runtime.sync();
                }
              }),
            }),
          ];
          if (view.isZeroLeadEpoch) {
            pauseActions.push(el('button', {
              id: 'btn-claim-rollover-override',
              type: 'button',
              className: 'compact',
              disabled,
              textContent: rolloverHandleChoice === RolloverHandleChoice.RotateFresh && canRotateHandle
                ? `Claim fresh Term ${view.targetEpoch} pass now (zero-lead override)`
                : `Claim Term ${view.targetEpoch} pass now (zero-lead override)`,
              onClick: () => void runBusy('Generating zero-knowledge claim proof…', () => runRolloverClaim({ override: true })),
            }));
          }
          return el('div', { className: 'card onboarding-card' }, [
            el('div', { className: 'panel-head' }, [el('h3', { textContent: `Term ${view.targetEpoch} privacy pause` })]),
            el('div', { className: 'panel-body stack' }, [
              el('div', { className: 'onboarding-intro' }, [
                el('span', { className: 'eyebrow', textContent: `Term ${view.targetEpoch} rollover` }),
                el('h2', { textContent: 'Waiting for a fresh session to claim your pass' }),
                el('p', {
                  className: 'hint',
                  textContent: 'Your Term ' + view.targetEpoch + ' enrollment is sealed. To keep your enrollment unlinkable from your handle, claiming your pass runs in a fresh session after the 5-minute cooldown expires.',
                }),
              ]),
              el('p', {
                id: 'privacy-pause-countdown',
                className: 'hint mono',
                textContent: countdownText,
              }),
              view.isZeroLeadEpoch
                ? el('p', {
                  className: 'hint',
                  textContent: 'This community permits zero-lead rollovers: you can wait out the countdown above (recommended for privacy) or use the manual override below, which may let the server correlate timing with your enrollment.',
                })
                : null,
              view.isZeroLeadEpoch ? buildHandleChoiceBox() : null,
              el('div', { className: 'actions' }, pauseActions),
            ]),
          ]);
        }

        return el('div', { className: 'card onboarding-card' }, [
          el('div', { className: 'panel-head' }, [el('h3', { textContent: `Term ${view.targetEpoch} pass` })]),
          el('div', { className: 'panel-body stack' }, [
            el('div', { className: 'onboarding-intro' }, [
              el('span', { className: 'eyebrow', textContent: isInitialEpoch ? `Term ${view.targetEpoch}` : `Term ${view.targetEpoch} rollover` }),
              el('h2', { textContent: `Claim your Term ${view.targetEpoch} pass` }),
              el('p', {
                className: 'hint',
                textContent: view.boardKeyHex
                  ? `You are on the Term ${view.targetEpoch} roll. Keep ${activeHandleLabel} or rotate to a fresh unlinkable handle for Term ${view.targetEpoch}.`
                  : `You are on the Term ${view.targetEpoch} roll. Claim your Term ${view.targetEpoch} pass so an administrator or peer can deliver this term’s encrypted community key to you.`,
              }),
            ]),
            buildHandleChoiceBox(),
            el('button', {
              id: 'btn-claim-rollover-persona',
              type: 'button',
              className: 'onboarding-cta',
              disabled,
              textContent: rolloverHandleChoice === RolloverHandleChoice.RotateFresh && canRotateHandle
                ? `Claim fresh Term ${view.targetEpoch} pass & pick @handle`
                : `Claim Term ${view.targetEpoch} pass`,
              onClick: () => void runBusy('Generating zero-knowledge claim proof…', () => runRolloverClaim({ override: false })),
            }),
          ]),
        ]);
      }

      case OnboardingStep.AwaitRolloverWrap: {
        return el('div', { className: 'card onboarding-card' }, [
          el('div', { className: 'panel-head' }, [el('h3', { textContent: 'Awaiting community key' })]),
          el('div', { className: 'panel-body stack' }, [
            el('div', { className: 'onboarding-intro' }, [
              el('span', { className: 'eyebrow', textContent: `Term ${view.targetEpoch}` }),
              el('h2', { textContent: 'Pass verified — waiting for community key' }),
              el('p', {
                className: 'hint',
                textContent: `Your Term ${view.targetEpoch} pass is confirmed. Checking every few seconds for an administrator or member to deliver this term’s encrypted community key…`,
              }),
            ]),
            buildStatusRow('Waiting for this term’s encrypted community key…'),
            el('div', { className: 'actions' }, [
              el('button', {
                id: 'btn-fetch-board-key',
                type: 'button',
                className: 'secondary compact',
                disabled,
                textContent: 'Check now',
                onClick: () => void runBusy('Checking for this term’s community key…', async () => {
                  const found = await tryRecoverBoardKeyFromWrap(runtime, view, vaultRecord);
                  if (!found) {
                    throw new Error('This term’s community key hasn’t been delivered for your pass yet. Try again shortly.');
                  }
                }),
              }),
            ]),
          ]),
        ]);
      }

      case OnboardingStep.AwaitEnrollmentSeal: {
        return el('div', { className: 'card onboarding-card' }, [
          el('div', { className: 'panel-head' }, [el('h3', { textContent: 'Activating' })]),
          el('div', { className: 'panel-body stack' }, [
            el('div', { className: 'onboarding-intro' }, [
              el('h2', { textContent: 'Waiting to be added to the roll' }),
            ]),
            buildStatusRow('Checking roll status…'),
            el('p', {
              className: 'hint',
              textContent: 'Your invitation is accepted and your part is complete. Your entry is added to this term’s roll in the next batch.',
            }),
            el('div', { className: 'onboarding-footer' }, [
              el('button', {
                id: 'btn-check-seal',
                type: 'button',
                className: 'ghost compact',
                disabled,
                textContent: 'Check status now',
                onClick: () => void runBusy('Checking roll status…', () => runtime.sync()),
              }),
            ]),
          ]),
        ]);
      }

      case OnboardingStep.RetryPendingClaim: {
        const pc = view.pendingClaim;
        return el('div', { className: 'card onboarding-card' }, [
          el('div', { className: 'panel-head' }, [el('h3', { textContent: 'Handle claim pending' })]),
          el('div', { className: 'panel-body stack' }, [
            el('div', { className: 'onboarding-intro' }, [
              el('span', { className: 'eyebrow', textContent: `Term ${view.targetEpoch} handle` }),
              el('h2', { textContent: 'Handle claim awaiting confirmation' }),
              el('p', {
                className: 'hint',
                textContent: `A handle claim is marked "${pc.status}". Check whether it landed, or safely retry with the same deterministic key (${pc.retriesRemaining} retries left).`,
              }),
            ]),
            el('div', { className: 'actions' }, [
              el('button', {
                id: 'btn-sync-pending-claim',
                type: 'button',
                className: 'secondary',
                disabled,
                textContent: 'Check status',
                onClick: () => void runBusy('Checking for updates…', () => runtime.sync()),
              }),
              pc.retriesRemaining > 0
                ? el('button', {
                  id: 'btn-retry-pending-claim',
                  type: 'button',
                  disabled,
                  textContent: 'Retry claim',
                  onClick: () => void runBusy('Retrying deterministic handle claim…', async () => {
                    const entropy = hexToBytes(vaultRecord.entropyHex);
                    const isInitialEpoch = view.targetEpoch === String(config?.genesis?.initial_epoch ?? 1);
                    const modeOverride = isInitialEpoch
                      ? RolloverMode.Day1Onboarding
                      : (view.isZeroLeadEpoch ? RolloverMode.EmergencyZeroLead : undefined);
                    await session.claimPersona({
                      epoch: BigInt(view.targetEpoch),
                      slot: 0,
                      entropy,
                      personaSeed: view.identity.personaSeed0,
                      ...(modeOverride ? { modeOverride } : {}),
                    });
                    await runtime.sync();
                  }),
                })
                : null,
            ]),
          ]),
        ]);
      }

      case OnboardingStep.AwaitClaimConfirmation: {
        return el('div', { className: 'card onboarding-card' }, [
          el('div', { className: 'panel-head' }, [el('h3', { textContent: 'Confirming handle' })]),
          el('div', { className: 'panel-body stack' }, [
            el('div', { className: 'onboarding-intro' }, [
              el('h2', {
                textContent: view.handle
                  ? `Confirming @${view.handle}`
                  : 'Confirming your handle on the roll',
              }),
              el('p', {
                className: 'hint',
                textContent: 'Your handle claim was accepted. Waiting for the next signed checkpoint (~15s) to enter the community…',
              }),
            ]),
            buildStatusRow('Waiting for signed checkpoint…'),
            el('div', { className: 'onboarding-footer' }, [
              el('button', {
                id: 'btn-check-claim-checkpoint',
                type: 'button',
                className: 'ghost compact',
                disabled,
                textContent: 'Check now',
                onClick: () => void runBusy('Checking latest checkpoint…', () => runtime.sync()),
              }),
            ]),
          ]),
        ]);
      }

      case OnboardingStep.ClaimHandle:
      case OnboardingStep.NameHandle: {
        const isNamingOnly = view.step === OnboardingStep.NameHandle;
        if (!isNamingOnly && view.rolloverSeparationBlocked) {
          const remSecs = computePauseRemainingSecs(session);
          const countdownText = remSecs === null
            ? 'Waiting for the 5-minute session window to expire…'
            : (remSecs === 0 ? 'Fresh session ready — click Check status to continue.' : `Fresh session ready in ${formatPauseCountdown(remSecs)}…`);
          const pauseActions = [
            el('button', {
              type: 'button',
              className: 'secondary compact',
              disabled,
              textContent: 'Check status',
              onClick: () => void runBusy('Checking session window…', async () => {
                const res = await session.tryRotateExpiredOpenLease?.();
                if (res?.rotated) {
                  runtime?.setLeaseRenewalPaused?.(false);
                  await runtime.sync();
                }
              }),
            }),
          ];
          if (view.isZeroLeadEpoch) {
            pauseActions.push(el('button', {
              id: 'btn-claim-rollover-override',
              type: 'button',
              className: 'compact',
              disabled,
              textContent: `Claim Term ${view.targetEpoch} pass now (zero-lead override)`,
              onClick: () => void runBusy('Generating zero-knowledge claim proof…', async () => {
                const entropy = hexToBytes(vaultRecord.entropyHex);
                runtime?.setLeaseRenewalPaused?.(false);
                await session.claimPersona({
                  epoch: BigInt(view.targetEpoch),
                  slot: 0,
                  entropy,
                  personaSeed: view.identity.personaSeed0,
                  modeOverride: RolloverMode.EmergencyZeroLead,
                });
                await runtime.sync();
              }),
            }));
          }
          return el('div', { className: 'card onboarding-card' }, [
            el('div', { className: 'panel-head' }, [el('h3', { textContent: `Term ${view.targetEpoch} privacy pause` })]),
            el('div', { className: 'panel-body stack' }, [
              el('div', { className: 'onboarding-intro' }, [
                el('span', { className: 'eyebrow', textContent: `Term ${view.targetEpoch} rollover` }),
                el('h2', { textContent: 'Waiting for a fresh session to claim your pass' }),
                el('p', {
                  className: 'hint',
                  textContent: `Your Term ${view.targetEpoch} enrollment is sealed. To keep your enrollment unlinkable from your handle, claiming your pass runs in a fresh session after the 5-minute cooldown expires.`,
                }),
              ]),
              el('p', {
                id: 'privacy-pause-countdown',
                className: 'hint mono',
                textContent: countdownText,
              }),
              view.isZeroLeadEpoch
                ? el('p', {
                  className: 'hint',
                  textContent: 'This community permits zero-lead rollovers: you can wait out the countdown above (recommended for privacy) or use the manual override below, which may let the server correlate timing with your enrollment.',
                })
                : null,
              el('div', { className: 'actions' }, pauseActions),
            ]),
          ]);
        }
        if (!draftHandle) {
          draftHandle = generateRandomHandle();
        }
        const handleInput = el('input', {
          id: 'claim-handle-input',
          type: 'text',
          autocomplete: 'off',
          autocapitalize: 'off',
          spellcheck: 'false',
          minlength: '3',
          maxlength: '24',
          placeholder: 'e.g. cedar-finch',
        });
        handleInput.value = draftHandle;
        const validationHint = el('p', { className: 'hint', id: 'handle-validation-hint' });
        const submitBtn = el('button', {
          id: 'btn-claim-handle',
          type: 'submit',
          className: 'onboarding-cta',
          disabled: true,
          textContent: isNamingOnly ? 'Publish @handle & enter' : 'Claim @handle & enter',
        });

        function updateValidation() {
          draftHandle = handleInput.value;
          const raw = handleInput.value.trim().replace(/^@/u, '');
          if (!raw) {
            validationHint.textContent = '3–24 lowercase letters, digits, or single hyphens.';
            submitBtn.disabled = true;
            return;
          }
          const check = checkHandleAvailability({
            rawHandle: raw,
            resolvedHandles,
            validateHandle: wasmValidateHandle,
            normalizeHandle: wasmNormalizeHandle,
          });
          if (check.status === HandleAvailability.Invalid) {
            validationHint.textContent = 'Invalid handle: use 3–24 lowercase a–z, 0–9, and single hyphens.';
            submitBtn.disabled = true;
            return;
          }
          if (check.status === HandleAvailability.Unknown) {
            validationHint.textContent = 'Checking existing handles…';
            submitBtn.disabled = true;
            return;
          }
          if (check.status === HandleAvailability.Taken) {
            const ownPkHex = view.identity?.personaPk0Hex ?? '';
            const ownerPkHex = check.owner?.personaPk instanceof Uint8Array
              ? bytesToHex(check.owner.personaPk).toLowerCase()
              : '';
            if (ownPkHex && ownerPkHex === ownPkHex) {
              validationHint.textContent = `Your existing handle: @${check.normalized}`;
              submitBtn.disabled = disabled;
              return;
            }
            validationHint.textContent = `@${check.normalized} is already taken — choose another or click Reroll.`;
            submitBtn.disabled = true;
            return;
          }
          if (check.status === HandleAvailability.Suspended) {
            validationHint.textContent = `@${check.normalized} is unavailable.`;
            submitBtn.disabled = true;
            return;
          }
          validationHint.textContent = `Available: @${check.normalized}`;
          submitBtn.disabled = disabled;
        }
        handleInput.addEventListener('input', updateValidation);
        updateValidation();

        const handleForm = el('form', {
          className: 'stack',
          onSubmit: ev => {
            ev.preventDefault();
            if (disabled || submitBtn.disabled) return;
            void runBusy(
              'Checking handle availability…',
              async updateBusy => {
                await runtime.sync();
                const freshHandles = await ensureResolvedHandles(runtime, { force: true });
                const check = checkHandleAvailability({
                  rawHandle: handleInput.value,
                  resolvedHandles: freshHandles,
                  validateHandle: wasmValidateHandle,
                  normalizeHandle: wasmNormalizeHandle,
                });
                const ownPkHex = view.identity?.personaPk0Hex ?? '';
                const existingOwner = check.normalized ? freshHandles?.owners?.get?.(check.normalized) : null;
                const alreadyOwnedBySelf = Boolean(
                  existingOwner?.personaPk instanceof Uint8Array
                  && bytesToHex(existingOwner.personaPk).toLowerCase() === ownPkHex,
                );
                if (alreadyOwnedBySelf) {
                  const saved = await activeVault.save({
                    ...vaultRecord,
                    handle: check.normalized,
                    handleClaimSeq: String(existingOwner.ownerClaimSeq ?? view.standing.confirmedClaimSeq ?? ''),
                  });
                  if (saved.status !== VaultStatus.Saved) {
                    throw new Error(`Could not save handle in vault (${saved.status})`);
                  }
                  return;
                }
                if (check.status !== HandleAvailability.Available) {
                  if (check.status === HandleAvailability.Taken) {
                    throw new Error(`Handle @${check.normalized} is already taken. Choose another handle.`);
                  }
                  if (check.status === HandleAvailability.Suspended) {
                    throw new Error(`Handle @${check.normalized} is unavailable.`);
                  }
                  throw new Error('Could not verify handle availability against the state log.');
                }
                const normalized = check.normalized;
                const entropy = hexToBytes(vaultRecord.entropyHex);
                const ep = BigInt(view.targetEpoch);
                let claimSeq = view.standing.confirmedClaimSeq ? BigInt(view.standing.confirmedClaimSeq) : null;
                if (!isNamingOnly) {
                  updateBusy('Generating zero-knowledge claim proof…');
                  const isInitialEpoch = view.targetEpoch === String(config?.genesis?.initial_epoch ?? 1);
                  const modeOverride = isInitialEpoch
                    ? RolloverMode.Day1Onboarding
                    : (view.isZeroLeadEpoch ? RolloverMode.EmergencyZeroLead : undefined);
                  const claimed = await session.claimPersona({
                    epoch: ep,
                    slot: 0,
                    entropy,
                    personaSeed: view.identity.personaSeed0,
                    ...(modeOverride ? { modeOverride } : {}),
                  });
                  claimSeq = claimed.claimSeq;
                  await runtime.sync();
                }
                if (claimSeq === null) {
                  throw new Error('Could not resolve confirmed claim sequence for handle naming');
                }
                if (!view.boardKeyHex) {
                  throw new Error('Community key for this term is missing');
                }
                updateBusy(`Publishing @${normalized}…`);
                await session.publishPersonaName({
                  epoch: ep,
                  claimSeq,
                  personaSeed: view.identity.personaSeed0,
                  boardKey: hexToBytes(view.boardKeyHex),
                  handle: normalized,
                });
                const saved = await activeVault.save({
                  ...vaultRecord,
                  handle: normalized,
                  handleClaimSeq: String(claimSeq),
                });
                if (saved.status !== VaultStatus.Saved) {
                  throw new Error(`Could not save handle in vault (${saved.status})`);
                }
                const targetClaimSeq = BigInt(claimSeq);
                await waitForConfirmedHandle({
                  syncFn: () => runtime.sync(),
                  isConfirmedFn: () => {
                    const st = runtime.session?.getState?.();
                    if (!st) return false;
                    return st.names instanceof Map && st.names.has(targetClaimSeq);
                  },
                  onWaiting: () => updateBusy(`Confirming @${normalized} on the log…`),
                });
                await ensureResolvedHandles(runtime, { force: true });
              },
            );
          },
        }, [
          el('label', {}, [
            'Handle',
            el('div', { className: 'input-action' }, [
              handleInput,
              el('button', {
                id: 'onboarding-reroll-handle',
                type: 'button',
                className: 'secondary',
                disabled,
                textContent: 'Reroll',
                onClick: () => {
                  handleInput.value = generateRandomHandle();
                  updateValidation();
                },
              }),
            ]),
          ]),
          validationHint,
          submitBtn,
        ]);

        return el('div', { className: 'card onboarding-card handle-onboarding' }, [
          el('div', { className: 'panel-head' }, [el('h3', { textContent: 'Choose your @handle' })]),
          el('div', { className: 'panel-body stack' }, [
            el('p', {
              className: 'hint',
              textContent: 'Other members see this handle on what you post and send. It is encrypted so the server cannot read it.',
            }),
            handleForm,
          ]),
        ]);
      }

      case OnboardingStep.EnrolledReady: {
        // Only shown in #onboarding-root if boardKeyHex is missing (awaiting wrap recovery).
        return el('div', { className: 'card onboarding-card' }, [
          el('div', { className: 'panel-head' }, [el('h3', { textContent: 'Awaiting community key' })]),
          el('div', { className: 'panel-body stack' }, [
            el('div', { className: 'onboarding-intro' }, [
              el('span', { className: 'eyebrow', textContent: `Term ${view.targetEpoch}` }),
              el('h2', { textContent: 'Membership verified — waiting for community key' }),
              el('p', {
                className: 'hint',
                textContent: 'Your 12-word phrase verified your standing on the roll. Waiting for an administrator or member to deliver this term’s encrypted community key so this device can decrypt handles and boards.',
              }),
            ]),
            el('div', { className: 'actions' }, [
              el('button', {
                id: 'btn-fetch-board-key',
                type: 'button',
                className: 'compact',
                disabled,
                textContent: 'Check for community key',
                onClick: () => void runBusy('Checking for this term’s community key…', async () => {
                  const found = await tryRecoverBoardKeyFromWrap(runtime, view, vaultRecord);
                  if (!found) {
                    throw new Error('This term’s community key hasn’t been delivered for your pass yet. Try again shortly.');
                  }
                }),
              }),
              el('button', {
                id: 'btn-sync-now',
                type: 'button',
                className: 'secondary compact',
                disabled,
                textContent: 'Check now',
                onClick: () => void runBusy('Checking for updates…', () => runtime.sync()),
              }),
            ]),
          ]),
        ]);
      }

      default:
        return null;
    }
  }

  function buildContextSnapshot() {
    const runtime = getRuntime();
    const vaultRecord = activeVault?.getCached?.() ?? null;
    const config = runtime?.config ?? null;
    const protocolState = runtime?.session?.getState?.() ?? null;
    const admin = (vaultRecord && config && protocolState)
      ? deriveAdminSigningActor({
        entropy: hexToBytes(vaultRecord.entropyHex),
        deploymentId: config.deploymentId,
        adminSet: protocolState.adminSet,
      })
      : { isAdmin: false, index: -1, actor: null, ed25519PkHex: null };
    const modStatus = resolvePersonaModeratorStatus({
      protocolState,
      personaPkHex: lastView?.identity?.personaPk0Hex,
    });
    const moderator = (vaultRecord && config && modStatus.isActive && lastView?.identity?.personaSeed0)
      ? {
        ...modStatus,
        actor: deriveModeratorSigningKeypairs(lastView.identity.personaSeed0, config.deploymentId),
      }
      : { ...modStatus, actor: null };
    async function recordAnonUsedSlot(epoch, kind, slot) {
      const current = activeVault?.getCached?.();
      if (!current) throw new Error('Cannot record anonymous write slot while membership is locked.');
      if (kind !== 'board' && kind !== 'responses') {
        throw new Error(`Unsupported anonymous slot kind: ${String(kind)}`);
      }
      const slotNum = Number(slot);
      if (!Number.isSafeInteger(slotNum) || slotNum < 0 || slotNum >= 64) {
        throw new RangeError(`Anonymous slot out of range: ${String(slot)}`);
      }
      const bucketKey = `${String(BigInt(epoch))}:${kind}`;
      const existing = current.anonUsedSlots?.[bucketKey] ?? [];
      if (existing.includes(slotNum)) return;
      const nextSlots = [...existing, slotNum].sort((a, b) => a - b);
      const nextMap = {
        ...(current.anonUsedSlots ?? {}),
        [bucketKey]: nextSlots,
      };
      const saved = await activeVault.save({ ...current, anonUsedSlots: nextMap });
      if (saved.status !== VaultStatus.Saved) {
        throw new Error(`Could not persist anonymous write slot (${saved.status}).`);
      }
    }

    return {
      runtime,
      session: runtime?.session ?? null,
      config,
      protocolState,
      vaultRecord,
      resolvedHandles,
      view: lastView,
      admin,
      moderator,
      targetEpoch: lastView?.targetEpoch ?? null,
      boardKeyHex: lastView?.boardKeyHex ?? null,
      identity: lastView?.identity ?? null,
      standing: lastView?.standing ?? null,
      recordAnonUsedSlot,
    };
  }

  return {
    async refresh() {
      const runtime = getRuntime();
      if (runtime?.session && runtime?.config) {
        try {
          await ensureVault(runtime);
          await ensureResolvedHandles(runtime);
        } catch (err) {
          errorMessage = err?.message || String(err);
        }
      }
      render();
    },
    getStep: () => lastView?.step ?? null,
    isUnlocked: () => Boolean(activeVault?.isUnlocked?.()),
    getContext: () => buildContextSnapshot(),
    async saveBoardKeyForEpoch(epochStr, boardKeyHex) {
      const current = activeVault?.getCached?.();
      if (!current) throw new Error('Membership is locked');
      const saved = await activeVault.save({
        ...current,
        boardKeys: { ...(current.boardKeys ?? {}), [String(epochStr)]: String(boardKeyHex).toLowerCase() },
      });
      if (saved.status !== VaultStatus.Saved) {
        throw new Error(`Could not save board key (${saved.status})`);
      }
      render();
    },
    setActivePanels({ suppressOnboardingCard, membershipVisible }) {
      const nextSuppress = Boolean(suppressOnboardingCard);
      const nextMembership = Boolean(membershipVisible);
      if (suppressCard !== nextSuppress || showMembershipTab !== nextMembership) {
        suppressCard = nextSuppress;
        showMembershipTab = nextMembership;
        membershipMessage = null;
        errorMessage = null;
        if (nextMembership) {
          void modReportsQueue.refresh({ force: true });
        }
        render();
      }
    },
    async setMuted(targetPkHex, shouldMute) {
      const current = activeVault?.getCached?.();
      if (!current) throw new Error('Membership is locked');
      const norm = String(targetPkHex).toLowerCase();
      const set = new Set(current.mutedPks ?? []);
      if (shouldMute) set.add(norm);
      else set.delete(norm);
      const saved = await activeVault.save({ ...current, mutedPks: [...set] });
      if (saved.status !== VaultStatus.Saved) {
        throw new Error(`Could not save mute list (${saved.status})`);
      }
      render();
    },
    async recordPollVote(pollId, choiceIndex) {
      const current = activeVault?.getCached?.();
      if (!current) throw new Error('Membership is locked');
      const nextVotes = { ...(current.votedPolls ?? {}), [String(pollId).toLowerCase()]: choiceIndex };
      const saved = await activeVault.save({ ...current, votedPolls: nextVotes });
      if (saved.status !== VaultStatus.Saved) {
        throw new Error(`Could not record local vote state (${saved.status})`);
      }
      render();
    },
    async setSavedHandle(peerPkHex, shouldSave) {
      const current = activeVault?.getCached?.();
      if (!current) throw new Error('Membership is locked');
      const norm = String(peerPkHex).toLowerCase();
      const set = new Set(current.savedHandles ?? []);
      if (shouldSave) set.add(norm);
      else set.delete(norm);
      const saved = await activeVault.save({ ...current, savedHandles: [...set] });
      if (saved.status !== VaultStatus.Saved) {
        throw new Error(`Could not update saved handles (${saved.status})`);
      }
      render();
    },
    async setIgnoredPeer(peerPkHex, shouldIgnore) {
      const current = activeVault?.getCached?.();
      if (!current) throw new Error('Membership is locked');
      const norm = String(peerPkHex).toLowerCase();
      const set = new Set(current.ignoredPks ?? []);
      if (shouldIgnore) set.add(norm);
      else set.delete(norm);
      const saved = await activeVault.save({ ...current, ignoredPks: [...set] });
      if (saved.status !== VaultStatus.Saved) {
        throw new Error(`Could not update ignored conversations (${saved.status})`);
      }
      render();
    },
    async markRepliesSeen(replyIds) {
      const current = activeVault?.getCached?.();
      if (!current || !Array.isArray(replyIds) || replyIds.length === 0) return;
      const prev = current.seenReplyIds ?? [];
      const next = mergeSeenObjectIds(prev, replyIds);
      if (next.length === prev.length && next.every((id, i) => id === prev[i])) return;
      await activeVault.save({ ...current, seenReplyIds: next }).catch(() => {});
    },
    async markDmsSeen(dmIds) {
      const current = activeVault?.getCached?.();
      if (!current || !Array.isArray(dmIds) || dmIds.length === 0) return;
      const prev = current.seenDmIds ?? [];
      const next = mergeSeenObjectIds(prev, dmIds);
      if (next.length === prev.length && next.every((id, i) => id === prev[i])) return;
      await activeVault.save({ ...current, seenDmIds: next }).catch(() => {});
    },
    async markJobsRepliesSeen(replyIds) {
      const current = activeVault?.getCached?.();
      if (!current || !Array.isArray(replyIds) || replyIds.length === 0) return;
      const prev = current.seenJobsReplyIds ?? [];
      const next = mergeSeenObjectIds(prev, replyIds);
      if (next.length === prev.length && next.every((id, i) => id === prev[i])) return;
      await activeVault.save({ ...current, seenJobsReplyIds: next }).catch(() => {});
    },
    async saveRevealedContact(hid, entry) {
      const current = activeVault?.getCached?.();
      if (!current) throw new Error('Membership is locked');
      const normHid = String(hid).toLowerCase();
      const nextMap = {
        ...(current.revealedContacts ?? {}),
        [normHid]: {
          peerPkHex: String(entry.peerPkHex).toLowerCase(),
          epoch: String(entry.epoch ?? ''),
          name: String(entry.name),
          contact: String(entry.contact),
          note: String(entry.note ?? ''),
          ...(entry.senderSig ? { senderSig: String(entry.senderSig).toLowerCase() } : {}),
          ...(entry.senderRole ? { senderRole: String(entry.senderRole) } : {}),
        },
      };
      const saved = await activeVault.save({ ...current, revealedContacts: nextMap });
      if (saved.status !== VaultStatus.Saved) {
        throw new Error(`Could not save revealed contact (${saved.status})`);
      }
      render();
    },
    async savePendingIntro(hid, entry) {
      const current = activeVault?.getCached?.();
      if (!current) throw new Error('Membership is locked');
      const normHid = String(hid).toLowerCase();
      const nextMap = {
        ...(current.pendingIntros ?? {}),
        [normHid]: {
          epoch: String(entry.epoch ?? ''),
          depositKeyHex: String(entry.depositKeyHex).toLowerCase(),
          ownPkgHash: String(entry.ownPkgHash).toLowerCase(),
          acceptedPeerPkgHash: entry.acceptedPeerPkgHash ? String(entry.acceptedPeerPkgHash).toLowerCase() : null,
        },
      };
      const saved = await activeVault.save({ ...current, pendingIntros: nextMap });
      if (saved.status !== VaultStatus.Saved) {
        throw new Error(`Could not save pending contact exchange state (${saved.status})`);
      }
    },
    async clearPendingIntro(hid) {
      const current = activeVault?.getCached?.();
      if (!current) return;
      const normHid = String(hid).toLowerCase();
      if (!current.pendingIntros || !(normHid in current.pendingIntros)) return;
      const nextMap = { ...current.pendingIntros };
      delete nextMap[normHid];
      await activeVault.save({ ...current, pendingIntros: nextMap }).catch(() => {});
    },
    getBoardKeyBytes: epoch => {
      const rec = activeVault?.getCached?.();
      const hex = rec?.boardKeys?.[String(epoch)] ?? null;
      return hex ? hexToBytes(hex) : null;
    },
    lock() {
      stopSealPoll();
      stopPauseCountdown();
      getRuntime()?.setLeaseRenewalPaused?.(false);
      clearTabSession(getRuntime()?.config);
      tabSessionRestoredFor = null;
      activeVault?.lock?.();
      quickUnlockPending = false;
      quickUnlockError = null;
      draftHandle = '';
      rolloverHandleChoice = RolloverHandleChoice.KeepExisting;
      directAdmitState = null;
      resolvedHandles = null;
      resolvedHandlesCacheKey = null;
      pendingModAcceptPkHex = null;
      resolveHandlesInFlight = null;
      wrapRecoverAttemptedKey = null;
      wrapRecoverInFlight = null;
      adminKeyAttemptedKey = null;
      adminKeyInFlight = null;
      peerWrapAttemptedKey = null;
      peerWrapInFlight = null;
      usedPeerWrapSlotsByEpoch.clear();
      modReportsQueue.reset();
      membershipMessage = null;
      autoFocusedUnlockPassphrase = false;
      errorMessage = null;
      showMembershipTab = false;
      suppressCard = false;
      lastRenderedCardKey = null;
      render();
    },
    dispose() {
      if (typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
        window.removeEventListener('hashchange', onHashChange);
      }
      stopSealPoll();
      stopPauseCountdown();
      getRuntime()?.setLeaseRenewalPaused?.(false);
      clearTabSession(getRuntime()?.config);
      tabSessionRestoredFor = null;
      activeVault?.lock?.();
      activeVault = null;
      activeSessionRef = null;
      directAdmitState = null;
      resolvedHandles = null;
      resolvedHandlesCacheKey = null;
      pendingModAcceptPkHex = null;
      resolveHandlesInFlight = null;
      wrapRecoverAttemptedKey = null;
      wrapRecoverInFlight = null;
      adminKeyAttemptedKey = null;
      adminKeyInFlight = null;
      peerWrapAttemptedKey = null;
      peerWrapInFlight = null;
      usedPeerWrapSlotsByEpoch.clear();
      modReportsQueue.reset();
    },
  };
}
