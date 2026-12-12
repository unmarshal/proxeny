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
import { mountAdminController } from './v2/admin_ui.mjs';
import { mountBoardController } from './v2/board_ui.mjs';
import { defaultCommunitySettings } from './v2/community_settings.mjs';
import { motdDismissalKey, parseGuideBlocks, renderGuideBlocks } from './v2/guide.mjs';
import { mountJobsController } from './v2/jobs_ui.mjs';
import { mountMessagesController } from './v2/messages_ui.mjs';
import { formatNavHash, HistoryAction, NavRouteKind, parseNavHash, resolvePermittedTab } from './v2/navigation.mjs';
import { OnboardingStep } from './v2/onboarding.mjs';
import { mountOnboardingController } from './v2/onboarding_ui.mjs';
import { mountPollsController } from './v2/polls_ui.mjs';
import { createQrScanner } from './v2/qr_scanner.mjs';
import { createIndexedDbV2Store } from './v2/storage.mjs';

const StatusTone = Object.freeze({
  Standing: 'standing',
  Neutral: 'neutral',
  Alarm: 'alarm',
});

const THEME_COLORS = { dark: '#0b0c0e', light: '#f7f6f4' };

const byId = id => document.getElementById(id);

function badge(text, tone = StatusTone.Standing) {
  const el = byId('badge');
  if (!el) return;
  el.textContent = text;
  el.classList.toggle('warn', tone === StatusTone.Alarm);
  el.classList.toggle('neutral', tone === StatusTone.Neutral);
}

function message(text, error = false) {
  const el = byId('message');
  if (!el) return;
  el.textContent = text;
  el.hidden = !text;
  el.classList.toggle('error', Boolean(error && text));
}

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
  const tagline = byId('tagline');
  if (tagline) {
    tagline.textContent = activeConfig.tagline ?? '';
    tagline.hidden = !activeConfig.tagline;
  }
  if (activeConfig.branding.favicon && byId('community-favicon')) {
    byId('community-favicon').href = activeConfig.branding.favicon;
  }
  const image = byId('community-image');
  if (image) {
    image.alt = activeConfig.branding.imageAlt;
    image.hidden = !activeConfig.branding.image;
    if (activeConfig.branding.image) image.src = activeConfig.branding.image;
  }
  if (byId('community')) byId('community').textContent = activeConfig.communityName;
  document.title = activeConfig.communityName;
}

function renderSecurityAlarm(alarmMessage) {
  badge('Security Alarm', StatusTone.Alarm);
  message(alarmMessage, true);
  const handoff = byId('tab-handoff-actions');
  if (handoff) handoff.hidden = true;
}

function renderV2Posture(posture) {
  const view = formatV2PostureStatus(posture);
  const tone = view.tone === 'alarm'
    ? StatusTone.Alarm
    : (view.tone === 'standing' ? StatusTone.Standing : StatusTone.Neutral);
  badge(view.badgeText, tone);
  const postureNoteEl = byId('telemetry-posture-note');
  if (postureNoteEl) {
    postureNoteEl.textContent = view.telemetryNote || '';
    postureNoteEl.title = view.telemetryNoteTitle || '';
    postureNoteEl.hidden = !view.telemetryNote;
  }
  message(view.bannerText || '', view.isError);
  const handoff = byId('tab-handoff-actions');
  if (handoff) handoff.hidden = !view.showTakeOver;
}

async function fetchRawCommunityConfig() {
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

async function initialize({ bundledWasmBindings = null } = {}) {
  const v2Store = await createIndexedDbV2Store();
  let storageTarget = null;
  try { storageTarget = localStorage; } catch { /* Ignore unavailable localStorage. */ }
  const persistedState = await inspectPersistedV2Origin(v2Store, { storageTarget });

  if (persistedState.isV2Sticky) {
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
    badge('v2 Halted', StatusTone.Alarm);
    message(storageMsg, true);
    globalThis.__proxenyV2Runtime = Object.freeze({
      gate: 'halted_pin_unavailable',
      decision: OriginBootDecision.HaltStorageUnavailable,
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

  switch (decision) {
    case OriginBootDecision.HaltPersistedAlarm: {
      const alarmMsg = persistedState.persistedAlarm?.message || 'Persisted compromise alarm. Session halted.';
      renderSecurityAlarm(alarmMsg);
      globalThis.__proxenyV2Runtime = Object.freeze({
        gate: 'halted_compromise',
        decision,
        getPosture: () => ({ gate: 'halted_compromise', alarmEvidence: persistedState.persistedAlarm }),
      });
      return;
    }

    case OriginBootDecision.HaltStorageUnavailable: {
      badge('v2 Halted', StatusTone.Alarm);
      message('Strict IndexedDB storage is unavailable on this v2-bound origin. Session halted to prevent rollback.', true);
      globalThis.__proxenyV2Runtime = Object.freeze({
        gate: 'halted_pin_unavailable',
        decision,
        getPosture: () => ({ gate: 'halted_pin_unavailable', alarmEvidence: null }),
      });
      return;
    }

    case OriginBootDecision.HaltDowngradeAlarm: {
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

    case OriginBootDecision.HaltUnsupportedConfig: {
      const detail = loaded.reason ? ` (${loaded.reason})` : '';
      badge('v2 Halted', StatusTone.Alarm);
      message(`Unsupported or invalid community configuration${detail}. Session halted.`, true);
      globalThis.__proxenyV2Runtime = Object.freeze({
        gate: 'halted_trust_failure',
        decision,
        getPosture: () => ({ gate: 'halted_trust_failure', alarmEvidence: null }),
      });
      return;
    }

    case OriginBootDecision.V2ConfigOffline: {
      badge('v2 Offline', StatusTone.Neutral);
      message(`Unable to reach community configuration (${loaded.reason}). Reload when back online.`);
      globalThis.__proxenyV2Runtime = Object.freeze({
        gate: 'not_synced',
        decision,
        getPosture: () => ({ gate: 'not_synced', alarmEvidence: null }),
      });
      return;
    }

    case OriginBootDecision.V2Disabled: {
      if (typeof loaded.raw?.communityName === 'string' && loaded.raw.communityName.trim()) {
        const title = loaded.raw.communityName.trim();
        if (byId('community')) byId('community').textContent = title;
        document.title = title;
      }
      if ('serviceWorker' in navigator) {
        navigator.serviceWorker.register('./sw.js', { updateViaCache: 'none' }).catch(() => {});
      }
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

    case OriginBootDecision.BootV2:
      break;

    default: {
      badge('v2 Halted', StatusTone.Alarm);
      message(`Unexpected boot decision (${String(decision)}). Session halted.`, true);
      globalThis.__proxenyV2Runtime = Object.freeze({
        gate: 'halted_trust_failure',
        decision,
        getPosture: () => ({ gate: 'halted_trust_failure', alarmEvidence: null }),
      });
      return;
    }
  }

  if (typeof loaded.raw?.communityName === 'string' && loaded.raw.communityName.trim()) {
    const title = loaded.raw.communityName.trim();
    if (byId('community')) byId('community').textContent = title;
    document.title = title;
  }
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('./sw.js', { updateViaCache: 'none' }).catch(() => {});
  }

  let v2Runtime = null;
  let communitySettings = null;
  let activeMemberTab = 'board';
  const onboardingRoot = byId('onboarding-root');
  const boardRoot = byId('board-root');
  const messagesRoot = byId('messages-root');
  const pollsRoot = byId('polls-root');
  const membershipRoot = byId('membership-root');
  const adminRoot = byId('admin-root');
  const jobsRoot = byId('jobs-root');
  const memberTabsEl = byId('member-tabs');
  const lockBtnEl = byId('lock-btn');
  const howItWorksDialog = byId('how-it-works-dialog');
  const openGuideBtn = byId('open-guide-btn');
  const memberGuideDialog = byId('member-guide-dialog');
  const memberGuideTitleEl = byId('member-guide-dialog-title');
  const memberGuideBody = byId('member-guide-dialog-body');
  const globalMotdEl = byId('global-motd');
  let tabStorageKey = null;

  function renderGlobalMotd({ canShowTabs, effectiveSettings }) {
    if (!globalMotdEl) return;
    const motdText = canShowTabs && typeof effectiveSettings?.motd === 'string'
      ? effectiveSettings.motd.trim()
      : '';
    const deploymentId = v2Runtime?.config?.deploymentId ?? '';
    if (!motdText || !deploymentId) {
      globalMotdEl.hidden = true;
      globalMotdEl.replaceChildren();
      return;
    }
    let dismissKey = null;
    let dismissed = false;
    try {
      dismissKey = motdDismissalKey(deploymentId, motdText);
      dismissed = localStorage.getItem(dismissKey) === '1';
    } catch {
      dismissed = false;
    }
    if (dismissed) {
      globalMotdEl.hidden = true;
      globalMotdEl.replaceChildren();
      return;
    }
    const head = document.createElement('div');
    head.className = 'motd-head';
    const eyebrow = document.createElement('span');
    eyebrow.className = 'eyebrow';
    eyebrow.textContent = 'Notice';
    const dismissBtn = document.createElement('button');
    dismissBtn.id = 'board-motd-dismiss';
    dismissBtn.type = 'button';
    dismissBtn.className = 'ghost compact';
    dismissBtn.textContent = 'Dismiss';
    dismissBtn.addEventListener('click', () => {
      if (dismissKey) {
        try { localStorage.setItem(dismissKey, '1'); } catch { /* Ignore unavailable localStorage. */ }
      }
      globalMotdEl.hidden = true;
      globalMotdEl.replaceChildren();
    });
    head.append(eyebrow, dismissBtn);

    const body = document.createElement('p');
    body.id = 'board-motd-body';
    body.className = 'motd-body';
    body.textContent = motdText;

    globalMotdEl.replaceChildren(head, body);
    globalMotdEl.hidden = false;
  }

  try { void navigator.storage?.persist?.().catch(() => {}); } catch { /* Ignore unavailable Storage API. */ }

  const tabButtons = {
    board: byId('tab-board'),
    messages: byId('tab-messages'),
    polls: byId('tab-polls'),
    jobs: byId('tab-jobs'),
    membership: byId('tab-membership'),
    admin: byId('tab-admin'),
  };

  let qrScanCallback = null;
  const qrScanner = createQrScanner({
    dialog: byId('qr-scanner-dialog'),
    video: byId('qr-scanner-video'),
    statusEl: byId('qr-scanner-status'),
    closeBtn: byId('qr-scanner-close'),
    photoBtn: byId('qr-scanner-photo'),
    fileInput: byId('qr-scanner-file'),
    onScanned: text => {
      const cb = qrScanCallback;
      qrScanCallback = null;
      cb?.(text);
    },
  });

  function openHowItWorks() {
    if (howItWorksDialog && typeof howItWorksDialog.showModal === 'function') {
      if (!howItWorksDialog.open) howItWorksDialog.showModal();
    }
  }
  byId('open-how-it-works')?.addEventListener('click', openHowItWorks);
  byId('how-it-works-close')?.addEventListener('click', () => howItWorksDialog?.close?.());
  howItWorksDialog?.addEventListener('click', ev => {
    if (ev.target === howItWorksDialog) howItWorksDialog.close();
  });

  function openMemberGuide() {
    if (memberGuideDialog && typeof memberGuideDialog.showModal === 'function') {
      if (!memberGuideDialog.open) memberGuideDialog.showModal();
    }
  }
  openGuideBtn?.addEventListener('click', openMemberGuide);
  byId('member-guide-close')?.addEventListener('click', () => memberGuideDialog?.close?.());
  memberGuideDialog?.addEventListener('click', ev => {
    if (ev.target === memberGuideDialog) memberGuideDialog.close();
  });

  function persistActiveTab(tab) {
    if (!tabStorageKey) return;
    try { sessionStorage.setItem(tabStorageKey, tab); } catch { /* Ignore unavailable sessionStorage. */ }
  }

  function restoreActiveTab() {
    if (!tabStorageKey) return;
    try {
      const saved = sessionStorage.getItem(tabStorageKey);
      if (saved && Object.hasOwn(tabButtons, saved)) activeMemberTab = saved;
    } catch { /* Ignore unavailable sessionStorage. */ }
  }

  let board = null;
  let messages = null;
  let polls = null;
  let admin = null;
  let jobs = null;
  let onboarding = null;
  let settingsLoadedOnUnlock = false;
  let navInitializedForUnlock = false;
  let activeMessagePeerPk = null;
  const getEffectiveCommunitySettings = () => communitySettings ?? defaultCommunitySettings(v2Runtime?.config);

  function updateBrowserHistory({ tab, peerPk = null, historyAction = HistoryAction.Push }) {
    if (historyAction === HistoryAction.None || typeof window === 'undefined' || !window.history) return;
    if (window.location.hash.startsWith('#invite=')) return;
    const nextHash = formatNavHash({ tab, peerPk });
    if (window.location.hash === nextHash) return;
    const nextUrl = window.location.pathname + window.location.search + nextHash;
    const stateObj = { tab, peerPk: tab === 'messages' ? (peerPk ?? null) : null };
    try {
      if (historyAction === HistoryAction.Replace) {
        window.history.replaceState(stateObj, '', nextUrl);
      } else {
        window.history.pushState(stateObj, '', nextUrl);
      }
    } catch { /* Ignore restricted history APIs. */ }
  }

  function navigateTo(tab, { peerPk = undefined, historyAction = HistoryAction.Push, focusComposer = false } = {}) {
    const ctx = onboarding?.getContext?.() ?? {};
    const isAdmin = Boolean(ctx.admin?.isAdmin);
    const jobsEnabled = Boolean(v2Runtime?.config?.features?.jobs);
    const permitted = resolvePermittedTab({ tab, isAdmin, jobsEnabled });
    activeMemberTab = permitted;
    activeMessagePeerPk = permitted === 'messages' ? (peerPk ?? null) : null;
    persistActiveTab(permitted);
    if (permitted === 'messages' && peerPk !== undefined) {
      messages?.openConversationWithPeer(peerPk, { focusComposer });
    }
    updateBrowserHistory({ tab: permitted, peerPk: activeMessagePeerPk, historyAction });
    syncMemberTabs({ view: ctx.view, admin: ctx.admin });
  }

  const syncMemberTabs = ({ view, admin: adminInfo } = {}) => {
    const canShowTabs = view?.step === OnboardingStep.EnrolledReady && Boolean(view?.boardKeyHex);
    const isAdmin = Boolean(adminInfo?.isAdmin ?? onboarding?.getContext?.()?.admin?.isAdmin);
    const jobsEnabled = Boolean(v2Runtime?.config?.features?.jobs);
    if (canShowTabs && !navInitializedForUnlock) {
      navInitializedForUnlock = true;
      const parsed = parseNavHash(window.location.hash);
      if (parsed.kind === NavRouteKind.Tab) {
        activeMemberTab = resolvePermittedTab({ tab: parsed.tab, isAdmin, jobsEnabled });
        activeMessagePeerPk = activeMemberTab === 'messages' ? parsed.peerPk : null;
        if (activeMemberTab === 'messages' && parsed.peerPk) {
          messages?.openConversationWithPeer(parsed.peerPk, { focusComposer: false });
        }
        persistActiveTab(activeMemberTab);
      }
      updateBrowserHistory({
        tab: resolvePermittedTab({ tab: activeMemberTab, isAdmin, jobsEnabled }),
        peerPk: activeMessagePeerPk,
        historyAction: HistoryAction.Replace,
      });
    } else if (!canShowTabs) {
      navInitializedForUnlock = false;
    }
    if (canShowTabs && !settingsLoadedOnUnlock) {
      settingsLoadedOnUnlock = true;
      void board?.refresh({ force: true });
      void messages?.refresh({ force: true });
      if (jobsEnabled) void jobs?.refresh();
    } else if (!canShowTabs) {
      settingsLoadedOnUnlock = false;
    }
    const effectiveSettings = getEffectiveCommunitySettings();
    renderGlobalMotd({ canShowTabs, effectiveSettings });
    const guideText = effectiveSettings?.guideBody ?? '';
    const guideTitle = effectiveSettings?.guideTitle || 'Community guide';
    const hasGuide = canShowTabs && Boolean(guideText.trim());
    if (openGuideBtn) {
      openGuideBtn.textContent = guideTitle;
      openGuideBtn.hidden = !hasGuide;
    }
    if (memberGuideTitleEl) memberGuideTitleEl.textContent = guideTitle;
    if (memberGuideBody) {
      if (hasGuide) {
        renderGuideBlocks(memberGuideBody, parseGuideBlocks(guideText));
      } else {
        memberGuideBody.replaceChildren();
        if (memberGuideDialog?.open) memberGuideDialog.close();
      }
    }
    if (memberTabsEl) memberTabsEl.hidden = !canShowTabs;
    if (tabButtons.jobs) tabButtons.jobs.hidden = !(canShowTabs && jobsEnabled);
    if (tabButtons.admin) tabButtons.admin.hidden = !(canShowTabs && isAdmin);
    if (activeMemberTab === 'admin' && !isAdmin) activeMemberTab = 'board';
    if (activeMemberTab === 'jobs' && !jobsEnabled) activeMemberTab = 'board';
    let visibleTabNum = 0;
    for (const [key, btn] of Object.entries(tabButtons)) {
      if (!btn) continue;
      if (!btn.hidden) {
        visibleTabNum += 1;
        const numEl = btn.querySelector('.nav-num');
        if (numEl) numEl.textContent = String(visibleTabNum);
      }
      const selected = canShowTabs && activeMemberTab === key;
      btn.setAttribute('aria-selected', selected ? 'true' : 'false');
      btn.tabIndex = selected ? 0 : -1;
      if (selected && !btn.hidden) {
        btn.scrollIntoView?.({ behavior: 'auto', inline: 'nearest', block: 'nearest' });
      }
    }
    const showingBoard = canShowTabs && activeMemberTab === 'board';
    const showingMessages = canShowTabs && activeMemberTab === 'messages';
    const showingPolls = canShowTabs && activeMemberTab === 'polls';
    const showingMembership = canShowTabs && activeMemberTab === 'membership';
    const showingAdmin = canShowTabs && isAdmin && activeMemberTab === 'admin';
    const showingJobs = canShowTabs && jobsEnabled && activeMemberTab === 'jobs';

    onboarding?.setActivePanels({
      suppressOnboardingCard: canShowTabs,
      membershipVisible: showingMembership,
    });
    board?.setActive(showingBoard);
    messages?.setActive(showingMessages);
    polls?.setActive(showingPolls);
    admin?.setActive(showingAdmin);
    jobs?.setActive(showingJobs);
  };

  onboarding = mountOnboardingController({
    rootEl: onboardingRoot,
    membershipRootEl: membershipRoot,
    handleEl: byId('telemetry-handle'),
    lockBtnEl,
    getRuntime: () => v2Runtime,
    getCommunitySettings: getEffectiveCommunitySettings,
    openQrScanner: cb => {
      qrScanCallback = cb;
      void qrScanner.open();
    },
    onOpenHowItWorks: openHowItWorks,
    onStateChange: syncMemberTabs,
  });

  messages = mountMessagesController({
    rootEl: messagesRoot,
    badgeEl: byId('badge-messages'),
    getContext: () => onboarding.getContext(),
    onToggleSavedHandle: async (pkHex, shouldSave) => {
      await onboarding.setSavedHandle(pkHex, shouldSave);
      messages.refresh();
    },
    onToggleIgnoredPeer: async (pkHex, shouldIgnore) => {
      await onboarding.setIgnoredPeer(pkHex, shouldIgnore);
      messages.refresh();
    },
    onMarkDmsSeen: dmIds => onboarding.markDmsSeen(dmIds),
    onSaveRevealedContact: (hid, entry) => onboarding.saveRevealedContact(hid, entry),
    onSavePendingIntro: (hid, entry) => onboarding.savePendingIntro(hid, entry),
    onClearPendingIntro: hid => onboarding.clearPendingIntro(hid),
    onSelectPeer: peerPkHex => {
      activeMessagePeerPk = peerPkHex ?? null;
      updateBrowserHistory({ tab: 'messages', peerPk: activeMessagePeerPk, historyAction: HistoryAction.Push });
    },
  });

  board = mountBoardController({
    rootEl: boardRoot,
    getContext: () => onboarding.getContext(),
    getCommunitySettings: getEffectiveCommunitySettings,
    onToggleMute: async (pkHex, shouldMute) => {
      await onboarding.setMuted(pkHex, shouldMute);
      board.refresh();
    },
    onDirectMessage: peerPkHex => {
      navigateTo('messages', { peerPk: peerPkHex, historyAction: HistoryAction.Push, focusComposer: true });
    },
    onCommunitySettings: nextSettings => {
      communitySettings = nextSettings;
      const ctx = onboarding.getContext();
      syncMemberTabs({ view: ctx.view, admin: ctx.admin });
      onboarding.refresh();
      admin?.refresh();
      jobs?.refresh();
    },
    onOpenMembership: () => {
      navigateTo('membership', { historyAction: HistoryAction.Push });
    },
  });

  polls = mountPollsController({
    rootEl: pollsRoot,
    getContext: () => onboarding.getContext(),
    onRecordVote: async (pollId, choiceIndex) => {
      await onboarding.recordPollVote(pollId, choiceIndex);
      polls.refresh();
    },
  });

  admin = mountAdminController({
    rootEl: adminRoot,
    getContext: () => onboarding.getContext(),
    getCommunitySettings: getEffectiveCommunitySettings,
    openQrScanner: cb => {
      qrScanCallback = cb;
      void qrScanner.open();
    },
    onBoardKeyOpened: async (epStr, bkHex) => {
      await onboarding.saveBoardKeyForEpoch(epStr, bkHex);
    },
    onSettingsUpdated: async () => {
      await board.refresh({ force: true });
    },
    onSynced: async () => {
      await onboarding.refresh();
    },
  });

  jobs = mountJobsController({
    rootEl: jobsRoot,
    badgeEl: byId('badge-jobs'),
    getContext: () => onboarding.getContext(),
    getCommunitySettings: getEffectiveCommunitySettings,
    onDirectMessage: peerPkHex => {
      navigateTo('messages', { peerPk: peerPkHex, historyAction: HistoryAction.Push, focusComposer: true });
    },
    onMarkJobsRepliesSeen: replyIds => onboarding.markJobsRepliesSeen(replyIds),
  });

  const tabOrder = ['board', 'messages', 'polls', 'jobs', 'membership', 'admin'];
  for (const [key, btn] of Object.entries(tabButtons)) {
    btn?.addEventListener('click', () => {
      navigateTo(key, { historyAction: HistoryAction.Push });
    });
    btn?.addEventListener('keydown', ev => {
      if (ev.key !== 'ArrowRight' && ev.key !== 'ArrowLeft') return;
      const visibleKeys = tabOrder.filter(k => tabButtons[k] && !tabButtons[k].hidden);
      const idx = visibleKeys.indexOf(key);
      if (idx < 0 || visibleKeys.length < 2) return;
      ev.preventDefault();
      const offset = ev.key === 'ArrowRight' ? 1 : -1;
      const nextKey = visibleKeys[(idx + offset + visibleKeys.length) % visibleKeys.length];
      navigateTo(nextKey, { historyAction: HistoryAction.Push });
      tabButtons[nextKey]?.focus();
    });
  }

  function onPopState() {
    const parsed = parseNavHash(window.location.hash);
    if (parsed.kind === NavRouteKind.Invite) return;
    const ctx = onboarding?.getContext?.();
    const canShowTabs = ctx?.view?.step === OnboardingStep.EnrolledReady && Boolean(ctx?.view?.boardKeyHex);
    if (!canShowTabs) return;
    if (parsed.kind === NavRouteKind.Tab) {
      navigateTo(parsed.tab, {
        peerPk: parsed.tab === 'messages' ? parsed.peerPk : undefined,
        historyAction: HistoryAction.None,
      });
    } else if (parsed.kind === NavRouteKind.Empty) {
      navigateTo('board', { historyAction: HistoryAction.None });
    }
  }
  window.addEventListener('popstate', onPopState);

  document.addEventListener('keydown', ev => {
    if (ev.metaKey || ev.ctrlKey || ev.altKey) return;
    if (ev.target instanceof Element && (ev.target.isContentEditable || ev.target.closest('input, textarea, select'))) {
      return;
    }
    const ctx = onboarding.getContext();
    const canShowTabs = ctx?.view?.step === OnboardingStep.EnrolledReady && Boolean(ctx?.view?.boardKeyHex);
    if (!canShowTabs) return;
    if (/^[1-6]$/u.test(ev.key)) {
      const visibleKeys = tabOrder.filter(k => tabButtons[k] && !tabButtons[k].hidden);
      const targetTab = visibleKeys[Number(ev.key) - 1];
      if (!targetTab) return;
      ev.preventDefault();
      navigateTo(targetTab, { historyAction: HistoryAction.Push });
    }
  });

  lockBtnEl?.addEventListener('click', () => {
    activeMemberTab = 'board';
    activeMessagePeerPk = null;
    communitySettings = null;
    settingsLoadedOnUnlock = false;
    navInitializedForUnlock = false;
    if (tabStorageKey) {
      try { sessionStorage.removeItem(tabStorageKey); } catch { /* Ignore unavailable sessionStorage. */ }
    }
    if (!window.location.hash.startsWith('#invite=')) {
      try { window.history.replaceState(null, '', window.location.pathname + window.location.search); } catch { /* Ignore */ }
    }
    qrScanner.close();
    board.setActive(false);
    messages.setActive(false);
    polls.setActive(false);
    admin.setActive(false);
    jobs.setActive(false);
    onboarding.lock();
  });

  function renderBootVerifyCard(progress = { phase: 'wasm', completed: 0, total: 0 }, heading = 'Verifying community state') {
    if (!onboardingRoot) return;
    const phase = progress?.phase ?? 'wasm';
    const completed = Number(progress?.completed ?? 0);
    const total = Number(progress?.total ?? 0);

    let pct = 12;
    if (phase === 'checkpoint') pct = 24;
    else if (phase === 'leaf') pct = total > 0 ? Math.min(90, 25 + Math.round((completed / total) * 65)) : 55;
    else if (phase === 'verify') pct = 94;

    const wasmDone = phase !== 'wasm';
    const logActive = phase === 'checkpoint' || phase === 'leaf';
    const logDone = phase === 'verify';
    const proofActive = phase === 'verify';

    const logLabel = total > 0
      ? `Signed checkpoint & Merkle log (${Math.min(completed, total)} / ${total} entries)`
      : 'Signed checkpoint & Merkle log';

    const makeStepRow = (label, state) => {
      const li = document.createElement('li');
      li.className = `verify-step${state === 'done' ? ' is-done' : (state === 'active' ? ' is-active' : '')}`;
      const icon = document.createElement('span');
      icon.className = 'verify-icon';
      icon.setAttribute('aria-hidden', 'true');
      if (state === 'done') {
        icon.textContent = '✓';
      } else if (state === 'active') {
        const sp = document.createElement('span');
        sp.className = 'onboarding-spinner';
        icon.appendChild(sp);
      } else {
        const dot = document.createElement('span');
        dot.className = 'verify-dot';
        icon.appendChild(dot);
      }
      const text = document.createElement('span');
      text.textContent = label;
      li.append(icon, text);
      return li;
    };

    const card = document.createElement('div');
    card.className = 'card onboarding-card';
    const body = document.createElement('div');
    body.className = 'panel-body stack';

    const intro = document.createElement('div');
    intro.className = 'onboarding-intro';
    const eyebrow = document.createElement('span');
    eyebrow.className = 'eyebrow';
    eyebrow.textContent = 'Cryptographic verification';
    const h2 = document.createElement('h2');
    h2.textContent = heading;
    const hint = document.createElement('p');
    hint.className = 'hint';
    hint.textContent = 'Checking the community log locally on your device so you never have to trust the server.';
    intro.append(eyebrow, h2, hint);

    const progressBar = document.createElement('progress');
    progressBar.className = 'verify-progress';
    progressBar.max = 100;
    progressBar.value = pct;
    progressBar.setAttribute('aria-label', heading);

    const list = document.createElement('ul');
    list.className = 'verify-steps';
    list.append(
      makeStepRow('Pinned WASM verifier (SHA-256)', wasmDone ? 'done' : 'active'),
      makeStepRow(logLabel, logDone ? 'done' : (logActive ? 'active' : 'pending')),
      makeStepRow('Zero-knowledge proofs & signatures', proofActive ? 'active' : 'pending'),
    );

    body.append(intro, progressBar, list);
    card.appendChild(body);
    onboardingRoot.hidden = false;
    onboardingRoot.replaceChildren(card);
  }

  // While unlocked, supply the member's epoch board key so subsequent syncs use read-token (zero PoW).
  function resolveBoardKeyForSync(epoch) {
    return onboarding.getBoardKeyBytes?.(epoch) ?? null;
  }

  let verifyHeading = 'Verifying community state';
  badge('Verifying…', StatusTone.Neutral);
  message('', false);
  renderBootVerifyCard({ phase: 'wasm', completed: 0, total: 0 }, verifyHeading);

  try {
    v2Runtime = await bootV2BrowserRuntime({
      config: loaded.raw,
      search: window.location.search,
      storageFlag,
      bindings: bundledWasmBindings,
      store: v2Store,
      resolveBoardKey: resolveBoardKeyForSync,
      onBootProgress: info => {
        if (!v2Runtime?.session) {
          renderBootVerifyCard(info, verifyHeading);
        }
      },
      onPosture: (() => {
        let lastPostureKey = null;
        return posture => {
          renderV2Posture(posture);
          const st = v2Runtime?.session?.getState?.();
          const nextKey = [
            posture?.gate ?? '',
            posture?.reason ?? '',
            String(posture?.treeSize ?? st?.treeSize ?? ''),
            String(st?.liveEpoch ?? ''),
          ].join('|');
          if (nextKey !== lastPostureKey) {
            lastPostureKey = nextKey;
            void onboarding.refresh();
          }
        };
      })(),
    });
  } catch (bootErr) {
    onboarding.dispose();
    if (onboardingRoot) {
      onboardingRoot.hidden = true;
      onboardingRoot.replaceChildren();
    }
    const errMsg = bootErr?.message || 'WASM integrity or v2 runtime verification failed.';
    if (bootErr?.name === 'AbortError') {
      badge('v2 Interrupted', StatusTone.Neutral);
      message('Session startup was interrupted. Reload to try again.', false);
      const handoff = byId('tab-handoff-actions');
      if (handoff) handoff.hidden = true;
      globalThis.__proxenyV2Runtime = Object.freeze({
        gate: 'not_synced',
        decision,
        getPosture: () => ({ gate: 'not_synced', alarmEvidence: null }),
      });
      return;
    }
    if (bootErr instanceof TypeError) {
      badge('v2 Offline', StatusTone.Neutral);
      message(errMsg, false);
      const handoff = byId('tab-handoff-actions');
      if (handoff) handoff.hidden = true;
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

  const takeOverBtn = byId('take-over-tab');
  let takeOverInFlight = false;
  async function runTakeOver() {
    if (takeOverInFlight) return;
    takeOverInFlight = true;
    if (takeOverBtn) {
      takeOverBtn.disabled = true;
      takeOverBtn.textContent = 'Switching…';
    }
    verifyHeading = 'Switching active session';
    badge('Verifying…', StatusTone.Neutral);
    message('', false);
    const handoff = byId('tab-handoff-actions');
    if (handoff) handoff.hidden = true;
    renderBootVerifyCard({ phase: 'wasm', completed: 0, total: 0 }, verifyHeading);
    try {
      await v2Runtime.takeOver();
      if (v2Runtime.config) {
        try { storageTarget?.setItem(V2_ORIGIN_BOUND_MARKER_KEY, '1'); } catch { /* Ignore unavailable localStorage. */ }
        applyCommunityChrome(v2Runtime.config);
      }
      const latest = v2Runtime.getPosture?.();
      if (latest) renderV2Posture(latest);
      await onboarding.refresh();
    } catch (err) {
      const latest = v2Runtime.getPosture?.();
      if (latest?.gate === 'halted_compromise') {
        renderV2Posture(latest);
        return;
      }
      const errMsg = err?.message || 'Failed to take over session in this tab.';
      badge('v2 Halted', StatusTone.Alarm);
      message(errMsg, true);
      if (handoff) handoff.hidden = true;
    } finally {
      takeOverInFlight = false;
      if (takeOverBtn) {
        takeOverBtn.disabled = false;
        takeOverBtn.textContent = 'Use here';
      }
    }
  }

  // If the user explicitly opened this tab in the foreground while another tab holds the lock,
  // automatically hand off ownership here (respecting polite yield-deferred if the old tab is mid-POST).
  // Background/restored tabs stay parked with zero Coordinator traffic until the user clicks "Use here".
  if (v2Runtime.getPosture?.()?.gate === 'parked' && document.visibilityState === 'visible') {
    await runTakeOver();
  }

  if (v2Runtime.config) {
    // Only mark the origin sticky in localStorage after WASM integrity & v2 config verification succeeded.
    try { storageTarget?.setItem(V2_ORIGIN_BOUND_MARKER_KEY, '1'); } catch { /* Ignore unavailable localStorage. */ }
    tabStorageKey = 'proxeny-v2-tab:' + v2Runtime.config.deploymentId;
    restoreActiveTab();
    applyCommunityChrome(v2Runtime.config);
  }
  await onboarding.refresh();
  takeOverBtn?.addEventListener('click', () => { void runTakeOver(); });
  globalThis.__proxenyV2Runtime = Object.freeze({
    gate: v2Runtime.gate,
    decision,
    get wasmSha256() { return v2Runtime.wasm?.sha256 ?? null; },
    getPosture: () => v2Runtime.getPosture(),
    getOnboardingStep: () => onboarding.getStep(),
    getEffectiveOpenId: () => v2Runtime.session?.getEffectiveOpenId() ?? null,
    getTreeSize: () => {
      const s = v2Runtime.session?.getState();
      return s ? String(s.treeSize) : null;
    },
    sync: async nextNowSec => {
      const p = await v2Runtime.sync(nextNowSec);
      await onboarding.refresh();
      return p;
    },
    beatHeartbeat: () => v2Runtime.heartbeat?.beat() ?? Promise.resolve(),
    takeOver: async () => {
      const posture = await v2Runtime.takeOver();
      if (v2Runtime.config) applyCommunityChrome(v2Runtime.config);
      await onboarding.refresh();
      return posture;
    },
    dispose: () => {
      window.removeEventListener('popstate', onPopState);
      qrScanner.close();
      jobs.dispose();
      admin.dispose();
      polls.dispose();
      messages.dispose();
      board.dispose();
      onboarding.dispose();
      v2Runtime.dispose();
    },
  });
}

export function startPwa(options = {}) {
  return initialize(options).catch(error => {
    badge('v2 Halted', StatusTone.Alarm);
    message('Could not initialize community runtime. ' + error.message, true);
  });
}
