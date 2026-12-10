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
import { mountOnboardingController } from './v2/onboarding_ui.mjs';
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
  const onboarding = mountOnboardingController({
    rootEl: byId('onboarding-root'),
    handleEl: byId('telemetry-handle'),
    getRuntime: () => v2Runtime,
  });

  try {
    v2Runtime = await bootV2BrowserRuntime({
      config: loaded.raw,
      search: window.location.search,
      storageFlag,
      bindings: bundledWasmBindings,
      store: v2Store,
      onPosture: posture => {
        renderV2Posture(posture);
        void onboarding.refresh();
      },
    });
  } catch (bootErr) {
    onboarding.dispose();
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

  if (v2Runtime.config) {
    // Only mark the origin sticky in localStorage after WASM integrity & v2 config verification succeeded.
    try { storageTarget?.setItem(V2_ORIGIN_BOUND_MARKER_KEY, '1'); } catch { /* Ignore unavailable localStorage. */ }
    applyCommunityChrome(v2Runtime.config);
  }
  await onboarding.refresh();
  byId('take-over-tab')?.addEventListener('click', () => {
    void v2Runtime.takeOver()
      .then(async () => {
        if (v2Runtime.config) {
          try { storageTarget?.setItem(V2_ORIGIN_BOUND_MARKER_KEY, '1'); } catch { /* Ignore unavailable localStorage. */ }
          applyCommunityChrome(v2Runtime.config);
        }
        await onboarding.refresh();
      })
      .catch(err => {
        const latest = v2Runtime.getPosture?.();
        if (latest?.gate === 'halted_compromise') {
          renderV2Posture(latest);
          return;
        }
        const errMsg = err?.message || 'Failed to take over session in this tab.';
        badge('v2 Halted', StatusTone.Alarm);
        message(errMsg, true);
        const handoff = byId('tab-handoff-actions');
        if (handoff) handoff.hidden = true;
      });
  });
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
