import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { canonical } from '../../sdk/v2/types.mjs';

const HEX_12B_RE = /^[0-9a-f]{24}$/u;
const HEX_16B_RE = /^[0-9a-f]{32}$/u;
const HEX_32B_RE = /^[0-9a-f]{64}$/u;
const HEX_EVEN_RE = /^(?:[0-9a-f]{2})+$/u;

export const PBKDF2_ITERATIONS = 600_000;
export const MIN_PBKDF2_ITERATIONS = 600_000;
export const MIN_PASSPHRASE_LENGTH = 8;

export const PasskeyPrfState = Object.freeze({
  OutputReady: 'output_ready',
  EnabledNeedsAssertion: 'enabled_needs_assertion',
  Unsupported: 'unsupported',
});

export const InAppBrowserKind = Object.freeze({
  None: 'none',
  Instagram: 'instagram',
  Facebook: 'facebook',
  Signal: 'signal',
  WhatsApp: 'whatsapp',
  X: 'x',
  LinkedIn: 'linkedin',
  IosWebView: 'ios_webview',
});

export const PasskeyFailureKind = Object.freeze({
  Cancelled: 'cancelled',
  Stalled: 'stalled',
  PrfUnsupported: 'prf_unsupported',
  Other: 'other',
});

// 64 distinct adjectives x 64 distinct nouns = 4,096 clean, number-free handles with zero modulo bias.
const HANDLE_ADJECTIVES = Object.freeze([
  'amber', 'aspen', 'autumn', 'azure', 'birch', 'brisk', 'bronze', 'calm',
  'cedar', 'cinder', 'clear', 'cobalt', 'copper', 'coral', 'crisp', 'dawn',
  'dusk', 'ember', 'faint', 'fern', 'flint', 'frost', 'gentle', 'golden',
  'granite', 'hazel', 'indigo', 'iron', 'ivory', 'jade', 'jasper', 'juniper',
  'keen', 'larch', 'linden', 'lucid', 'maple', 'misty', 'moss', 'noble',
  'north', 'ochre', 'olive', 'opal', 'pebble', 'pine', 'quiet', 'quartz',
  'rowan', 'russet', 'sable', 'sage', 'scarlet', 'silver', 'slate', 'solar',
  'spruce', 'steady', 'still', 'stone', 'thistle', 'timber', 'topaz', 'willow',
]);

const HANDLE_NOUNS = Object.freeze([
  'alder', 'anvil', 'arch', 'badger', 'bay', 'beacon', 'bluff', 'bough',
  'breeze', 'brook', 'cairn', 'canyon', 'cape', 'cliff', 'clover', 'cove',
  'crane', 'creek', 'crest', 'dale', 'dell', 'dune', 'elm', 'falcon',
  'field', 'finch', 'fjord', 'ford', 'fox', 'glade', 'glen', 'grove',
  'harbor', 'hawk', 'heath', 'heron', 'hill', 'hollow', 'isle', 'kestrel',
  'knoll', 'lagoon', 'lantern', 'lark', 'ledge', 'lynx', 'marsh', 'meadow',
  'mesa', 'moor', 'osprey', 'otter', 'owl', 'peak', 'plover', 'quail',
  'ridge', 'river', 'robin', 'sparrow', 'summit', 'swift', 'trail', 'wren',
]);

function defaultRandomBytes(len) {
  const out = new Uint8Array(len);
  globalThis.crypto.getRandomValues(out);
  return out;
}

export function generateRandomHandle(randomBytesFn = defaultRandomBytes) {
  const bytes = randomBytesFn(2);
  const adj = HANDLE_ADJECTIVES[bytes[0] & 63];
  const noun = HANDLE_NOUNS[bytes[1] & 63];
  return `${adj}-${noun}`;
}

export function passkeyWrapContext(deploymentId, origin, credentialIdHex) {
  if (typeof deploymentId !== 'string' || deploymentId.length === 0) {
    throw new Error('Invalid deployment ID');
  }
  if (typeof origin !== 'string' || origin.length === 0) {
    throw new Error('Invalid community origin');
  }
  if (
    typeof credentialIdHex !== 'string'
    || credentialIdHex.length < 2
    || credentialIdHex.length > 1024
    || !HEX_EVEN_RE.test(credentialIdHex)
  ) {
    throw new Error('Invalid credential ID');
  }
  return canonical(['proxeny-v2-device-passkey-wrap-v1', deploymentId, origin, credentialIdHex]);
}

export function passphraseWrapContext(deploymentId, origin) {
  if (typeof deploymentId !== 'string' || deploymentId.length === 0) {
    throw new Error('Invalid deployment ID');
  }
  if (typeof origin !== 'string' || origin.length === 0) {
    throw new Error('Invalid community origin');
  }
  return canonical(['proxeny-v2-device-passphrase-wrap-v1', deploymentId, origin]);
}

export function parsePasskeyWrap(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  if (raw.v !== 1) return null;
  if (
    typeof raw.credential_id !== 'string'
    || raw.credential_id.length < 2
    || raw.credential_id.length > 1024
    || !HEX_EVEN_RE.test(raw.credential_id)
  ) {
    return null;
  }
  if (
    typeof raw.prf_salt !== 'string' || !HEX_32B_RE.test(raw.prf_salt)
    || typeof raw.hkdf_salt !== 'string' || !HEX_16B_RE.test(raw.hkdf_salt)
    || typeof raw.iv !== 'string' || !HEX_12B_RE.test(raw.iv)
    || typeof raw.ct !== 'string' || raw.ct.length < 32 || !HEX_EVEN_RE.test(raw.ct)
  ) {
    return null;
  }
  return {
    v: 1,
    credential_id: raw.credential_id,
    prf_salt: raw.prf_salt,
    hkdf_salt: raw.hkdf_salt,
    iv: raw.iv,
    ct: raw.ct,
  };
}

export function parsePassphraseWrap(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  if (raw.v !== 1) return null;
  if (
    !Number.isSafeInteger(raw.iterations) || raw.iterations < MIN_PBKDF2_ITERATIONS
    || typeof raw.salt !== 'string' || !HEX_16B_RE.test(raw.salt)
    || typeof raw.iv !== 'string' || !HEX_12B_RE.test(raw.iv)
    || typeof raw.ct !== 'string' || raw.ct.length < 32 || !HEX_EVEN_RE.test(raw.ct)
  ) {
    return null;
  }
  return {
    v: 1,
    iterations: raw.iterations,
    salt: raw.salt,
    iv: raw.iv,
    ct: raw.ct,
  };
}

export function inspectPrfExtensionResult(extensionResults) {
  const prf = extensionResults?.prf;
  const first = prf?.results?.first;
  if (first instanceof ArrayBuffer || ArrayBuffer.isView(first)) {
    const bytes = first instanceof ArrayBuffer
      ? new Uint8Array(first)
      : new Uint8Array(first.buffer, first.byteOffset, first.byteLength);
    if (bytes.length === 32) {
      return { state: PasskeyPrfState.OutputReady, output: bytes.slice() };
    }
  }
  if (prf?.enabled === true) {
    return { state: PasskeyPrfState.EnabledNeedsAssertion, output: null };
  }
  return { state: PasskeyPrfState.Unsupported, output: null };
}

export async function derivePasskeyAesKey(prfOutput, hkdfSalt, context, subtle = globalThis.crypto?.subtle) {
  if (!subtle) throw new Error('WebCrypto is unavailable');
  if (!(prfOutput instanceof Uint8Array) || prfOutput.length !== 32) {
    throw new Error('Invalid PRF output');
  }
  if (!(hkdfSalt instanceof Uint8Array) || hkdfSalt.length !== 16) {
    throw new Error('Invalid HKDF salt');
  }
  const baseKey = await subtle.importKey('raw', prfOutput, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: hkdfSalt, info: context },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

export async function derivePassphraseAesKey(
  passphrase,
  salt,
  iterations = PBKDF2_ITERATIONS,
  subtle = globalThis.crypto?.subtle,
) {
  if (!subtle) throw new Error('WebCrypto is unavailable');
  if (typeof passphrase !== 'string' || passphrase.length < MIN_PASSPHRASE_LENGTH) {
    throw new Error(`Device passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters`);
  }
  if (!(salt instanceof Uint8Array) || salt.length !== 16) {
    throw new Error('Invalid PBKDF2 salt');
  }
  if (!Number.isSafeInteger(iterations) || iterations < MIN_PBKDF2_ITERATIONS) {
    throw new Error('PBKDF2 iterations below minimum security floor');
  }
  const material = await subtle.importKey('raw', utf8ToBytes(passphrase), 'PBKDF2', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

export async function wrapVaultPayloadWithAesKey({
  payloadBytes,
  aesKey,
  context,
  iv = defaultRandomBytes(12),
  subtle = globalThis.crypto?.subtle,
}) {
  if (!subtle) throw new Error('WebCrypto AES-GCM is unavailable');
  if (!(payloadBytes instanceof Uint8Array) || payloadBytes.length === 0) {
    throw new Error('Vault payload must be non-empty bytes');
  }
  if (!(iv instanceof Uint8Array) || iv.length !== 12) {
    throw new Error('Expected 12-byte AES-GCM nonce');
  }
  const ct = new Uint8Array(await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: context },
    aesKey,
    payloadBytes,
  ));
  return { ivHex: bytesToHex(iv), ctHex: bytesToHex(ct) };
}

export async function unwrapVaultPayloadWithAesKey({
  ivHex,
  ctHex,
  aesKey,
  context,
  subtle = globalThis.crypto?.subtle,
}) {
  if (!subtle) throw new Error('WebCrypto AES-GCM is unavailable');
  const plain = await subtle.decrypt(
    { name: 'AES-GCM', iv: hexToBytes(ivHex), additionalData: context },
    aesKey,
    hexToBytes(ctHex),
  );
  return new Uint8Array(plain);
}

export async function wrapPayloadWithPrf({
  payloadBytes,
  prfOutput,
  deploymentId,
  origin,
  credentialIdHex,
  prfSalt,
  hkdfSalt = defaultRandomBytes(16),
  iv = defaultRandomBytes(12),
  subtle = globalThis.crypto?.subtle,
}) {
  if (!(prfSalt instanceof Uint8Array) || prfSalt.length !== 32) {
    throw new Error('Invalid PRF salt');
  }
  const context = passkeyWrapContext(deploymentId, origin, credentialIdHex);
  const aesKey = await derivePasskeyAesKey(prfOutput, hkdfSalt, context, subtle);
  const { ivHex, ctHex } = await wrapVaultPayloadWithAesKey({ payloadBytes, aesKey, context, iv, subtle });
  return {
    record: {
      v: 1,
      credential_id: credentialIdHex,
      prf_salt: bytesToHex(prfSalt),
      hkdf_salt: bytesToHex(hkdfSalt),
      iv: ivHex,
      ct: ctHex,
    },
    aesKey,
    context,
  };
}

export async function unwrapPayloadWithPrf({
  record,
  prfOutput,
  deploymentId,
  origin,
  subtle = globalThis.crypto?.subtle,
}) {
  const clean = parsePasskeyWrap(record);
  if (!clean) throw new Error('Invalid saved passkey record');
  const context = passkeyWrapContext(deploymentId, origin, clean.credential_id);
  const aesKey = await derivePasskeyAesKey(prfOutput, hexToBytes(clean.hkdf_salt), context, subtle);
  const payloadBytes = await unwrapVaultPayloadWithAesKey({
    ivHex: clean.iv,
    ctHex: clean.ct,
    aesKey,
    context,
    subtle,
  });
  return { payloadBytes, aesKey, context, record: clean };
}

export async function wrapPayloadWithPassphrase({
  payloadBytes,
  passphrase,
  deploymentId,
  origin,
  salt = defaultRandomBytes(16),
  iv = defaultRandomBytes(12),
  iterations = PBKDF2_ITERATIONS,
  subtle = globalThis.crypto?.subtle,
}) {
  const context = passphraseWrapContext(deploymentId, origin);
  const aesKey = await derivePassphraseAesKey(passphrase, salt, iterations, subtle);
  const { ivHex, ctHex } = await wrapVaultPayloadWithAesKey({ payloadBytes, aesKey, context, iv, subtle });
  return {
    record: {
      v: 1,
      iterations,
      salt: bytesToHex(salt),
      iv: ivHex,
      ct: ctHex,
    },
    aesKey,
    context,
  };
}

export async function unwrapPayloadWithPassphrase({
  record,
  passphrase,
  deploymentId,
  origin,
  subtle = globalThis.crypto?.subtle,
}) {
  const clean = parsePassphraseWrap(record);
  if (!clean) throw new Error('Invalid saved passphrase record');
  const context = passphraseWrapContext(deploymentId, origin);
  const aesKey = await derivePassphraseAesKey(passphrase, hexToBytes(clean.salt), clean.iterations, subtle);
  const payloadBytes = await unwrapVaultPayloadWithAesKey({
    ivHex: clean.iv,
    ctHex: clean.ct,
    aesKey,
    context,
    subtle,
  });
  return { payloadBytes, aesKey, context, record: clean };
}

export function classifyPasskeyFailure({ errorName = '', errorMessage = '', stalled = false } = {}) {
  if (stalled) {
    return {
      kind: PasskeyFailureKind.Stalled,
      message: 'Passkey setup did not finish. Try again with Apple Passwords, use a device passphrase below, or skip for now.',
    };
  }
  if (errorName === 'NotAllowedError' || errorName === 'AbortError') {
    return {
      kind: PasskeyFailureKind.Cancelled,
      message: 'Face ID / passkey setup was cancelled. You can try again, use a device passphrase below, or skip for now.',
    };
  }
  if (/WebAuthn PRF/iu.test(String(errorMessage))) {
    return {
      kind: PasskeyFailureKind.PrfUnsupported,
      message: String(errorMessage),
    };
  }
  return {
    kind: PasskeyFailureKind.Other,
    message: errorMessage || 'Could not save passkey on this device. Use a device passphrase below or skip for now.',
  };
}

export function detectInAppBrowser({
  userAgent = '',
  maxTouchPoints = 0,
  standalone = false,
  matchStandalone = false,
} = {}) {
  if (standalone || matchStandalone) return InAppBrowserKind.None;
  const ua = String(userAgent);
  if (/Instagram/iu.test(ua)) return InAppBrowserKind.Instagram;
  if (/FBAN|FBAV|FBIOS|Messenger/iu.test(ua)) return InAppBrowserKind.Facebook;
  if (/Signal/iu.test(ua)) return InAppBrowserKind.Signal;
  if (/WhatsApp/iu.test(ua)) return InAppBrowserKind.WhatsApp;
  if (/Twitter|XApp/iu.test(ua)) return InAppBrowserKind.X;
  if (/LinkedInApp/iu.test(ua)) return InAppBrowserKind.LinkedIn;

  const isIos = /iPhone|iPad|iPod/iu.test(ua) || (/Macintosh/iu.test(ua) && maxTouchPoints > 1);
  if (isIos && /AppleWebKit/iu.test(ua) && !/(Safari|CriOS|FxiOS|EdgiOS)\//iu.test(ua)) {
    return InAppBrowserKind.IosWebView;
  }
  return InAppBrowserKind.None;
}

export function inAppBrowserLabel(kind) {
  switch (kind) {
    case InAppBrowserKind.Instagram:
      return 'Instagram';
    case InAppBrowserKind.Facebook:
      return 'Facebook / Messenger';
    case InAppBrowserKind.Signal:
      return 'Signal';
    case InAppBrowserKind.WhatsApp:
      return 'WhatsApp';
    case InAppBrowserKind.X:
      return 'X';
    case InAppBrowserKind.LinkedIn:
      return 'LinkedIn';
    case InAppBrowserKind.IosWebView:
      return 'an in-app browser';
    case InAppBrowserKind.None:
      return '';
    default:
      throw new Error('Unknown InAppBrowserKind: ' + kind);
  }
}

export function isIosNonStandalone({ userAgent = '', maxTouchPoints = 0, standalone = false, matchStandalone = false } = {}) {
  const ios = /iPhone|iPad|iPod/iu.test(userAgent) || (/Macintosh/iu.test(userAgent) && maxTouchPoints > 1);
  return ios && !standalone && !matchStandalone;
}

export function recoveryKeyFilename(communityName) {
  const normalized = String(communityName ?? '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/gu, '-')
    .replace(/^-+|-+$/gu, '');
  const trimmed = normalized.slice(0, 40).replace(/-+$/u, '');
  const prefix = trimmed || 'community';
  return prefix + '-recovery-key.txt';
}

export function passkeyApiAvailable() {
  return Boolean(
    typeof window !== 'undefined'
    && window.isSecureContext
    && typeof PublicKeyCredential !== 'undefined'
    && navigator.credentials
    && typeof navigator.credentials.create === 'function'
    && typeof navigator.credentials.get === 'function',
  );
}

async function assertPasskeyPrf(rpId, credentialId, prfSalt) {
  const assertion = await navigator.credentials.get({
    publicKey: {
      challenge: defaultRandomBytes(32),
      rpId,
      allowCredentials: [{ type: 'public-key', id: credentialId }],
      userVerification: 'required',
      extensions: { prf: { eval: { first: prfSalt } } },
    },
  });
  const prf = inspectPrfExtensionResult(assertion?.getClientExtensionResults?.());
  if (prf.state !== PasskeyPrfState.OutputReady) {
    throw new Error('Passkey did not return a PRF encryption key.');
  }
  return prf.output;
}

export async function createLocalPasskeyWrap({ config, payloadBytes, rpId = window.location.hostname }) {
  if (!passkeyApiAvailable()) {
    throw new Error('Passkey unlock requires HTTPS (or localhost) and a WebAuthn-capable browser.');
  }
  const prfSalt = defaultRandomBytes(32);
  const credential = await navigator.credentials.create({
    publicKey: {
      rp: { id: rpId, name: config.communityName || 'Community' },
      // Fresh random user handle so OS keychains never store directory or board identifiers.
      user: {
        id: defaultRandomBytes(16),
        name: config.deploymentId,
        displayName: (config.communityName || 'Community') + ' member',
      },
      challenge: defaultRandomBytes(32),
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 },
        { type: 'public-key', alg: -257 },
      ],
      authenticatorSelection: {
        authenticatorAttachment: 'platform',
        residentKey: 'preferred',
        userVerification: 'required',
      },
      extensions: { prf: { eval: { first: prfSalt } } },
    },
  });
  if (!credential?.rawId) throw new Error('Passkey creation was cancelled.');
  const credentialId = new Uint8Array(credential.rawId);
  const credentialIdHex = bytesToHex(credentialId);
  const prf = inspectPrfExtensionResult(credential.getClientExtensionResults?.());
  let prfOutput;
  try {
    if (prf.state === PasskeyPrfState.OutputReady) {
      prfOutput = prf.output;
    } else if (prf.state === PasskeyPrfState.EnabledNeedsAssertion) {
      prfOutput = await assertPasskeyPrf(rpId, credentialId, prfSalt);
    } else {
      throw new Error('This passkey provider did not return an encryption key (WebAuthn PRF). On iPhone, choose Apple Passwords or 1Password when prompted — or use a device passphrase instead.');
    }
    return await wrapPayloadWithPrf({
      payloadBytes,
      prfOutput,
      deploymentId: config.deploymentId,
      origin: config.anchor.origin,
      credentialIdHex,
      prfSalt,
    });
  } finally {
    prfOutput?.fill(0);
  }
}

export async function unlockLocalPasskeyWrap({ config, record, rpId = window.location.hostname }) {
  if (!passkeyApiAvailable()) {
    throw new Error('Passkey unlock is unavailable in this browser.');
  }
  const clean = parsePasskeyWrap(record);
  if (!clean) throw new Error('Saved passkey record is invalid.');
  const credentialId = hexToBytes(clean.credential_id);
  const prfSalt = hexToBytes(clean.prf_salt);
  let prfOutput;
  try {
    prfOutput = await assertPasskeyPrf(rpId, credentialId, prfSalt);
    return await unwrapPayloadWithPrf({
      record: clean,
      prfOutput,
      deploymentId: config.deploymentId,
      origin: config.anchor.origin,
    });
  } finally {
    prfOutput?.fill(0);
  }
}
