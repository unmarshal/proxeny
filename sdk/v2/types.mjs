import { utf8ToBytes } from '@noble/hashes/utils.js';

export const U64_MAX = (1n << 64n) - 1n;
export const BN254_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

// --- Wire Primitives & Domain Validation ---

function compareUtf8Keys(a, b) {
  const left = utf8ToBytes(a);
  const right = utf8ToBytes(b);
  const sharedLength = Math.min(left.length, right.length);
  for (let i = 0; i < sharedLength; i++) {
    if (left[i] !== right[i]) return left[i] - right[i];
  }
  return left.length - right.length;
}

function sortJsonKeys(value) {
  if (Array.isArray(value)) return value.map(sortJsonKeys);
  if (value !== null && typeof value === 'object') {
    const prototype = Object.getPrototypeOf(value);
    if (prototype === Object.prototype || prototype === null) {
      const keys = Object.keys(value).sort(compareUtf8Keys);
      const sorted = Object.fromEntries(keys.map(key => [key, sortJsonKeys(value[key])]));
      // JSON.stringify enumerates integer-like keys numerically on ordinary objects.
      return new Proxy(sorted, { ownKeys: () => keys });
    }
  }
  return value;
}

export function canonical(value) {
  return utf8ToBytes(JSON.stringify(sortJsonKeys(value)));
}

export function normalizeHandle(raw) {
  if (typeof raw !== 'string') throw new TypeError('Expected a handle string');
  const trimmed = raw.replace(/^[\t\n\f\r ]+|[\t\n\f\r ]+$/gu, '');
  // Check ASCII before case folding (e.g. the Kelvin sign folds to ASCII k).
  if (!/^[A-Za-z0-9][A-Za-z0-9-]{1,22}[A-Za-z0-9]$/u.test(trimmed) || trimmed.includes('--')) {
    throw new RangeError('Invalid handle');
  }
  return trimmed.toLowerCase();
}

export function isValidHandle(raw) {
  try {
    normalizeHandle(raw);
    return true;
  } catch {
    return false;
  }
}

export function bytes(value, length) {
  if (!(value instanceof Uint8Array)) {
    throw new TypeError('Expected bytes');
  }
  if (length !== undefined && value.length !== length) {
    throw new RangeError('Invalid byte length');
  }
  return value;
}

export function unsigned(value, max = U64_MAX) {
  const normalized = typeof value === 'number' && Number.isSafeInteger(value)
    ? BigInt(value)
    : value;
  if (typeof normalized !== 'bigint') {
    throw new TypeError('Expected an exact integer');
  }
  if (normalized < 0n) {
    throw new RangeError('Integer must be non-negative');
  }
  if (normalized > max) {
    throw new RangeError('Integer exceeds maximum');
  }
  return normalized;
}

export function field(value) {
  return unsigned(value, BN254_R - 1n);
}

export function epoch(value) {
  const epochNum = unsigned(value, BigInt(Number.MAX_SAFE_INTEGER));
  if (epochNum === 0n) {
    throw new RangeError('Epoch starts at one');
  }
  return epochNum;
}

export function deployment(value) {
  if (typeof value !== 'string') {
    throw new TypeError('Expected deployment ID');
  }
  if (value.length === 0) {
    throw new RangeError('Deployment ID cannot be empty');
  }
  if (value.length > 128) {
    throw new RangeError('Deployment ID exceeds 128 bytes');
  }
  if (/[^\x20-\x7e]/u.test(value)) {
    throw new RangeError('Deployment ID must contain printable ASCII');
  }
  return value;
}

// --- Domain Enums ---

export const PersonaSlot = Object.freeze({ Primary: 0, Secondary: 1 });

export const AdmitKind = Object.freeze({ InviteClaim: 0, DirectQr: 1 });

export const AuthorityGovKind = Object.freeze({
  SetAdminSet: 0,
  SetModeratorRoster: 1,
  SetPolicy: 2,
  OpenEpoch: 3,
  RevokeBan: 4,
  RevokeMember: 5,
  UnrevokeMember: 6,
  SetTransport: 7,
  SetWitnesses: 8,
  SetRecoveryRoot: 9,
  SetCheckpointKey: 10,
  RecoveryPropose: 11,
  RecoveryCancel: 12,
  RecoveryExecute: 13,
});

export const ModerationKind = Object.freeze({
  BanHandleTag: 0,
  HideObject: 1,
  UnhideObject: 2,
  MutePersona: 3,
  UnmutePersona: 4,
  SetHandleBadge: 5,
});

export const StateLeafClass = Object.freeze({
  AuthorityGov: 0,
  Moderation: 1,
  Admission: 2,
  EnrollmentSeal: 3,
  PersonaClaim: 4,
  PersonaName: 5,
  ModAccept: 6,
  GatewayConfig: 7,
  PollSeal: 8,
  EpochActivate: 9,
});

export function discriminant(domain, value) {
  if (!Object.values(domain).includes(value)) {
    throw new RangeError('Unknown wire discriminant');
  }
  return value;
}
