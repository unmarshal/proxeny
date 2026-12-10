import { utf8ToBytes } from '@noble/hashes/utils.js';
import {
  wasmCanonicalJson,
  wasmNormalizeHandle,
  wasmValidateHandle,
} from './wasm.mjs';

export const U64_MAX = (1n << 64n) - 1n;
export const BN254_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

// Reject JS-only values (NaN, Infinity, unpaired surrogates, getters/classes, >127 nesting) before JSON.stringify.
export function validateJsonDomain(value, depth = 0) {
  if (value === null) return;
  switch (typeof value) {
    case 'boolean':
      return;
    case 'number':
      if (!Number.isFinite(value)) throw new Error('Nonfinite JSON number');
      return;
    case 'string':
      if (!value.isWellFormed()) throw new Error('Unpaired surrogate in JSON');
      return;
    case 'object':
      if (depth >= 127) throw new Error('JSON container nesting exceeds 127');
      if (Array.isArray(value)) {
        for (const item of value) validateJsonDomain(item, depth + 1);
      } else {
        const proto = Object.getPrototypeOf(value);
        if (proto !== Object.prototype && proto !== null) {
          throw new Error('Expected plain JSON object');
        }
        for (const [key, item] of Object.entries(value)) {
          validateJsonDomain(key);
          validateJsonDomain(item, depth + 1);
        }
      }
      return;
    default:
      throw new Error('Expected JSON value');
  }
}

export function canonical(value) {
  validateJsonDomain(value);
  return utf8ToBytes(wasmCanonicalJson(JSON.stringify(value)));
}

export function normalizeHandle(raw) {
  if (typeof raw !== 'string') throw new TypeError('Expected a handle string');
  try {
    return wasmNormalizeHandle(raw);
  } catch {
    throw new RangeError('Invalid handle');
  }
}

export function isValidHandle(raw) {
  if (typeof raw !== 'string') return false;
  return wasmValidateHandle(raw);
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

export const AdmitKind = Object.freeze({ InviteClaim: 0, DirectQr: 1, BearerInvite: 2 });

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
