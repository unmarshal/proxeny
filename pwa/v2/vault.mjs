import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { entropyToMnemonic, mnemonicToEntropy, validateMnemonic } from '@scure/bip39';
import { wordlist as englishWordlist } from '@scure/bip39/wordlists/english.js';
import {
  deploymentHash,
  deriveDirectoryId,
  deriveEpochCommitment,
  derivePersonaSeed,
  deriveRootSecretS,
  deriveWrapOwnerKeypair,
} from '../../sdk/v2/crypto.mjs';
import { AdmitKind, canonical } from '../../sdk/v2/types.mjs';
import {
  createLocalPasskeyWrap,
  parsePasskeyWrap,
  parsePassphraseWrap,
  unlockLocalPasskeyWrap,
  unwrapPayloadWithPassphrase,
  wrapPayloadWithPassphrase,
  wrapVaultPayloadWithAesKey,
} from './passkey.mjs';
import { PinPersistenceStatus } from './storage.mjs';

export const VAULT_ENTRY_PREFIX = '__proxeny_vault_v1__:';
export const VAULT_PASSKEY_PREFIX = '__proxeny_passkey_v2__:';
export const VAULT_PASSPHRASE_PREFIX = '__proxeny_passphrase_v2__:';

export const VaultUnlockMethod = Object.freeze({
  Locked: 'locked',
  MemoryOnly: 'memory_only',
  Passkey: 'passkey',
  Passphrase: 'passphrase',
});
const HEX_16B_RE = /^[0-9a-f]{32}$/u;
const HEX_32B_RE = /^[0-9a-f]{64}$/u;
const HEX_64B_RE = /^[0-9a-f]{128}$/u;
const DECIMAL_RE = /^(?:0|[1-9]\d*)$/u;

export const VaultStatus = Object.freeze({
  Saved: 'saved',
  Fenced: 'fenced',
  Unavailable: 'unavailable',
});

function defaultRandomBytes(len) {
  const out = new Uint8Array(len);
  globalThis.crypto.getRandomValues(out);
  return out;
}

export function normalizeMnemonicInput(raw) {
  if (typeof raw !== 'string') {
    throw new Error('Recovery phrase must be a string');
  }
  return raw.trim().toLowerCase().replace(/\s+/gu, ' ');
}

/**
 * Generates a fresh 128-bit (12-word English BIP-39) recovery phrase and 16-byte entropy.
 */
export function generateRecoveryMnemonic(randomBytesFn = defaultRandomBytes) {
  const entropy = randomBytesFn(16);
  if (!(entropy instanceof Uint8Array) || entropy.length !== 16) {
    throw new Error('Expected 16 bytes of entropy');
  }
  const mnemonic = entropyToMnemonic(entropy, englishWordlist);
  return { mnemonic, entropy };
}

/**
 * Strictly validates a 12-word BIP-39 recovery phrase and returns `{ mnemonic, entropy }`.
 */
export function parseRecoveryMnemonic(rawPhrase) {
  const mnemonic = normalizeMnemonicInput(rawPhrase);
  const words = mnemonic ? mnemonic.split(' ') : [];
  if (words.length !== 12) {
    throw new Error('Recovery phrase must be exactly 12 words');
  }
  if (!validateMnemonic(mnemonic, englishWordlist)) {
    throw new Error('Invalid 12-word BIP-39 recovery phrase');
  }
  const entropy = mnemonicToEntropy(mnemonic, englishWordlist);
  if (!(entropy instanceof Uint8Array) || entropy.length !== 16) {
    throw new Error('Recovery phrase did not decode to 16-byte entropy');
  }
  return { mnemonic, entropy };
}

export const RolloverHandleChoice = Object.freeze({
  KeepExisting: 'keep_existing',
  RotateFresh: 'rotate_fresh',
});

/**
 * Pure helper to resolve the slot-0 Ed25519 persona keypair for a Term 2+ rollover claim:
 * - `KeepExisting`: reuses `currentIdentity`'s active persona key (keeps `@handle` & mod standing).
 * - `RotateFresh`: derives a fresh unlinkable per-epoch persona key (`seedEpoch = targetEpoch`)
 *   so the member can publish a brand-new `@handle` in the new term.
 */
export function deriveRolloverPersonaKeypair({
  entropy,
  deploymentId,
  targetEpoch,
  choice,
  currentIdentity,
}) {
  if (!(entropy instanceof Uint8Array) || entropy.length !== 16) {
    throw new Error('Expected 16-byte member entropy');
  }
  if (!currentIdentity?.personaSeed0 || !currentIdentity?.personaPk0Hex) {
    throw new Error('Expected current member identity');
  }
  switch (choice) {
    case RolloverHandleChoice.KeepExisting:
      return {
        personaSeed: currentIdentity.personaSeed0,
        personaPk: currentIdentity.personaPk0,
        personaPkHex: currentIdentity.personaPk0Hex,
      };
    case RolloverHandleChoice.RotateFresh: {
      const ep = BigInt(targetEpoch);
      const freshSeed = derivePersonaSeed(entropy, deploymentId, ep, 0);
      const freshPk = ed25519.getPublicKey(freshSeed);
      const freshPkHex = bytesToHex(freshPk).toLowerCase();
      if (freshPkHex === currentIdentity.personaPk0Hex) {
        throw new Error('Cannot rotate to a fresh handle during initial term onboarding');
      }
      return {
        personaSeed: freshSeed,
        personaPk: freshPk,
        personaPkHex: freshPkHex,
      };
    }
    default:
      throw new Error(`Invalid RolloverHandleChoice: ${String(choice)}`);
  }
}

function matchPersonaSeedAcrossEpochs({ entropy, deploymentId, targetPkHex, maxEpoch, minEpoch }) {
  const wanted = String(targetPkHex).toLowerCase();
  for (let seedEp = BigInt(maxEpoch); seedEp >= BigInt(minEpoch); seedEp -= 1n) {
    const seed = derivePersonaSeed(entropy, deploymentId, seedEp, 0);
    const pk = ed25519.getPublicKey(seed);
    const pkHex = bytesToHex(pk).toLowerCase();
    if (pkHex === wanted) {
      return { seed, pk, pkHex, seedEpoch: seedEp };
    }
  }
  return null;
}

/**
 * Pure derivation of a member's v2 protocol identity and deterministic persistent slot-0
 * persona key for `(entropy, deploymentId, epoch)`.
 *
 * By default, `personaSeed0` continues the member's most recent `wrapOwnerPkE`-verified
 * primary persona key (anchoring to `initialEpoch` on Term 1) so members keep a stable
 * `@handle` and moderator standing across rollovers AND 12-word restores — while also
 * automatically recognizing a freshly rotated per-term handle (`seedEpoch = e`) if the
 * member chose `RolloverHandleChoice.RotateFresh` during a previous or current rollover.
 */
export function deriveMemberIdentity({ entropy, deploymentId, epoch, initialEpoch = 1n, protocolState = null }) {
  if (!(entropy instanceof Uint8Array) || entropy.length !== 16) {
    throw new Error('Expected 16-byte member entropy');
  }
  const dHash = deploymentHash(deploymentId);
  const rootS = deriveRootSecretS(entropy, deploymentId);
  const directoryId = String(deriveDirectoryId(dHash, rootS));
  const targetEpoch = BigInt(epoch);
  const anchorEpoch = BigInt(initialEpoch);
  const [, commitment] = deriveEpochCommitment(dHash, rootS, targetEpoch);
  const persistentSeed = derivePersonaSeed(entropy, deploymentId, anchorEpoch, 0);
  const persistentPk = ed25519.getPublicKey(persistentSeed);
  const persistentPkHex = bytesToHex(persistentPk).toLowerCase();
  const rotatedPkHex = targetEpoch === anchorEpoch
    ? persistentPkHex
    : bytesToHex(ed25519.getPublicKey(derivePersonaSeed(entropy, deploymentId, targetEpoch, 0))).toLowerCase();
  const wrapOwnerPkHex = bytesToHex(deriveWrapOwnerKeypair(entropy, deploymentId, targetEpoch).publicKey).toLowerCase();

  let personaSeed0 = persistentSeed;
  let personaPk0 = persistentPk;
  let personaPk0Hex = persistentPkHex;

  if (protocolState?.claims instanceof Map && targetEpoch !== anchorEpoch) {
    let matchedTargetEpochClaim = false;
    let hasPersistentClaim = false;
    for (const claim of protocolState.claims.values()) {
      if (BigInt(claim.epoch) !== targetEpoch || Number(claim.slot) !== 0 || typeof claim.pk !== 'string') {
        continue;
      }
      const pkLower = claim.pk.toLowerCase();
      if (pkLower === persistentPkHex) {
        hasPersistentClaim = true;
        matchedTargetEpochClaim = true;
        break;
      }
      if (typeof claim.wrapOwnerPkE === 'string' && claim.wrapOwnerPkE.toLowerCase() === wrapOwnerPkHex) {
        const matched = matchPersonaSeedAcrossEpochs({
          entropy,
          deploymentId,
          targetPkHex: pkLower,
          maxEpoch: targetEpoch,
          minEpoch: anchorEpoch,
        });
        if (matched) {
          personaSeed0 = matched.seed;
          personaPk0 = matched.pk;
          personaPk0Hex = matched.pkHex;
          matchedTargetEpochClaim = true;
        }
      }
    }
    if (hasPersistentClaim) {
      personaSeed0 = persistentSeed;
      personaPk0 = persistentPk;
      personaPk0Hex = persistentPkHex;
    } else if (!matchedTargetEpochClaim) {
      // No claim in targetEpoch yet (rolling over): carry forward our most recent prior epoch's
      // wrapOwnerPkE-verified persona key so rotated handles persist cleanly into future terms.
      const priorClaimsByEpoch = [...protocolState.claims.values()]
        .filter(c => BigInt(c.epoch) < targetEpoch && BigInt(c.epoch) >= anchorEpoch && Number(c.slot) === 0 && typeof c.pk === 'string')
        .sort((a, b) => (BigInt(b.epoch) > BigInt(a.epoch) ? 1 : (BigInt(b.epoch) < BigInt(a.epoch) ? -1 : 0)));
      const wrapOwnerCache = new Map();
      for (const claim of priorClaimsByEpoch) {
        const cEp = BigInt(claim.epoch);
        const cEpStr = String(cEp);
        let expectedWrapPk = wrapOwnerCache.get(cEpStr);
        if (!expectedWrapPk) {
          expectedWrapPk = bytesToHex(deriveWrapOwnerKeypair(entropy, deploymentId, cEp).publicKey).toLowerCase();
          wrapOwnerCache.set(cEpStr, expectedWrapPk);
        }
        if (typeof claim.wrapOwnerPkE !== 'string' || claim.wrapOwnerPkE.toLowerCase() !== expectedWrapPk) {
          continue;
        }
        const matched = matchPersonaSeedAcrossEpochs({
          entropy,
          deploymentId,
          targetPkHex: claim.pk,
          maxEpoch: cEp,
          minEpoch: anchorEpoch,
        });
        if (matched) {
          personaSeed0 = matched.seed;
          personaPk0 = matched.pk;
          personaPk0Hex = matched.pkHex;
          break;
        }
      }
    }
  }

  return {
    directoryId,
    rootS,
    epochCommitment: String(commitment),
    personaSeed0,
    personaPk0,
    personaPk0Hex,
    persistentPersonaPk0Hex: persistentPkHex,
    rotatedPersonaPk0Hex: rotatedPkHex,
    wrapOwnerPkHex,
  };
}

function decodeBase64UrlJson(encoded) {
  const normalized = encoded.replace(/-/gu, '+').replace(/_/gu, '/');
  const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
  const raw = globalThis.atob(normalized + pad);
  const bytes = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i += 1) bytes[i] = raw.charCodeAt(i);
  return JSON.parse(new TextDecoder().decode(bytes));
}

export function encodeInviteBundleFragment(bundle) {
  const validated = parseInviteBundle(bundle);
  const jsonBytes = utf8ToBytes(JSON.stringify(validated));
  let bin = '';
  for (let i = 0; i < jsonBytes.length; i += 1) bin += String.fromCharCode(jsonBytes[i]);
  return globalThis.btoa(bin).replace(/\+/gu, '-').replace(/\//gu, '_').replace(/=+$/u, '');
}

/**
 * Strict boundary parser for an Admin-issued v2 invite bundle (`{ code, cert }`),
 * accepting a raw object, JSON string, `#invite=<base64url>` fragment, or full URL.
 */
export function parseInviteBundle(input) {
  let parsed = input;
  if (typeof input === 'string') {
    const trimmed = input.trim();
    if (!trimmed) {
      throw new Error('Invite bundle is empty');
    }
    if (trimmed.startsWith('{')) {
      try {
        parsed = JSON.parse(trimmed);
      } catch {
        throw new Error('Invalid invite bundle JSON');
      }
    } else {
      const hashIdx = trimmed.indexOf('#invite=');
      const encoded = hashIdx >= 0
        ? trimmed.slice(hashIdx + '#invite='.length).split('&')[0]
        : (trimmed.startsWith('invite=') ? trimmed.slice('invite='.length).split('&')[0] : trimmed);
      try {
        parsed = decodeBase64UrlJson(encoded);
      } catch {
        throw new Error('Invalid invite link or bundle format');
      }
    }
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Invite bundle must be an object with code and cert');
  }
  const { code, cert } = parsed;
  if (typeof code !== 'string' || !HEX_16B_RE.test(code)) {
    throw new Error('Invite code must be 32 lowercase hex characters');
  }
  if (!cert || typeof cert !== 'object' || Array.isArray(cert)) {
    throw new Error('Invite bundle missing admission certificate');
  }
  const admitKindStr = String(cert.admit_kind);
  const isBearer = admitKindStr === String(AdmitKind.BearerInvite);
  const isTargeted = admitKindStr === String(AdmitKind.InviteClaim);
  if (!isTargeted && !isBearer) {
    throw new Error('Invite certificate must have admit_kind InviteClaim or BearerInvite');
  }
  if (typeof cert.code_hash_or_zero !== 'string' || !HEX_32B_RE.test(cert.code_hash_or_zero)) {
    throw new Error('Invite certificate has invalid code_hash_or_zero');
  }
  if (typeof cert.e_mint !== 'string' || !DECIMAL_RE.test(cert.e_mint) || BigInt(cert.e_mint) < 1n) {
    throw new Error('Invite certificate has invalid e_mint');
  }
  const validEpochsStr = String(cert.valid_epochs);
  if (!DECIMAL_RE.test(validEpochsStr) || BigInt(validEpochsStr) < 1n) {
    throw new Error('Invite certificate has invalid valid_epochs');
  }
  if (typeof cert.admin_pk !== 'string' || !HEX_32B_RE.test(cert.admin_pk)) {
    throw new Error('Invite certificate has invalid admin_pk');
  }
  if (typeof cert.admin_sig !== 'string' || !HEX_64B_RE.test(cert.admin_sig)) {
    throw new Error('Invite certificate has invalid admin_sig');
  }
  if (isBearer) {
    if (typeof cert.bearer_pk !== 'string' || !HEX_32B_RE.test(cert.bearer_pk)) {
      throw new Error('Bearer invite certificate has invalid bearer_pk');
    }
    return {
      code,
      cert: {
        admit_kind: String(AdmitKind.BearerInvite),
        code_hash_or_zero: cert.code_hash_or_zero,
        e_mint: cert.e_mint,
        valid_epochs: validEpochsStr,
        admin_pk: cert.admin_pk,
        admin_sig: cert.admin_sig,
        bearer_pk: cert.bearer_pk,
      },
    };
  }
  if (typeof cert.directory_id_hash !== 'string' || !DECIMAL_RE.test(cert.directory_id_hash)) {
    throw new Error('Invite certificate has invalid directory_id_hash');
  }
  return {
    code,
    cert: {
      admit_kind: String(AdmitKind.InviteClaim),
      code_hash_or_zero: cert.code_hash_or_zero,
      directory_id_hash: cert.directory_id_hash,
      e_mint: cert.e_mint,
      valid_epochs: validEpochsStr,
      admin_pk: cert.admin_pk,
      admin_sig: cert.admin_sig,
    },
  };
}

export function normalizeVaultRecord(raw) {
  if (raw == null) return null;
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Invalid vault record');
  }
  if (raw.version !== 1) {
    throw new Error('Unsupported vault record version');
  }
  if (typeof raw.entropyHex !== 'string' || !HEX_16B_RE.test(raw.entropyHex)) {
    throw new Error('Invalid vault entropyHex');
  }
  const boardKeys = {};
  if (raw.boardKeys != null) {
    if (typeof raw.boardKeys !== 'object' || Array.isArray(raw.boardKeys)) {
      throw new Error('Invalid vault boardKeys map');
    }
    for (const [ep, keyHex] of Object.entries(raw.boardKeys)) {
      if (!DECIMAL_RE.test(ep) || typeof keyHex !== 'string' || !HEX_32B_RE.test(keyHex)) {
        throw new Error('Invalid vault boardKeys entry');
      }
      boardKeys[ep] = keyHex;
    }
  }
  const backedUp = raw.backedUp === true;
  const handle = raw.handle == null ? null : String(raw.handle);
  const handleClaimSeq = raw.handleClaimSeq == null ? null : String(raw.handleClaimSeq);
  if (handleClaimSeq !== null && !DECIMAL_RE.test(handleClaimSeq)) {
    throw new Error('Invalid vault handleClaimSeq');
  }
  const mutedPks = [];
  if (raw.mutedPks != null) {
    if (!Array.isArray(raw.mutedPks)) {
      throw new Error('Invalid vault mutedPks');
    }
    const seen = new Set();
    for (const pk of raw.mutedPks) {
      if (typeof pk !== 'string' || !HEX_32B_RE.test(pk.toLowerCase())) {
        throw new Error('Invalid vault mutedPks entry');
      }
      const norm = pk.toLowerCase();
      if (!seen.has(norm)) {
        seen.add(norm);
        mutedPks.push(norm);
      }
    }
  }
  const votedPolls = {};
  if (raw.votedPolls != null) {
    if (typeof raw.votedPolls !== 'object' || Array.isArray(raw.votedPolls)) {
      throw new Error('Invalid vault votedPolls map');
    }
    for (const [pollId, choiceIdx] of Object.entries(raw.votedPolls)) {
      if (!HEX_32B_RE.test(pollId.toLowerCase()) || !Number.isSafeInteger(choiceIdx) || choiceIdx < 0 || choiceIdx > 32) {
        throw new Error('Invalid vault votedPolls entry');
      }
      votedPolls[pollId.toLowerCase()] = choiceIdx;
    }
  }
  const normalizePkList = (arr, fieldName) => {
    const out = [];
    if (arr == null) return out;
    if (!Array.isArray(arr)) throw new Error(`Invalid vault ${fieldName}`);
    const seen = new Set();
    for (const pk of arr) {
      if (typeof pk !== 'string' || !HEX_32B_RE.test(pk.toLowerCase())) {
        throw new Error(`Invalid vault ${fieldName} entry`);
      }
      const norm = pk.toLowerCase();
      if (!seen.has(norm)) {
        seen.add(norm);
        out.push(norm);
      }
    }
    return out;
  };
  const savedHandles = normalizePkList(raw.savedHandles, 'savedHandles');
  const ignoredPks = normalizePkList(raw.ignoredPks, 'ignoredPks');
  const seenReplyIds = normalizePkList(raw.seenReplyIds, 'seenReplyIds');
  const seenDmIds = normalizePkList(raw.seenDmIds, 'seenDmIds');
  const seenJobsReplyIds = normalizePkList(raw.seenJobsReplyIds, 'seenJobsReplyIds');
  const revealedContacts = {};
  if (raw.revealedContacts != null) {
    if (typeof raw.revealedContacts !== 'object' || Array.isArray(raw.revealedContacts)) {
      throw new Error('Invalid vault revealedContacts map');
    }
    for (const [hid, entry] of Object.entries(raw.revealedContacts)) {
      const normHid = hid.toLowerCase();
      if (
        !HEX_32B_RE.test(normHid)
        || !entry
        || typeof entry !== 'object'
        || Array.isArray(entry)
        || typeof entry.peerPkHex !== 'string'
        || !HEX_32B_RE.test(entry.peerPkHex.toLowerCase())
        || typeof entry.name !== 'string'
        || !entry.name.trim()
        || entry.name.length > 120
        || typeof entry.contact !== 'string'
        || !entry.contact.trim()
        || entry.contact.length > 240
        || (entry.note != null && (typeof entry.note !== 'string' || entry.note.length > 400))
        || (entry.senderSig != null && (typeof entry.senderSig !== 'string' || !/^[0-9a-f]{128}$/u.test(entry.senderSig.toLowerCase())))
        || (entry.senderRole != null && entry.senderRole !== 'requester' && entry.senderRole !== 'responder')
      ) {
        throw new Error('Invalid vault revealedContacts entry');
      }
      revealedContacts[normHid] = {
        peerPkHex: entry.peerPkHex.toLowerCase(),
        epoch: entry.epoch != null ? String(entry.epoch) : '',
        name: entry.name.trim(),
        contact: entry.contact.trim(),
        note: typeof entry.note === 'string' ? entry.note.trim() : '',
        ...(entry.senderSig ? { senderSig: entry.senderSig.toLowerCase() } : {}),
        ...(entry.senderRole ? { senderRole: entry.senderRole } : {}),
      };
    }
  }
  const pendingIntros = {};
  if (raw.pendingIntros != null) {
    if (typeof raw.pendingIntros !== 'object' || Array.isArray(raw.pendingIntros)) {
      throw new Error('Invalid vault pendingIntros map');
    }
    for (const [hid, entry] of Object.entries(raw.pendingIntros)) {
      const normHid = hid.toLowerCase();
      if (
        !HEX_32B_RE.test(normHid)
        || !entry
        || typeof entry !== 'object'
        || Array.isArray(entry)
        || typeof entry.depositKeyHex !== 'string'
        || !HEX_32B_RE.test(entry.depositKeyHex.toLowerCase())
        || typeof entry.ownPkgHash !== 'string'
        || !HEX_32B_RE.test(entry.ownPkgHash.toLowerCase())
        || (entry.acceptedPeerPkgHash != null && (typeof entry.acceptedPeerPkgHash !== 'string' || !HEX_32B_RE.test(entry.acceptedPeerPkgHash.toLowerCase())))
      ) {
        throw new Error('Invalid vault pendingIntros entry');
      }
      pendingIntros[normHid] = {
        epoch: entry.epoch != null ? String(entry.epoch) : '',
        depositKeyHex: entry.depositKeyHex.toLowerCase(),
        ownPkgHash: entry.ownPkgHash.toLowerCase(),
        acceptedPeerPkgHash: entry.acceptedPeerPkgHash ? entry.acceptedPeerPkgHash.toLowerCase() : null,
      };
    }
  }
  const anonUsedSlots = {};
  if (raw.anonUsedSlots != null) {
    if (typeof raw.anonUsedSlots !== 'object' || Array.isArray(raw.anonUsedSlots)) {
      throw new Error('Invalid vault anonUsedSlots map');
    }
    for (const [bucketKey, slots] of Object.entries(raw.anonUsedSlots)) {
      if (!/^[1-9]\d*:(?:board|responses)$/u.test(bucketKey) || !Array.isArray(slots)) {
        throw new Error('Invalid vault anonUsedSlots entry');
      }
      const dedup = new Set();
      for (const s of slots) {
        if (!Number.isSafeInteger(s) || s < 0 || s >= 64) {
          throw new Error('Invalid vault anonUsedSlots slot index');
        }
        dedup.add(s);
      }
      anonUsedSlots[bucketKey] = [...dedup].sort((a, b) => a - b);
    }
  }
  return {
    version: 1,
    entropyHex: raw.entropyHex,
    backedUp,
    boardKeys,
    handle,
    handleClaimSeq,
    mutedPks,
    votedPolls,
    savedHandles,
    ignoredPks,
    seenReplyIds,
    seenDmIds,
    seenJobsReplyIds,
    revealedContacts,
    pendingIntros,
    anonUsedSlots,
  };
}

function vaultAad(deploymentId) {
  return canonical(['proxeny-v2-vault-v1', deploymentId]);
}

async function generateNonExtractableAesKey(subtle) {
  if (!subtle || typeof subtle.generateKey !== 'function') {
    throw new Error('WebCrypto AES-GCM is unavailable');
  }
  return subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

/**
 * In-memory non-extractable WebCrypto keyring for deterministic Node unit tests.
 */
export function createMemoryVaultKeyring({ subtle = globalThis.crypto?.subtle } = {}) {
  const keys = new Map();
  return {
    isAvailable: Boolean(subtle),
    async getOrCreateKey(deploymentId) {
      if (!keys.has(deploymentId)) {
        keys.set(deploymentId, await generateNonExtractableAesKey(subtle));
      }
      return keys.get(deploymentId);
    },
    async readKey(deploymentId) {
      return keys.get(deploymentId) ?? null;
    },
  };
}

/**
 * Browser IndexedDB keyring storing a non-extractable WebCrypto AES-256-GCM CryptoKey
 * per deploymentId (frictionless auto-unlock on the same browser; key bytes never leave WebCrypto).
 */
export async function createIndexedDbVaultKeyring({
  dbName = 'proxeny-v2-vault-keys',
  subtle = globalThis.crypto?.subtle,
} = {}) {
  let db = null;
  if (globalThis.indexedDB && subtle) {
    db = await new Promise(resolve => {
      const request = indexedDB.open(dbName, 1);
      request.onupgradeneeded = () => {
        const database = request.result;
        if (!database.objectStoreNames.contains('keys')) {
          database.createObjectStore('keys');
        }
      };
      request.onerror = request.onblocked = () => resolve(null);
      request.onsuccess = () => resolve(request.result);
    });
  }

  function readKey(deploymentId) {
    if (!db) return Promise.resolve(null);
    return new Promise((resolve, reject) => {
      const req = db.transaction('keys').objectStore('keys').get(deploymentId);
      req.onsuccess = () => resolve(req.result ?? null);
      req.onerror = () => reject(req.error);
    });
  }

  function saveKey(deploymentId, key) {
    if (!db) return Promise.resolve(false);
    return new Promise(resolve => {
      let tx;
      try {
        tx = db.transaction('keys', 'readwrite', { durability: 'strict' });
      } catch {
        resolve(false);
        return;
      }
      if (tx.durability !== 'strict') {
        tx.abort();
        resolve(false);
        return;
      }
      tx.objectStore('keys').put(key, deploymentId);
      tx.oncomplete = () => resolve(true);
      tx.onabort = () => resolve(false);
    });
  }

  return {
    isAvailable: Boolean(db && subtle),
    readKey,
    async getOrCreateKey(deploymentId) {
      if (!db || !subtle) throw new Error('Strict IndexedDB vault keyring unavailable');
      const existing = await readKey(deploymentId);
      if (existing) return existing;
      const fresh = await generateNonExtractableAesKey(subtle);
      const ok = await saveKey(deploymentId, fresh);
      if (!ok) throw new Error('Could not persist non-extractable vault key');
      return fresh;
    },
  };
}

export async function sealVaultRecord({ record, deploymentId, key, subtle = globalThis.crypto?.subtle, randomBytesFn = defaultRandomBytes }) {
  if (!subtle) throw new Error('WebCrypto AES-GCM is unavailable');
  const normalized = normalizeVaultRecord(record);
  const iv = randomBytesFn(12);
  if (!(iv instanceof Uint8Array) || iv.length !== 12) {
    throw new Error('Expected 12-byte AES-GCM nonce');
  }
  const plaintext = utf8ToBytes(JSON.stringify(normalized));
  const ctBuf = await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: vaultAad(deploymentId) },
    key,
    plaintext,
  );
  return JSON.stringify({
    v: 1,
    iv: bytesToHex(iv),
    ct: bytesToHex(new Uint8Array(ctBuf)),
  });
}

export async function openVaultRecord({ rawEnvelope, deploymentId, key, subtle = globalThis.crypto?.subtle }) {
  if (rawEnvelope == null) return null;
  if (!subtle) throw new Error('WebCrypto AES-GCM is unavailable');
  if (!key) throw new Error('Vault key missing for encrypted vault record');
  const env = JSON.parse(rawEnvelope);
  if (!env || typeof env !== 'object' || env.v !== 1 || typeof env.iv !== 'string' || typeof env.ct !== 'string') {
    throw new Error('Corrupted encrypted vault envelope');
  }
  const iv = hexToBytes(env.iv);
  const ct = hexToBytes(env.ct);
  const ptBuf = await subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: vaultAad(deploymentId) },
    key,
    ct,
  );
  const parsed = JSON.parse(new TextDecoder().decode(new Uint8Array(ptBuf)));
  return normalizeVaultRecord(parsed);
}

/**
 * High-level fenced encrypted vault backed by `session`'s `ownerEpoch`-fenced storage
 * (`readVaultEnvelope` / `saveVaultEnvelope`) and a non-extractable WebCrypto keyring.
 */
export function createMemberVault({
  deploymentId,
  keyring,
  readEnvelope,
  saveEnvelope,
  subtle = globalThis.crypto?.subtle,
  randomBytesFn = defaultRandomBytes,
}) {
  if (!keyring) throw new Error('Vault keyring is required');
  let cachedPrevRaw = null;
  let cachedRecord = null;

  return {
    async load() {
      const raw = await readEnvelope();
      cachedPrevRaw = raw;
      if (raw == null) {
        cachedRecord = null;
        return null;
      }
      const key = await keyring.readKey(deploymentId);
      cachedRecord = await openVaultRecord({ rawEnvelope: raw, deploymentId, key, subtle });
      return structuredClone(cachedRecord);
    },

    getCached: () => (cachedRecord ? structuredClone(cachedRecord) : null),

    async save(nextRecord) {
      const normalized = normalizeVaultRecord(nextRecord);
      const key = await keyring.getOrCreateKey(deploymentId);
      const sealed = await sealVaultRecord({
        record: normalized,
        deploymentId,
        key,
        subtle,
        randomBytesFn,
      });
      const status = await saveEnvelope(cachedPrevRaw, sealed);
      if (status === PinPersistenceStatus.Saved) {
        cachedPrevRaw = sealed;
        cachedRecord = normalized;
        return { status: VaultStatus.Saved, record: structuredClone(normalized) };
      }
      if (status === PinPersistenceStatus.Fenced) {
        return { status: VaultStatus.Fenced, record: null };
      }
      return { status: VaultStatus.Unavailable, record: null };
    },
  };
}

/**
 * Device-protected member vault matching v1's Passkey (WebAuthn PRF) + PBKDF2-600k
 * device passphrase + Lock model, persisted through `session`'s `ownerEpoch`-fenced store.
 *
 * - Locked on boot until explicitly unlocked via Passkey, Passphrase, or 12-word phrase.
 * - While unlocked, keeps derived non-extractable AES-GCM key(s) in memory so subsequent
 *   vault updates (board keys, handle, mute list) persist seamlessly without re-prompting.
 * - `lock()` discards all in-memory secrets and keys immediately.
 */
export function createProtectedMemberVault({
  config,
  readPasskeyEnvelope,
  savePasskeyEnvelope,
  readPassphraseEnvelope,
  savePassphraseEnvelope,
  readVaultEnvelope = null,
  saveVaultEnvelope = null,
  createPasskeyWrapImpl = createLocalPasskeyWrap,
  unlockPasskeyWrapImpl = unlockLocalPasskeyWrap,
  subtle = globalThis.crypto?.subtle,
  randomBytesFn = defaultRandomBytes,
}) {
  let rawPasskeyEnv = null;
  let parsedPasskeyWrap = null;
  let rawPassphraseEnv = null;
  let parsedPassphraseWrap = null;
  let rawVaultEnv = null;

  let unlockedRecord = null;
  let unlockMethod = VaultUnlockMethod.Locked;
  let activePasskeyKey = null;
  let activePasskeyContext = null;
  let activePassphraseKey = null;
  let activePassphraseContext = null;
  let masterDekHex = null;
  let masterDekKey = null;

  const hasSharedVaultStore = typeof readVaultEnvelope === 'function' && typeof saveVaultEnvelope === 'function';

  function parseEnvelope(raw, parser) {
    if (raw == null) return null;
    try {
      return parser(JSON.parse(raw));
    } catch {
      return null;
    }
  }

  function encodeRecord(record) {
    return utf8ToBytes(JSON.stringify(normalizeVaultRecord(record)));
  }

  async function importMasterDekKey(dekHex) {
    if (!subtle) throw new Error('WebCrypto AES-GCM is unavailable');
    return subtle.importKey('raw', hexToBytes(dekHex), 'AES-GCM', false, ['encrypt', 'decrypt']);
  }

  async function decodeUnlockPayload(payloadBytes) {
    const parsed = JSON.parse(new TextDecoder().decode(payloadBytes));
    if (
      hasSharedVaultStore
      && parsed
      && typeof parsed === 'object'
      && parsed.v === 2
      && typeof parsed.dekHex === 'string'
      && HEX_32B_RE.test(parsed.dekHex.toLowerCase())
    ) {
      const dekHex = parsed.dekHex.toLowerCase();
      const dekKey = await importMasterDekKey(dekHex);
      rawVaultEnv = await readVaultEnvelope();
      if (rawVaultEnv == null) {
        throw new Error('Encrypted vault data missing');
      }
      const record = await openVaultRecord({
        rawEnvelope: rawVaultEnv,
        deploymentId: config.deploymentId,
        key: dekKey,
        subtle,
      });
      return { record, dekHex, dekKey };
    }
    return { record: normalizeVaultRecord(parsed), dekHex: null, dekKey: null };
  }

  async function saveSharedVaultPayload(normalized, dekKeyOverride = masterDekKey) {
    if (!hasSharedVaultStore || !dekKeyOverride) {
      return VaultStatus.Unavailable;
    }
    if (rawVaultEnv === null) {
      rawVaultEnv = await readVaultEnvelope();
    }
    const sealed = await sealVaultRecord({
      record: normalized,
      deploymentId: config.deploymentId,
      key: dekKeyOverride,
      subtle,
      randomBytesFn,
    });
    const status = await saveVaultEnvelope(rawVaultEnv, sealed);
    if (status === PinPersistenceStatus.Saved) {
      rawVaultEnv = sealed;
      return VaultStatus.Saved;
    }
    return status === PinPersistenceStatus.Fenced ? VaultStatus.Fenced : VaultStatus.Unavailable;
  }

  async function prepareSharedDekForEnable(targetMethod) {
    if (!hasSharedVaultStore) return null;
    if (rawPasskeyEnv === null && parsedPasskeyWrap === null) {
      rawPasskeyEnv = await readPasskeyEnvelope();
      parsedPasskeyWrap = parseEnvelope(rawPasskeyEnv, parsePasskeyWrap);
    }
    if (rawPassphraseEnv === null && parsedPassphraseWrap === null) {
      rawPassphraseEnv = await readPassphraseEnvelope();
      parsedPassphraseWrap = parseEnvelope(rawPassphraseEnv, parsePassphraseWrap);
    }
    if (rawVaultEnv === null && typeof readVaultEnvelope === 'function') {
      rawVaultEnv = await readVaultEnvelope();
    }
    if (masterDekHex && masterDekKey) {
      return {
        dekHex: masterDekHex,
        dekKey: masterDekKey,
        isNewDek: false,
        payloadBytes: utf8ToBytes(JSON.stringify({ v: 2, dekHex: masterDekHex })),
      };
    }
    const unheldPasskey = parsedPasskeyWrap !== null && !activePasskeyKey;
    const unheldPassphrase = parsedPassphraseWrap !== null && !activePassphraseKey;
    // Dual legacy v1 envelopes (no shared vault ciphertext yet): allow rotating the lock method
    // that is actively held in this session in place, without overwriting or orphaning the other
    // legacy envelope.
    const updatingHeldLegacyPasskey = targetMethod === VaultUnlockMethod.Passkey
      && Boolean(activePasskeyKey)
      && unheldPassphrase
      && rawVaultEnv === null;
    const updatingHeldLegacyPassphrase = targetMethod === VaultUnlockMethod.Passphrase
      && Boolean(activePassphraseKey)
      && unheldPasskey
      && rawVaultEnv === null;
    if (updatingHeldLegacyPasskey || updatingHeldLegacyPassphrase) {
      return null;
    }
    // Fail closed if any saved envelope exists whose wrapping key is NOT held in this session
    // (e.g. a restore-phrase session), so we never overwrite the shared vault with a fresh DEK
    // and orphan another unlock method.
    if (unheldPasskey || unheldPassphrase) {
      throw new Error(
        'An existing device lock is saved on this browser. Unlock with your existing passkey or passphrase first, or remove it before setting up a new lock method.',
      );
    }
    const freshDek = randomBytesFn(32);
    if (!(freshDek instanceof Uint8Array) || freshDek.length !== 32) {
      throw new Error('Expected 32-byte master vault DEK');
    }
    const dekHex = bytesToHex(freshDek).toLowerCase();
    const dekKey = await importMasterDekKey(dekHex);
    return {
      dekHex,
      dekKey,
      isNewDek: true,
      payloadBytes: utf8ToBytes(JSON.stringify({ v: 2, dekHex })),
    };
  }

  async function persistActiveWraps(normalized) {
    // Master-DEK mode: re-encrypt the single shared vault ciphertext so both Passkey
    // and Passphrase unlock methods automatically see every update with zero drift.
    if (hasSharedVaultStore && masterDekKey) {
      return saveSharedVaultPayload(normalized);
    }
    const payloadBytes = encodeRecord(normalized);
    if (activePasskeyKey && activePasskeyContext && parsedPasskeyWrap) {
      const { ivHex, ctHex } = await wrapVaultPayloadWithAesKey({
        payloadBytes,
        aesKey: activePasskeyKey,
        context: activePasskeyContext,
        subtle,
      });
      const nextWrap = { ...parsedPasskeyWrap, iv: ivHex, ct: ctHex };
      const nextRaw = JSON.stringify(nextWrap);
      const status = await savePasskeyEnvelope(rawPasskeyEnv, nextRaw);
      if (status !== PinPersistenceStatus.Saved) {
        return status === PinPersistenceStatus.Fenced ? VaultStatus.Fenced : VaultStatus.Unavailable;
      }
      rawPasskeyEnv = nextRaw;
      parsedPasskeyWrap = nextWrap;
    }
    if (activePassphraseKey && activePassphraseContext && parsedPassphraseWrap) {
      const { ivHex, ctHex } = await wrapVaultPayloadWithAesKey({
        payloadBytes,
        aesKey: activePassphraseKey,
        context: activePassphraseContext,
        subtle,
      });
      const nextWrap = { ...parsedPassphraseWrap, iv: ivHex, ct: ctHex };
      const nextRaw = JSON.stringify(nextWrap);
      const status = await savePassphraseEnvelope(rawPassphraseEnv, nextRaw);
      if (status !== PinPersistenceStatus.Saved) {
        return status === PinPersistenceStatus.Fenced ? VaultStatus.Fenced : VaultStatus.Unavailable;
      }
      rawPassphraseEnv = nextRaw;
      parsedPassphraseWrap = nextWrap;
    }
    return VaultStatus.Saved;
  }

  return {
    async inspectSavedMethods() {
      rawPasskeyEnv = await readPasskeyEnvelope();
      parsedPasskeyWrap = parseEnvelope(rawPasskeyEnv, parsePasskeyWrap);
      rawPassphraseEnv = await readPassphraseEnvelope();
      parsedPassphraseWrap = parseEnvelope(rawPassphraseEnv, parsePassphraseWrap);
      if (hasSharedVaultStore) {
        rawVaultEnv = await readVaultEnvelope();
      }
      return {
        hasPasskey: parsedPasskeyWrap !== null,
        hasPassphrase: parsedPassphraseWrap !== null,
      };
    },

    hasSavedPasskey: () => parsedPasskeyWrap !== null,
    hasSavedPassphrase: () => parsedPassphraseWrap !== null,
    isUnlocked: () => unlockedRecord !== null,
    getUnlockMethod: () => unlockMethod,
    getCached: () => (unlockedRecord ? structuredClone(unlockedRecord) : null),

    unlockInMemory(record) {
      const normalized = normalizeVaultRecord(record);
      unlockedRecord = normalized;
      if (unlockMethod === VaultUnlockMethod.Locked) {
        unlockMethod = VaultUnlockMethod.MemoryOnly;
      }
      return structuredClone(normalized);
    },

    async unlockWithPasskey({ rpId } = {}) {
      if (!parsedPasskeyWrap) {
        await this.inspectSavedMethods();
      }
      if (!parsedPasskeyWrap) {
        throw new Error('No saved passkey found on this device.');
      }
      const { payloadBytes, aesKey, context } = await unlockPasskeyWrapImpl({
        config,
        record: parsedPasskeyWrap,
        rpId,
      });
      const { record, dekHex, dekKey } = await decodeUnlockPayload(payloadBytes);
      unlockedRecord = record;
      unlockMethod = VaultUnlockMethod.Passkey;
      activePasskeyKey = aesKey;
      activePasskeyContext = context;
      if (dekHex && dekKey) {
        masterDekHex = dekHex;
        masterDekKey = dekKey;
      }
      return structuredClone(record);
    },

    async unlockWithPassphrase(passphrase) {
      if (!parsedPassphraseWrap) {
        await this.inspectSavedMethods();
      }
      if (!parsedPassphraseWrap) {
        throw new Error('No saved passphrase found on this device.');
      }
      let unwrapped;
      try {
        unwrapped = await unwrapPayloadWithPassphrase({
          record: parsedPassphraseWrap,
          passphrase,
          deploymentId: config.deploymentId,
          origin: config.anchor.origin,
          subtle,
        });
      } catch {
        throw new Error('Incorrect device passphrase.');
      }
      const { record, dekHex, dekKey } = await decodeUnlockPayload(unwrapped.payloadBytes);
      unlockedRecord = record;
      unlockMethod = VaultUnlockMethod.Passphrase;
      activePassphraseKey = unwrapped.aesKey;
      activePassphraseContext = unwrapped.context;
      if (dekHex && dekKey) {
        masterDekHex = dekHex;
        masterDekKey = dekKey;
      }
      return structuredClone(record);
    },

    async enablePasskey({ rpId } = {}) {
      if (!unlockedRecord) throw new Error('Unlock your membership before enabling a passkey.');
      const prepared = await prepareSharedDekForEnable(VaultUnlockMethod.Passkey);
      const payloadBytes = prepared ? prepared.payloadBytes : encodeRecord(unlockedRecord);
      // Run WebAuthn creation BEFORE mutating shared vault storage so cancellation leaves zero writes.
      const { record: wrap, aesKey, context } = await createPasskeyWrapImpl({
        config,
        payloadBytes,
        rpId,
      });
      if (prepared) {
        const sharedStatus = await saveSharedVaultPayload(unlockedRecord, prepared.dekKey);
        if (sharedStatus !== VaultStatus.Saved) {
          return { status: sharedStatus };
        }
      }
      const nextRaw = JSON.stringify(wrap);
      const status = await savePasskeyEnvelope(rawPasskeyEnv, nextRaw);
      if (status !== PinPersistenceStatus.Saved) {
        return { status: status === PinPersistenceStatus.Fenced ? VaultStatus.Fenced : VaultStatus.Unavailable };
      }
      rawPasskeyEnv = nextRaw;
      parsedPasskeyWrap = wrap;
      activePasskeyKey = aesKey;
      activePasskeyContext = context;
      if (prepared) {
        masterDekHex = prepared.dekHex;
        masterDekKey = prepared.dekKey;
        // If passphrase was already unlocked in this session via legacy v1 direct wrap, migrate it to the shared DEK too.
        if (prepared.isNewDek && activePassphraseKey && activePassphraseContext && parsedPassphraseWrap) {
          const { ivHex, ctHex } = await wrapVaultPayloadWithAesKey({
            payloadBytes,
            aesKey: activePassphraseKey,
            context: activePassphraseContext,
            subtle,
          });
          const nextPassWrap = { ...parsedPassphraseWrap, iv: ivHex, ct: ctHex };
          const nextPassRaw = JSON.stringify(nextPassWrap);
          const migStatus = await savePassphraseEnvelope(rawPassphraseEnv, nextPassRaw);
          if (migStatus === PinPersistenceStatus.Saved) {
            rawPassphraseEnv = nextPassRaw;
            parsedPassphraseWrap = nextPassWrap;
          }
        }
      }
      unlockMethod = VaultUnlockMethod.Passkey;
      return { status: VaultStatus.Saved };
    },

    async removePasskey() {
      if (rawPasskeyEnv === null) {
        parsedPasskeyWrap = null;
        activePasskeyKey = null;
        activePasskeyContext = null;
        return { status: VaultStatus.Saved };
      }
      const status = await savePasskeyEnvelope(rawPasskeyEnv, null);
      if (status !== PinPersistenceStatus.Saved) {
        return { status: status === PinPersistenceStatus.Fenced ? VaultStatus.Fenced : VaultStatus.Unavailable };
      }
      rawPasskeyEnv = null;
      parsedPasskeyWrap = null;
      activePasskeyKey = null;
      activePasskeyContext = null;
      if (unlockMethod === VaultUnlockMethod.Passkey) {
        unlockMethod = activePassphraseKey ? VaultUnlockMethod.Passphrase : VaultUnlockMethod.MemoryOnly;
      }
      return { status: VaultStatus.Saved };
    },

    async enablePassphrase(passphrase) {
      if (!unlockedRecord) throw new Error('Unlock your membership before setting a device passphrase.');
      const prepared = await prepareSharedDekForEnable(VaultUnlockMethod.Passphrase);
      const payloadBytes = prepared ? prepared.payloadBytes : encodeRecord(unlockedRecord);
      // Run PBKDF2 wrapping BEFORE mutating shared vault storage so validation failures leave zero writes.
      const { record: wrap, aesKey, context } = await wrapPayloadWithPassphrase({
        payloadBytes,
        passphrase,
        deploymentId: config.deploymentId,
        origin: config.anchor.origin,
        subtle,
      });
      if (prepared) {
        const sharedStatus = await saveSharedVaultPayload(unlockedRecord, prepared.dekKey);
        if (sharedStatus !== VaultStatus.Saved) {
          return { status: sharedStatus };
        }
      }
      const nextRaw = JSON.stringify(wrap);
      const status = await savePassphraseEnvelope(rawPassphraseEnv, nextRaw);
      if (status !== PinPersistenceStatus.Saved) {
        return { status: status === PinPersistenceStatus.Fenced ? VaultStatus.Fenced : VaultStatus.Unavailable };
      }
      rawPassphraseEnv = nextRaw;
      parsedPassphraseWrap = wrap;
      activePassphraseKey = aesKey;
      activePassphraseContext = context;
      if (prepared) {
        masterDekHex = prepared.dekHex;
        masterDekKey = prepared.dekKey;
        // If passkey was already unlocked in this session via legacy v1 direct wrap, migrate it to the shared DEK too.
        if (prepared.isNewDek && activePasskeyKey && activePasskeyContext && parsedPasskeyWrap) {
          const { ivHex, ctHex } = await wrapVaultPayloadWithAesKey({
            payloadBytes,
            aesKey: activePasskeyKey,
            context: activePasskeyContext,
            subtle,
          });
          const nextPkWrap = { ...parsedPasskeyWrap, iv: ivHex, ct: ctHex };
          const nextPkRaw = JSON.stringify(nextPkWrap);
          const migStatus = await savePasskeyEnvelope(rawPasskeyEnv, nextPkRaw);
          if (migStatus === PinPersistenceStatus.Saved) {
            rawPasskeyEnv = nextPkRaw;
            parsedPasskeyWrap = nextPkWrap;
          }
        }
      }
      if (unlockMethod !== VaultUnlockMethod.Passkey) {
        unlockMethod = VaultUnlockMethod.Passphrase;
      }
      return { status: VaultStatus.Saved };
    },

    async removePassphrase() {
      if (rawPassphraseEnv === null) {
        parsedPassphraseWrap = null;
        activePassphraseKey = null;
        activePassphraseContext = null;
        return { status: VaultStatus.Saved };
      }
      const status = await savePassphraseEnvelope(rawPassphraseEnv, null);
      if (status !== PinPersistenceStatus.Saved) {
        return { status: status === PinPersistenceStatus.Fenced ? VaultStatus.Fenced : VaultStatus.Unavailable };
      }
      rawPassphraseEnv = null;
      parsedPassphraseWrap = null;
      activePassphraseKey = null;
      activePassphraseContext = null;
      if (unlockMethod === VaultUnlockMethod.Passphrase) {
        unlockMethod = activePasskeyKey ? VaultUnlockMethod.Passkey : VaultUnlockMethod.MemoryOnly;
      }
      return { status: VaultStatus.Saved };
    },

    async save(nextRecord) {
      const normalized = normalizeVaultRecord(nextRecord);
      const persistStatus = await persistActiveWraps(normalized);
      if (persistStatus !== VaultStatus.Saved) {
        return { status: persistStatus, record: null };
      }
      unlockedRecord = normalized;
      if (unlockMethod === VaultUnlockMethod.Locked) {
        unlockMethod = VaultUnlockMethod.MemoryOnly;
      }
      return { status: VaultStatus.Saved, record: structuredClone(normalized) };
    },

    lock() {
      unlockedRecord = null;
      unlockMethod = VaultUnlockMethod.Locked;
      activePasskeyKey = null;
      activePasskeyContext = null;
      activePassphraseKey = null;
      activePassphraseContext = null;
      masterDekHex = null;
      masterDekKey = null;
      rawVaultEnv = null;
    },
  };
}
