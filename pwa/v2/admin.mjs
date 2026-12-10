import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { deriveHkdf, qrSas6Digit } from '../../sdk/v2/crypto.mjs';
import { decodeBase64, encodeBase64 } from '../../sdk/v2/tlog.mjs';
import { XWING_PUBKEY_BYTES } from './board.mjs';

const DECIMAL_RE = /^(?:0|[1-9]\d*)$/u;

export const ScannedQrKind = Object.freeze({
  DirectAdmit: 'direct_admit',
  DirectoryId: 'directory_id',
  Invalid: 'invalid',
});

export function deriveAdminSigningSeeds(entropy, deploymentId) {
  if (!(entropy instanceof Uint8Array) || entropy.length !== 16) {
    throw new Error('Expected 16-byte member entropy');
  }
  if (typeof deploymentId !== 'string' || deploymentId.length === 0) {
    throw new Error('Expected non-empty deploymentId');
  }
  return {
    ed25519Seed: deriveHkdf(entropy, ['proxeny-admin-ed25519-v2', deploymentId], 32),
    mldsa65Seed: deriveHkdf(entropy, ['proxeny-admin-mldsa65-v2', deploymentId], 32),
  };
}

export function deriveAdminSigningKeypairs(entropy, deploymentId) {
  const { ed25519Seed, mldsa65Seed } = deriveAdminSigningSeeds(entropy, deploymentId);
  const ed25519Pk = ed25519.getPublicKey(ed25519Seed);
  const mldsa = ml_dsa65.keygen(mldsa65Seed);
  return {
    ed25519Seed,
    ed25519Pk,
    ed25519PkHex: bytesToHex(ed25519Pk).toLowerCase(),
    mldsa65SecretKey: mldsa.secretKey,
    mldsa65PublicKey: mldsa.publicKey,
    mldsa65PkHex: bytesToHex(mldsa.publicKey).toLowerCase(),
  };
}

/**
 * Checks whether `(entropy, deploymentId)` corresponds to an active hybrid (Ed25519 + ML-DSA-65)
 * administrator in `adminSet.members`. Fails closed unless BOTH hybrid public key halves match.
 */
export function deriveAdminSigningActor({ entropy, deploymentId, adminSet }) {
  if (!(entropy instanceof Uint8Array) || entropy.length !== 16 || !adminSet || !Array.isArray(adminSet.members)) {
    return { isAdmin: false, index: -1, actor: null, ed25519PkHex: null };
  }
  const keys = deriveAdminSigningKeypairs(entropy, deploymentId);
  for (let i = 0; i < adminSet.members.length; i += 1) {
    const member = adminSet.members[i];
    const edMatch = typeof member?.signing?.ed25519 === 'string'
      && member.signing.ed25519.toLowerCase() === keys.ed25519PkHex;
    const pqMatch = typeof member?.signing?.mldsa65 === 'string'
      && member.signing.mldsa65.toLowerCase() === keys.mldsa65PkHex;
    if (edMatch && pqMatch) {
      return {
        isAdmin: true,
        index: i,
        actor: {
          index: i,
          ed25519: keys.ed25519Seed,
          mldsa65: keys.mldsa65SecretKey,
        },
        ed25519PkHex: keys.ed25519PkHex,
      };
    }
  }
  return { isAdmin: false, index: -1, actor: null, ed25519PkHex: keys.ed25519PkHex };
}

/**
 * Encodes a member's Direct-Admit QR payload containing their deployment, Directory ID,
 * and ephemeral 1216-byte X-Wing KEM public key.
 */
export function encodeDirectAdmitQr({ deploymentId, directoryId, publicKey }) {
  if (typeof deploymentId !== 'string' || !deploymentId) {
    throw new Error('deploymentId is required');
  }
  const dirStr = String(directoryId);
  if (!DECIMAL_RE.test(dirStr) || BigInt(dirStr) === 0n) {
    throw new Error('directoryId must be a positive canonical decimal');
  }
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== XWING_PUBKEY_BYTES) {
    throw new Error('Expected 1216-byte X-Wing public key');
  }
  return JSON.stringify({
    v: 2,
    kind: 'direct_admit',
    d: deploymentId,
    dir: dirStr,
    pk: encodeBase64(publicKey),
  });
}

/**
 * Strictly parses a scanned QR or pasted input for Admin admission:
 * - JSON Direct-Admit request `{ v: 2, kind: 'direct_admit', d, dir, pk }`
 * - OR bare canonical decimal `directory_id`
 */
export function parseScannedQrPayload(rawText, expectedDeploymentId) {
  if (typeof rawText !== 'string') {
    return { kind: ScannedQrKind.Invalid, error: 'QR payload must be text' };
  }
  const trimmed = rawText.trim();
  if (!trimmed) {
    return { kind: ScannedQrKind.Invalid, error: 'QR payload is empty' };
  }
  if (DECIMAL_RE.test(trimmed) && BigInt(trimmed) > 0n) {
    return { kind: ScannedQrKind.DirectoryId, directoryId: trimmed };
  }
  if (trimmed.startsWith('{')) {
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      return { kind: ScannedQrKind.Invalid, error: 'Invalid JSON QR payload' };
    }
    if (!parsed || typeof parsed !== 'object' || parsed.v !== 2 || parsed.kind !== 'direct_admit') {
      return { kind: ScannedQrKind.Invalid, error: 'Unsupported QR payload format' };
    }
    if (expectedDeploymentId && parsed.d !== expectedDeploymentId) {
      return { kind: ScannedQrKind.Invalid, error: 'QR payload is for a different community deployment' };
    }
    if (typeof parsed.dir !== 'string' || !DECIMAL_RE.test(parsed.dir) || BigInt(parsed.dir) === 0n) {
      return { kind: ScannedQrKind.Invalid, error: 'Invalid directory ID in Direct-Admit QR' };
    }
    if (typeof parsed.pk !== 'string') {
      return { kind: ScannedQrKind.Invalid, error: 'Missing ephemeral public key in Direct-Admit QR' };
    }
    let publicKey;
    try {
      publicKey = decodeBase64(parsed.pk);
    } catch {
      return { kind: ScannedQrKind.Invalid, error: 'Invalid base64 public key in Direct-Admit QR' };
    }
    if (!(publicKey instanceof Uint8Array) || publicKey.length !== XWING_PUBKEY_BYTES) {
      return { kind: ScannedQrKind.Invalid, error: 'Direct-Admit public key must be 1216 bytes (X-Wing)' };
    }
    return {
      kind: ScannedQrKind.DirectAdmit,
      deploymentId: parsed.d,
      directoryId: parsed.dir,
      publicKey,
    };
  }
  return { kind: ScannedQrKind.Invalid, error: 'Expected a Directory ID or Direct-Admit QR payload' };
}

export function computeDirectAdmitSas({ deploymentId, directoryId, publicKey, adminNonce }) {
  const sas = qrSas6Digit(deploymentId, BigInt(directoryId), publicKey, adminNonce);
  return String(sas).padStart(6, '0');
}

function csvEscape(value) {
  const text = String(value ?? '');
  if (/[",\r\n]/u.test(text)) return '"' + text.replace(/"/gu, '""') + '"';
  return text;
}

/**
 * Formats minted v2 invite records as RFC-4180 CSV for card printing / distribution.
 */
export function formatV2InviteCsv(invites) {
  if (!Array.isArray(invites)) {
    throw new Error('Expected array of invite records');
  }
  const rows = ['card_number,directory_id,code,url,mint_epoch,valid_epochs'];
  for (let i = 0; i < invites.length; i += 1) {
    const inv = invites[i];
    rows.push([
      i + 1,
      inv.directoryId ?? inv.cert?.directory_id_hash ?? '',
      inv.code ?? '',
      inv.url ?? '',
      inv.cert?.e_mint ?? '',
      inv.cert?.valid_epochs ?? '',
    ].map(csvEscape).join(','));
  }
  return rows.join('\n') + '\n';
}
