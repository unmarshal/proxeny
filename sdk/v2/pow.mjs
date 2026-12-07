import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { bytes, canonical, deployment, epoch, field, unsigned, U64_MAX } from './types.mjs';

export const MIN_POW_BITS = 18;
export const MAX_POW_BITS = 24;
export const PROOF_BUCKET_SECS = 3600;
export const WRAP_BUCKET_SECS = 60;
export const STANDARD_BODY_CAP_BYTES = 32 * 1024;
export const WRAPS_BODY_CAP_BYTES = 1024 * 1024;

export const PowScope = Object.freeze({
  ProofSubmit: 'proof-submit',
  WrapsFetch: 'wraps-fetch',
  MigrationWrapsFetch: 'migration-wraps-fetch',
  BlobUpload: 'blob-upload',
  BlobFetch: 'blob-fetch',
  ReadFetch: 'read-fetch',
});

function exactFields(object, keys) {
  if (!object || typeof object !== 'object' || Array.isArray(object)
      || Object.keys(object).length !== keys.length || !keys.every(k => Object.hasOwn(object, k))) {
    throw new TypeError('Invalid PoW fields');
  }
}

function decimal(text) {
  if (typeof text !== 'string' || text.length > 77 || !/^(?:0|[1-9][0-9]*)$/u.test(text)) {
    throw new TypeError('Expected canonical decimal string');
  }
  return BigInt(text);
}

// Parse the Rust PowSubmission JSON representation once, including for the mining loop.
function parseWork(submission) {
  exactFields(submission, ['deployment_id', 'epoch', 'scope', 'target', 'bits', 'solution_nonce']);
  const { deployment_id, scope, target } = submission;
  if (!Object.values(PowScope).includes(scope)) throw new RangeError('Unknown PoW scope');
  const proof = target != null && Object.hasOwn(target, 'hour_bucket');
  const [bucketKey, bindingKey] = proof ? ['hour_bucket', 'link_tag_l'] : ['minute_bucket', 'client_nonce'];
  exactFields(target, [bucketKey, bindingKey]);
  const bucket = unsigned(decimal(target[bucketKey]));
  const binding = target[bindingKey];
  if (proof) {
    field(decimal(binding));
  } else if (typeof binding !== 'string' || !/^[0-9a-f]{32}$/u.test(binding)) {
    throw new RangeError('Invalid PoW client nonce');
  }
  const fields = [deployment(deployment_id), String(epoch(decimal(submission.epoch))), scope, String(bucket), binding];
  return {
    fields, bucket, proof,
    bits: Number(unsigned(decimal(submission.bits), 255n)),
    nonce: unsigned(decimal(submission.solution_nonce)),
  };
}

function workHash(work, nonce) {
  return sha256(canonical(['proxeny-pow-v2', ...work.fields, String(work.bits), String(nonce)]));
}

function replayId(work) {
  return bytesToHex(sha256(canonical(['proxeny-pow-id-v2', ...work.fields, String(work.nonce)])));
}

export function powWorkHash(submission) {
  const work = parseWork(submission);
  return workHash(work, work.nonce);
}

export function powId(submission) {
  return replayId(parseWork(submission));
}

export function countLeadingZeroBits(digestBytes) {
  let count = 0;
  for (const byte of bytes(digestBytes, 32)) {
    count += Math.clz32(byte) - 24;
    if (byte !== 0) break;
  }
  return count;
}

function difficulty(bits) {
  if (!Number.isInteger(bits) || bits < MIN_POW_BITS || bits > MAX_POW_BITS) {
    throw new RangeError('Invalid PoW difficulty');
  }
  return bits;
}

export function verifyPowSubmission(submission, expectedDeployment, expectedEpoch, expectedScope, requiredBits, nowSecs) {
  const work = parseWork(submission);
  if (difficulty(work.bits) < difficulty(requiredBits)) throw new Error('PoW difficulty below required minimum');
  if (submission.deployment_id !== deployment(expectedDeployment)) throw new Error('PoW deployment mismatch');
  if (submission.epoch !== String(epoch(expectedEpoch))) throw new Error('PoW epoch mismatch');
  if (submission.scope !== expectedScope) throw new Error('PoW scope mismatch');

  const proof = expectedScope === PowScope.ProofSubmit;
  if (work.proof !== proof) throw new Error('PoW target mismatch');
  const seconds = BigInt(proof ? PROOF_BUCKET_SECS : WRAP_BUCKET_SECS);
  const window = proof ? 2n : 5n;
  const current = unsigned(nowSecs) / seconds;
  if (work.bucket > current) throw new Error('Future PoW bucket');
  if (current >= work.bucket + window) throw new Error('Expired PoW bucket');
  const expiresAt = unsigned((work.bucket + window) * seconds);
  if (countLeadingZeroBits(workHash(work, work.nonce)) < work.bits) throw new Error('Insufficient PoW');
  return { pow_id: replayId(work), scope: expectedScope, bits: work.bits, expires_at_secs: expiresAt };
}

export function solvePow(submissionTemplate) {
  const work = parseWork({ solution_nonce: '0', ...submissionTemplate });
  difficulty(work.bits);
  if (work.proof !== (submissionTemplate.scope === PowScope.ProofSubmit)) throw new Error('PoW target mismatch');
  for (let nonce = work.nonce; nonce <= U64_MAX; nonce++) {
    if (countLeadingZeroBits(workHash(work, nonce)) >= work.bits) {
      return { ...submissionTemplate, solution_nonce: String(nonce) };
    }
  }
  throw new RangeError('PoW nonce exhausted');
}
