// Pure functional core for feature-flagged Roles & Blind Talent Pool (`features.jobs`).
// Domain-separated AES-256-GCM listings on the `board` feed + X-Wing private replies on
// the `responses` feed. Zero DOM, storage, clock, or network access.

import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';
import { deriveHkdf } from '../../sdk/v2/crypto.mjs';
import { verifyEd25519StrictBytes } from '../../sdk/v2/ed25519.mjs';
import { decodeBase64, encodeBase64 } from '../../sdk/v2/tlog.mjs';
import { canonical, PersonaSlot } from '../../sdk/v2/types.mjs';
import {
  AuthorModerationPolicy,
  deriveBoardContentKey,
  MAX_CONTENT_CIPHERTEXT_BYTES,
  PostingPolicy,
  SubmissionRoute,
  XWING_CIPHERTEXT_BYTES,
  XWING_PUBKEY_BYTES,
} from './board.mjs';
import { findOwnedHandle } from './onboarding.mjs';
import { isModeratedAuthor, isObjectHiddenByModeration } from './unread.mjs';

const HEX_32B_RE = /^[0-9a-f]{64}$/u;
const HEX_64B_RE = /^[0-9a-f]{128}$/u;
const DECIMAL_RE = /^(?:0|[1-9]\d*)$/u;
const BAD_SINGLELINE_RE = /[\x00-\x1f\x7f]/u;
const BAD_MULTILINE_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/u;

export const MAX_JOB_TITLE_LEN = 140;
export const MAX_JOB_BODY_LEN = 4000;
export const MAX_JOB_REPLY_LEN = 4000;

export const JobCardKind = Object.freeze({
  Role: 'role',
  Talent: 'talent',
});

export const JobStatus = Object.freeze({
  Open: 'open',
  Filled: 'filled',
  Paused: 'paused',
});

export const ExperienceBand = Object.freeze({
  Entry: 'entry',
  Mid: 'mid',
  Senior: 'senior',
  Executive: 'executive',
});

export const WorkType = Object.freeze({
  FullTime: 'full_time',
  Contract: 'contract',
  Cycle: 'cycle',
  Advisory: 'advisory',
});

export const Availability = Object.freeze({
  Active: 'active',
  Open: 'open',
  Advisory: 'advisory',
});

export const JobVisibility = Object.freeze({
  ActiveOnly: 'active_only',
  IncludeClosed: 'include_closed',
});

export const JobsOp = Object.freeze({
  CreateListing: 'create_listing',
  EditListing: 'edit_listing',
  DeleteListing: 'delete_listing',
});

export const JobsRejectReason = Object.freeze({
  MalformedEnvelope: 'malformed_envelope',
  DecryptFailed: 'decrypt_failed',
  InvalidPayload: 'invalid_payload',
  UnknownAuthorClaim: 'unknown_author_claim',
  AuthorModerated: 'author_moderated',
  AnonymousDisallowed: 'anonymous_disallowed',
  AnonymousRouteRequired: 'anonymous_route_required',
  InvalidAuthorSig: 'invalid_author_sig',
});

export const JOB_TRACKS = Object.freeze([
  'Policy',
  'Legal',
  'Comms',
  'Data & Tech',
  'Operations',
  'Fundraising',
  'Organizing',
  'Leadership',
]);

function defaultRandomBytes(len) {
  const out = new Uint8Array(len);
  globalThis.crypto.getRandomValues(out);
  return out;
}

function boundedText(raw, label, min, max, { allowMultiline = false } = {}) {
  if (typeof raw !== 'string') throw new Error(`Invalid ${label}`);
  const cleaned = raw.replace(/\r\n?/gu, '\n').trim();
  if (cleaned.length < min || cleaned.length > max) {
    throw new Error(`${label} must be ${min}–${max} characters`);
  }
  const bad = allowMultiline ? BAD_MULTILINE_RE : BAD_SINGLELINE_RE;
  if (bad.test(cleaned)) {
    throw new Error(`${label} contains disallowed control characters`);
  }
  return cleaned;
}

export function parseSkills(raw) {
  const parts = Array.isArray(raw)
    ? raw
    : typeof raw === 'string'
      ? raw.split(',')
      : null;
  if (parts === null) throw new Error('Enter 1 to 12 skills');
  const seen = new Set();
  for (const item of parts) {
    if (typeof item !== 'string') continue;
    const normalized = item.trim().replace(/\s+/gu, ' ').toLowerCase();
    if (!normalized) continue;
    if (normalized.length > 32 || BAD_SINGLELINE_RE.test(normalized)) {
      throw new Error('Each skill must be 1 to 32 characters');
    }
    seen.add(normalized);
  }
  const skills = [...seen];
  if (skills.length < 1 || skills.length > 12) {
    throw new Error('Enter 1 to 12 skills');
  }
  return skills;
}

const JOB_KEYS = Object.freeze([
  'v', 'kind', 'track', 'experience', 'work_type', 'location', 'skills', 'status', 'compensation', 'availability',
]);

export function parseJobPayload(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Invalid job payload');
  }
  for (const key of Object.keys(raw)) {
    if (!JOB_KEYS.includes(key)) throw new Error(`Unknown job field: ${key}`);
  }
  const version = raw.v ?? 1;
  if (version !== 1) throw new Error('Unsupported job payload version');

  const kind = raw.kind;
  if (kind !== JobCardKind.Role && kind !== JobCardKind.Talent) {
    throw new Error('Invalid job card kind');
  }
  const track = raw.track;
  if (!JOB_TRACKS.includes(track)) throw new Error('Select a valid track');

  const experience = raw.experience;
  if (!Object.values(ExperienceBand).includes(experience)) {
    throw new Error('Select a valid experience level');
  }

  const work_type = raw.work_type;
  if (!Object.values(WorkType).includes(work_type)) {
    throw new Error('Select a valid work type');
  }

  const location = boundedText(raw.location, 'Location', 1, 80);
  const skills = parseSkills(raw.skills);
  const status = raw.status ?? JobStatus.Open;

  if (kind === JobCardKind.Role) {
    if (status !== JobStatus.Open && status !== JobStatus.Filled) {
      throw new Error('Invalid role status');
    }
    const compRaw = raw.compensation;
    const compensation = compRaw === undefined || compRaw === ''
      ? undefined
      : boundedText(compRaw, 'Compensation', 1, 80);
    if (raw.availability !== undefined) {
      throw new Error('Roles cannot specify candidate availability');
    }
    return {
      v: 1,
      kind,
      track,
      experience,
      work_type,
      location,
      skills,
      status,
      ...(compensation === undefined ? {} : { compensation }),
    };
  }

  if (status !== JobStatus.Open && status !== JobStatus.Paused) {
    throw new Error('Invalid talent status');
  }
  const availability = raw.availability;
  if (!Object.values(Availability).includes(availability)) {
    throw new Error('Select candidate availability');
  }
  if (raw.compensation !== undefined && raw.compensation !== '') {
    throw new Error('Talent cards cannot set compensation');
  }
  return {
    v: 1,
    kind,
    track,
    experience,
    work_type,
    location,
    skills,
    status,
    availability,
  };
}

export function isJobActive(job) {
  return Boolean(job && job.status === JobStatus.Open);
}

export function experienceLabel(band) {
  switch (band) {
    case ExperienceBand.Entry: return '0–2 yrs';
    case ExperienceBand.Mid: return '3–5 yrs';
    case ExperienceBand.Senior: return '5–10 yrs';
    case ExperienceBand.Executive: return '10+ yrs';
    default: throw new Error(`Unknown ExperienceBand: ${String(band)}`);
  }
}

export function workTypeLabel(type) {
  switch (type) {
    case WorkType.FullTime: return 'Full-time';
    case WorkType.Contract: return 'Contract';
    case WorkType.Cycle: return 'Campaign cycle';
    case WorkType.Advisory: return 'Advisory';
    default: throw new Error(`Unknown WorkType: ${String(type)}`);
  }
}

export function availabilityLabel(availability) {
  switch (availability) {
    case Availability.Active: return 'Actively looking';
    case Availability.Open: return 'Open to right role';
    case Availability.Advisory: return 'Advisory / Part-time';
    default: throw new Error(`Unknown Availability: ${String(availability)}`);
  }
}

export function jobStatusLabel(job) {
  switch (job.status) {
    case JobStatus.Filled: return 'Filled';
    case JobStatus.Paused: return 'Paused';
    case JobStatus.Open:
      return job.kind === JobCardKind.Talent ? availabilityLabel(job.availability) : 'Open role';
    default:
      throw new Error(`Unknown JobStatus: ${String(job.status)}`);
  }
}

const NAME_PREFIX = 'Name / Role: ';
const CONTACT_PREFIX = 'Contact: ';
const RESUME_PREFIX = 'Background / Resume: ';

export function formatRevealPacket({ name = '', contact = '', resume = '' } = {}) {
  const cleanContact = String(contact ?? '').trim();
  if (!cleanContact) throw new Error('Enter contact details to share');
  const cleanName = String(name ?? '').trim().replace(/[\r\n]+/gu, ' ');
  const cleanResume = String(resume ?? '').trim();
  if (!cleanName && !cleanResume) return cleanContact;

  const lines = [];
  if (cleanName) lines.push(NAME_PREFIX + cleanName);
  lines.push(CONTACT_PREFIX + cleanContact);
  if (cleanResume) lines.push(RESUME_PREFIX + cleanResume);
  return lines.join('\n');
}

export function parseRevealPacket(rawText) {
  const text = String(rawText ?? '').trim();
  if (!text) return { name: '', contact: '', resume: '', structured: false };
  const lines = text.split(/\r?\n/u);
  let name = '';
  let contact = '';
  const resumeLines = [];
  let inResume = false;
  let structured = false;

  for (const line of lines) {
    if (line.startsWith(NAME_PREFIX)) {
      inResume = false;
      structured = true;
      name = line.slice(NAME_PREFIX.length).trim();
    } else if (line.startsWith(CONTACT_PREFIX)) {
      inResume = false;
      structured = true;
      contact = line.slice(CONTACT_PREFIX.length).trim();
    } else if (line.startsWith(RESUME_PREFIX)) {
      structured = true;
      inResume = true;
      resumeLines.push(line.slice(RESUME_PREFIX.length).trim());
    } else if (inResume) {
      resumeLines.push(line);
    } else if (structured) {
      contact = contact ? `${contact}\n${line}` : line;
    }
  }
  if (!structured || !contact) {
    return { name: '', contact: text, resume: '', structured: false };
  }
  return {
    name,
    contact,
    resume: resumeLines.join('\n').trim(),
    structured: true,
  };
}

function normalizeJobOpFields(op, rawFields) {
  if (!rawFields || typeof rawFields !== 'object' || Array.isArray(rawFields)) {
    throw new Error('Job listing fields must be an object');
  }
  switch (op) {
    case JobsOp.CreateListing: {
      const title = boundedText(rawFields.title, 'Title', 1, MAX_JOB_TITLE_LEN);
      const body = boundedText(rawFields.body, 'Summary', 1, MAX_JOB_BODY_LEN, { allowMultiline: true });
      const job = parseJobPayload(rawFields.job);
      const attribution = rawFields.attribution === 'anonymous' ? 'anonymous' : 'handle';
      return { attribution, body, job, title };
    }
    case JobsOp.EditListing: {
      const targetObjectId = typeof rawFields.targetObjectId === 'string' ? rawFields.targetObjectId.toLowerCase() : '';
      if (!HEX_32B_RE.test(targetObjectId)) {
        throw new Error('Edit targetObjectId must be 32-byte hex');
      }
      const title = boundedText(rawFields.title, 'Title', 1, MAX_JOB_TITLE_LEN);
      const body = boundedText(rawFields.body, 'Summary', 1, MAX_JOB_BODY_LEN, { allowMultiline: true });
      const job = parseJobPayload(rawFields.job);
      return { body, job, targetObjectId, title };
    }
    case JobsOp.DeleteListing: {
      const targetObjectId = typeof rawFields.targetObjectId === 'string' ? rawFields.targetObjectId.toLowerCase() : '';
      if (!HEX_32B_RE.test(targetObjectId)) {
        throw new Error('Delete targetObjectId must be 32-byte hex');
      }
      return { targetObjectId };
    }
    default:
      throw new Error(`Unsupported jobs op: ${String(op)}`);
  }
}

function jobAad({ deploymentId, epoch, objectId }) {
  return canonical([
    'proxeny-jobs-aead-v2',
    deploymentId,
    String(BigInt(epoch)),
    objectId.toLowerCase(),
  ]);
}

function jobAuthorSigPreimage({ deploymentId, epoch, objectId, authorClaimSeq, op, fields }) {
  return canonical([
    'proxeny-jobs-sig-v2',
    deploymentId,
    String(BigInt(epoch)),
    objectId.toLowerCase(),
    String(authorClaimSeq),
    op,
    fields,
  ]);
}

function jobAnonSigPreimage({ deploymentId, epoch, objectId, anonEditPkHex, anonKemPubB64, op, fields }) {
  return canonical([
    'proxeny-jobs-anon-sig-v2',
    deploymentId,
    String(BigInt(epoch)),
    objectId.toLowerCase(),
    anonEditPkHex.toLowerCase(),
    anonKemPubB64 ?? '',
    op,
    fields,
  ]);
}

/**
 * Signs and AES-256-GCM encrypts a Roles/Talent listing operation under `K_board`
 * with domain-separated AAD (`proxeny-jobs-aead-v2`).
 * Supports primary persona signing OR unlinkable ephemeral anonymous signing (`anonEditSeed` + `anonKemPub`).
 */
export async function sealJobListing({
  boardKey,
  deploymentId,
  epoch,
  objectId,
  op,
  fields,
  authorClaimSeq = null,
  personaSeed = null,
  anonEditSeed = null,
  anonKemPub = null,
  nonce = null,
  subtle = globalThis.crypto?.subtle,
  randomBytesFn = defaultRandomBytes,
}) {
  if (!subtle) throw new Error('WebCrypto AES-GCM is unavailable');
  if (typeof objectId !== 'string' || !HEX_32B_RE.test(objectId.toLowerCase())) {
    throw new Error('objectId must be 32-byte lowercase hex');
  }
  const normalizedId = objectId.toLowerCase();
  const normalizedFields = normalizeJobOpFields(op, fields);
  let envelope;

  if (anonEditSeed != null) {
    if (!(anonEditSeed instanceof Uint8Array) || anonEditSeed.length !== 32) {
      throw new Error('Expected 32-byte anonEditSeed');
    }
    let anonKemPubB64 = null;
    if (op === JobsOp.CreateListing) {
      if (!(anonKemPub instanceof Uint8Array) || anonKemPub.length !== XWING_PUBKEY_BYTES) {
        throw new Error('Anonymous CreateListing requires 1216-byte ephemeral X-Wing anonKemPub');
      }
      anonKemPubB64 = encodeBase64(anonKemPub);
    }
    const anonEditPkHex = bytesToHex(ed25519.getPublicKey(anonEditSeed)).toLowerCase();
    const sigPreimage = jobAnonSigPreimage({
      deploymentId,
      epoch,
      objectId: normalizedId,
      anonEditPkHex,
      anonKemPubB64,
      op,
      fields: normalizedFields,
    });
    const sig = ed25519.sign(sigPreimage, anonEditSeed);
    // Ephemeral anonymous listing omits authorClaimSeq and primary persona_pk.
    envelope = {
      v: 2,
      authorMode: 'anon_ephemeral',
      op,
      fields: normalizedFields,
      anonEditPk: anonEditPkHex,
      ...(anonKemPubB64 ? { anonKemPub: anonKemPubB64 } : {}),
      anonSig: bytesToHex(sig),
    };
  } else {
    const claimSeqStr = String(authorClaimSeq);
    if (!DECIMAL_RE.test(claimSeqStr)) {
      throw new Error('authorClaimSeq must be a canonical decimal string');
    }
    if (!(personaSeed instanceof Uint8Array) || personaSeed.length !== 32) {
      throw new Error('Expected 32-byte personaSeed');
    }
    const sigPreimage = jobAuthorSigPreimage({
      deploymentId,
      epoch,
      objectId: normalizedId,
      authorClaimSeq: claimSeqStr,
      op,
      fields: normalizedFields,
    });
    const sig = ed25519.sign(sigPreimage, personaSeed);

    envelope = {
      v: 1,
      op,
      fields: normalizedFields,
      authorClaimSeq: claimSeqStr,
      authorSig: bytesToHex(sig),
    };
  }

  const iv = nonce ?? randomBytesFn(12);
  if (!(iv instanceof Uint8Array) || iv.length !== 12) {
    throw new Error('Expected 12-byte AES-GCM nonce');
  }
  const contentKey = deriveBoardContentKey(boardKey, deploymentId, epoch);
  const aesKey = await subtle.importKey('raw', contentKey, 'AES-GCM', false, ['encrypt']);
  const aad = jobAad({ deploymentId, epoch, objectId: normalizedId });
  const ciphertext = new Uint8Array(await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    aesKey,
    utf8ToBytes(JSON.stringify(envelope)),
  ));
  const out = concatBytes(iv, ciphertext);
  if (out.length > MAX_CONTENT_CIPHERTEXT_BYTES) {
    throw new Error('Listing exceeds the maximum encrypted wire size (try shortening multi-byte text)');
  }
  return out;
}

/**
 * Decrypts and strictly verifies a Roles/Talent listing item from the `board` content feed.
 * Fails closed on AEAD mismatch, schema violation, unknown claim, or bad Ed25519 signature.
 */
export async function openAndVerifyJobListing({
  rawItem,
  boardKey,
  deploymentId,
  epoch,
  protocolState,
  hiddenObjects = null,
  resolvedHandles = null,
  authorModerationPolicy = AuthorModerationPolicy.DropModerated,
  postingPolicy = PostingPolicy.HandleRequired,
  subtle = globalThis.crypto?.subtle,
}) {
  if (!rawItem || typeof rawItem !== 'object') {
    return { ok: false, reason: JobsRejectReason.MalformedEnvelope };
  }
  const objectId = typeof rawItem.object_id === 'string' ? rawItem.object_id.toLowerCase() : '';
  const createdAt = Number(rawItem.created_at ?? 0);
  if (!HEX_32B_RE.test(objectId)) {
    return { ok: false, reason: JobsRejectReason.MalformedEnvelope };
  }
  if (typeof rawItem.ciphertext !== 'string' || rawItem.ciphertext.length < 56 || rawItem.ciphertext.length % 2 !== 0) {
    return { ok: false, reason: JobsRejectReason.MalformedEnvelope };
  }

  let cipherBytes;
  try {
    cipherBytes = hexToBytes(rawItem.ciphertext);
  } catch {
    return { ok: false, reason: JobsRejectReason.MalformedEnvelope };
  }
  if (cipherBytes.length < 28) {
    return { ok: false, reason: JobsRejectReason.MalformedEnvelope };
  }

  let envelope;
  try {
    const iv = cipherBytes.slice(0, 12);
    const ct = cipherBytes.slice(12);
    const contentKey = deriveBoardContentKey(boardKey, deploymentId, epoch);
    const aesKey = await subtle.importKey('raw', contentKey, 'AES-GCM', false, ['decrypt']);
    const aad = jobAad({ deploymentId, epoch, objectId });
    const pt = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, aesKey, ct));
    envelope = JSON.parse(new TextDecoder().decode(pt));
  } catch {
    return { ok: false, reason: JobsRejectReason.DecryptFailed };
  }

  if (!envelope || typeof envelope !== 'object' || typeof envelope.op !== 'string') {
    return { ok: false, reason: JobsRejectReason.InvalidPayload };
  }

  let fields;
  try {
    fields = normalizeJobOpFields(envelope.op, envelope.fields);
  } catch {
    return { ok: false, reason: JobsRejectReason.InvalidPayload };
  }

  const ep = BigInt(epoch);

  // Ephemeral anonymous listing (v2): zero authorClaimSeq, zero primary persona_pk.
  // Fail closed unless the Coordinator tagged the row as arriving on the budgeted /anonymous route.
  if (envelope.v === 2 && envelope.authorMode === 'anon_ephemeral') {
    if (postingPolicy === PostingPolicy.HandleRequired) {
      return { ok: false, reason: JobsRejectReason.AnonymousDisallowed };
    }
    // Coordinator-asserted route guard: reject anon_ephemeral rows tagged with a non-anonymous
    // route while keeping unlabeled pre-upgrade NULL rows readable.
    if (rawItem.submission_route != null && rawItem.submission_route !== SubmissionRoute.Anonymous) {
      return { ok: false, reason: JobsRejectReason.AnonymousRouteRequired };
    }
    const anonEditPkHex = typeof envelope.anonEditPk === 'string' ? envelope.anonEditPk.toLowerCase() : '';
    const anonSigHex = typeof envelope.anonSig === 'string' ? envelope.anonSig.toLowerCase() : '';
    if (!HEX_32B_RE.test(anonEditPkHex) || !HEX_64B_RE.test(anonSigHex)) {
      return { ok: false, reason: JobsRejectReason.InvalidPayload };
    }
    let anonKemPubB64 = null;
    if (envelope.op === JobsOp.CreateListing) {
      if (typeof envelope.anonKemPub !== 'string') {
        return { ok: false, reason: JobsRejectReason.InvalidPayload };
      }
      let kemBytes;
      try {
        kemBytes = decodeBase64(envelope.anonKemPub);
      } catch {
        return { ok: false, reason: JobsRejectReason.InvalidPayload };
      }
      if (!(kemBytes instanceof Uint8Array) || kemBytes.length !== XWING_PUBKEY_BYTES) {
        return { ok: false, reason: JobsRejectReason.InvalidPayload };
      }
      anonKemPubB64 = envelope.anonKemPub;
    } else if (envelope.anonKemPub !== undefined) {
      return { ok: false, reason: JobsRejectReason.InvalidPayload };
    }
    const sigPreimage = jobAnonSigPreimage({
      deploymentId,
      epoch: ep,
      objectId,
      anonEditPkHex,
      anonKemPubB64,
      op: envelope.op,
      fields,
    });
    let anonSigOk = false;
    try {
      anonSigOk = verifyEd25519StrictBytes(hexToBytes(anonEditPkHex), sigPreimage, hexToBytes(anonSigHex));
    } catch {
      anonSigOk = false;
    }
    if (!anonSigOk) {
      return { ok: false, reason: JobsRejectReason.InvalidAuthorSig };
    }
    const modHidden = isObjectHiddenByModeration({
      protocolState,
      hiddenObjects,
      epoch,
      objectKind: 'Post',
      objectId,
    });
    return {
      ok: true,
      item: {
        objectId,
        epoch: String(ep),
        createdAt,
        modHidden,
        op: envelope.op,
        fields,
        attribution: 'anonymous',
        authorClaimSeq: null,
        authorPkHex: null,
        authorHandle: null,
        anonEditPkHex,
        anonKemPub: anonKemPubB64,
      },
    };
  }

  if (
    envelope.v !== 1
    || typeof envelope.authorClaimSeq !== 'string'
    || !DECIMAL_RE.test(envelope.authorClaimSeq)
    || typeof envelope.authorSig !== 'string'
    || !HEX_64B_RE.test(envelope.authorSig)
  ) {
    return { ok: false, reason: JobsRejectReason.InvalidPayload };
  }

  const claim = protocolState?.claims instanceof Map
    ? protocolState.claims.get(BigInt(envelope.authorClaimSeq))
    : null;
  if (!claim || BigInt(claim.epoch) !== ep || Number(claim.slot) !== PersonaSlot.Primary || typeof claim.pk !== 'string') {
    return { ok: false, reason: JobsRejectReason.UnknownAuthorClaim };
  }

  const authorPkHex = claim.pk.toLowerCase();
  if (
    authorModerationPolicy !== AuthorModerationPolicy.IncludeForStewardAudit
    && isModeratedAuthor({ protocolState, personaPkHex: authorPkHex })
  ) {
    return { ok: false, reason: JobsRejectReason.AuthorModerated };
  }
  const sigPreimage = jobAuthorSigPreimage({
    deploymentId,
    epoch: ep,
    objectId,
    authorClaimSeq: envelope.authorClaimSeq,
    op: envelope.op,
    fields,
  });
  let sigOk = false;
  try {
    sigOk = verifyEd25519StrictBytes(hexToBytes(authorPkHex), sigPreimage, hexToBytes(envelope.authorSig));
  } catch {
    sigOk = false;
  }
  if (!sigOk) {
    return { ok: false, reason: JobsRejectReason.InvalidAuthorSig };
  }

  const owned = findOwnedHandle({ resolvedHandles, personaPkHex: authorPkHex });
  const attribution = fields.attribution ?? 'handle';
  if (attribution === 'anonymous' && postingPolicy === PostingPolicy.HandleRequired) {
    return { ok: false, reason: JobsRejectReason.AnonymousDisallowed };
  }
  const modHidden = isObjectHiddenByModeration({
    protocolState,
    hiddenObjects,
    epoch,
    objectKind: 'Post',
    objectId,
  });
  return {
    ok: true,
    item: {
      objectId,
      epoch: String(ep),
      createdAt,
      modHidden,
      op: envelope.op,
      fields,
      attribution,
      authorClaimSeq: envelope.authorClaimSeq,
      authorPkHex,
      authorHandle: owned?.handle ?? null,
      anonEditPkHex: null,
      anonKemPub: null,
    },
  };
}

/**
 * Pure projection of Roles/Talent listings from verified create/edit/delete operations.
 * Enforces author-only edit/delete authorization, moderator HideObject visibility, and local mute.
 */
export function projectJobListings({ items = [], mutedPks = new Set() } = {}) {
  const muted = mutedPks instanceof Set ? mutedPks : new Set(mutedPks ?? []);
  const jobOpRank = op => {
    if (op === JobsOp.CreateListing) return 0;
    if (op === JobsOp.EditListing) return 1;
    return 2;
  };
  // Coordinator timestamps are quantized to 60s buckets, so Creates must precede Edits and Deletes.
  const sorted = [...items].sort((a, b) => {
    const rankDiff = jobOpRank(a.op) - jobOpRank(b.op);
    if (rankDiff !== 0) return rankDiff;
    const epA = BigInt(a.epoch ?? 0);
    const epB = BigInt(b.epoch ?? 0);
    if (epA !== epB) return epA < epB ? -1 : 1;
    if ((a.createdAt ?? 0) !== (b.createdAt ?? 0)) return (a.createdAt ?? 0) - (b.createdAt ?? 0);
    return String(a.objectId ?? '').localeCompare(String(b.objectId ?? ''));
  });

  const byId = new Map();
  for (const item of sorted) {
    if (item.op === JobsOp.CreateListing) {
      if (byId.has(item.objectId)) continue;
      byId.set(item.objectId, {
        objectId: item.objectId,
        epoch: item.epoch,
        createdAt: item.createdAt,
        updatedAt: item.createdAt,
        edited: false,
        deleted: false,
        modHidden: Boolean(item.modHidden),
        muted: item.authorPkHex ? muted.has(item.authorPkHex) : false,
        title: item.fields.title,
        body: item.fields.body,
        job: item.fields.job,
        attribution: (item.attribution === 'anonymous' || item.fields.attribution === 'anonymous') ? 'anonymous' : 'handle',
        authorClaimSeq: item.authorClaimSeq ?? null,
        authorPkHex: item.authorPkHex ?? null,
        authorHandle: item.authorHandle ?? null,
        anonEditPkHex: item.anonEditPkHex ?? null,
        anonKemPub: item.anonKemPub ?? null,
      });
    } else if (item.op === JobsOp.EditListing) {
      const target = byId.get(item.fields.targetObjectId);
      if (!target || target.deleted) continue;
      if (target.anonEditPkHex) {
        if (!item.anonEditPkHex || item.anonEditPkHex !== target.anonEditPkHex) continue;
      } else if (!item.authorPkHex || target.authorPkHex !== item.authorPkHex) {
        continue;
      }
      if (item.fields.job.kind !== target.job.kind) continue;
      target.title = item.fields.title;
      target.body = item.fields.body;
      target.job = item.fields.job;
      target.updatedAt = item.createdAt;
      target.edited = true;
    } else if (item.op === JobsOp.DeleteListing) {
      const target = byId.get(item.fields.targetObjectId);
      if (!target) continue;
      if (target.anonEditPkHex) {
        if (!item.anonEditPkHex || item.anonEditPkHex !== target.anonEditPkHex) continue;
      } else if (!item.authorPkHex || target.authorPkHex !== item.authorPkHex) {
        continue;
      }
      target.deleted = true;
    }
  }

  return [...byId.values()]
    .filter(listing => !listing.deleted && !listing.muted)
    .sort((a, b) => (b.createdAt - a.createdAt) || b.objectId.localeCompare(a.objectId));
}

export function filterJobCards(listings, {
  kind,
  track = '',
  experience = '',
  workType = '',
  query = '',
  visibility = JobVisibility.ActiveOnly,
} = {}) {
  const tokens = String(query ?? '').trim().toLowerCase().split(/\s+/u).filter(Boolean);
  return (listings ?? []).filter(listing => {
    const job = listing?.job;
    if (!job || job.kind !== kind) return false;
    if (listing.modHidden) {
      // Do not leak hidden listing metadata or body text via filter/search probing.
      return !track && !experience && !workType && tokens.length === 0;
    }
    if (visibility === JobVisibility.ActiveOnly && !isJobActive(job)) return false;
    if (track && job.track !== track) return false;
    if (experience && job.experience !== experience) return false;
    if (workType && job.work_type !== workType) return false;
    if (!tokens.length) return true;
    const haystack = [
      listing.title,
      listing.body,
      job.track,
      job.location,
      job.compensation ?? '',
      ...job.skills,
      listing.attribution !== 'anonymous' && listing.authorHandle ? '@' + listing.authorHandle : '',
    ].join(' ').toLowerCase();
    return tokens.every(token => haystack.includes(token));
  });
}

function jobReplyAad({ deploymentId, epoch, objectId, listingObjectId }) {
  return canonical([
    'proxeny-jobs-reply-v2',
    deploymentId,
    String(BigInt(epoch)),
    objectId.toLowerCase(),
    listingObjectId.toLowerCase(),
  ]);
}

function jobReplySigPreimage({ deploymentId, epoch, objectId, listingObjectId, senderClaimSeq, body, reveal, attribution }) {
  return canonical([
    'proxeny-jobs-reply-sig-v2',
    deploymentId,
    String(BigInt(epoch)),
    objectId.toLowerCase(),
    listingObjectId.toLowerCase(),
    String(senderClaimSeq),
    body,
    reveal,
    attribution,
  ]);
}

function jobReplyAnonSigPreimage({ deploymentId, epoch, objectId, listingObjectId, anonSenderPkHex, body, reveal }) {
  return canonical([
    'proxeny-jobs-reply-anon-sig-v2',
    deploymentId,
    String(BigInt(epoch)),
    objectId.toLowerCase(),
    listingObjectId.toLowerCase(),
    anonSenderPkHex.toLowerCase(),
    body,
    reveal,
  ]);
}

function deriveJobReplyBoardKey(boardKey, deploymentId, epoch) {
  if (!(boardKey instanceof Uint8Array) || boardKey.length !== 32) {
    throw new Error('Expected 32-byte boardKey for job reply outer layer');
  }
  return deriveHkdf(boardKey, ['proxeny-jobs-reply-board-v2', deploymentId, String(BigInt(epoch))], 32);
}

function jobReplyOuterAad({ deploymentId, epoch, objectId, listingObjectId }) {
  return canonical([
    'proxeny-jobs-reply-outer-v2',
    deploymentId,
    String(BigInt(epoch)),
    objectId.toLowerCase(),
    listingObjectId.toLowerCase(),
  ]);
}

/**
 * Encrypts an X-Wing private reply (with optional structured contact/resume reveal packet)
 * directly to a Roles/Talent listing author's KEM key (`kemPubE` or ephemeral `anonKemPub`),
 * wrapped in an outer `boardKey` AES-GCM layer so an operator-blind Coordinator cannot
 * fabricate anonymous replies.
 */
export async function sealJobReply({
  boardKey,
  recipientKemPub,
  deploymentId,
  epoch,
  objectId,
  listingObjectId,
  body,
  reveal = '',
  attribution = 'handle',
  senderClaimSeq = null,
  personaSeed = null,
  anonSenderSeed = null,
  nonce = null,
  subtle = globalThis.crypto?.subtle,
  randomBytesFn = defaultRandomBytes,
}) {
  if (!subtle) throw new Error('WebCrypto AES-GCM is unavailable');
  const outerKeyBytes = deriveJobReplyBoardKey(boardKey, deploymentId, epoch);
  if (!(recipientKemPub instanceof Uint8Array) || recipientKemPub.length !== XWING_PUBKEY_BYTES) {
    throw new Error('Expected 1216-byte X-Wing recipient public key');
  }
  const normId = typeof objectId === 'string' ? objectId.toLowerCase() : '';
  const normListing = typeof listingObjectId === 'string' ? listingObjectId.toLowerCase() : '';
  if (!HEX_32B_RE.test(normId) || !HEX_32B_RE.test(normListing)) {
    throw new Error('Job reply objectId and listingObjectId must be 32-byte hex');
  }
  const cleanBody = boundedText(body, 'Reply message', 1, MAX_JOB_REPLY_LEN, { allowMultiline: true });
  const cleanReveal = reveal ? boundedText(reveal, 'Contact details', 1, 2000, { allowMultiline: true }) : '';

  let payload;
  if (anonSenderSeed != null) {
    if (!(anonSenderSeed instanceof Uint8Array) || anonSenderSeed.length !== 32) {
      throw new Error('Expected 32-byte anonSenderSeed');
    }
    const anonSenderPkHex = bytesToHex(ed25519.getPublicKey(anonSenderSeed)).toLowerCase();
    const sigPreimage = jobReplyAnonSigPreimage({
      deploymentId,
      epoch,
      objectId: normId,
      listingObjectId: normListing,
      anonSenderPkHex,
      body: cleanBody,
      reveal: cleanReveal,
    });
    const anonSig = bytesToHex(ed25519.sign(sigPreimage, anonSenderSeed));
    // Ephemeral anonymous job reply omits senderClaimSeq and primary persona_pk.
    payload = {
      v: 2,
      senderMode: 'anon_ephemeral',
      body: cleanBody,
      reveal: cleanReveal,
      anonSenderPk: anonSenderPkHex,
      anonSig,
    };
  } else {
    const normAttr = attribution === 'anonymous' ? 'anonymous' : 'handle';
    const claimSeqStr = String(senderClaimSeq);
    if (!DECIMAL_RE.test(claimSeqStr)) {
      throw new Error('senderClaimSeq must be a canonical decimal string');
    }
    if (!(personaSeed instanceof Uint8Array) || personaSeed.length !== 32) {
      throw new Error('Expected 32-byte personaSeed');
    }
    const sigPreimage = jobReplySigPreimage({
      deploymentId,
      epoch,
      objectId: normId,
      listingObjectId: normListing,
      senderClaimSeq: claimSeqStr,
      body: cleanBody,
      reveal: cleanReveal,
      attribution: normAttr,
    });
    const senderSig = bytesToHex(ed25519.sign(sigPreimage, personaSeed));
    payload = {
      v: 1,
      body: cleanBody,
      reveal: cleanReveal,
      attribution: normAttr,
      senderClaimSeq: claimSeqStr,
      senderSig,
    };
  }
  const { cipherText: xwingCt, sharedSecret } = xwing.encapsulate(recipientKemPub);
  const replyKey = deriveHkdf(sharedSecret, ['proxeny-jobs-reply-aead-v2', deploymentId, String(BigInt(epoch)), normListing], 32);
  const aesKey = await subtle.importKey('raw', replyKey, 'AES-GCM', false, ['encrypt']);
  const iv = nonce ?? randomBytesFn(12);
  if (!(iv instanceof Uint8Array) || iv.length !== 12) {
    throw new Error('Expected 12-byte AES-GCM nonce');
  }
  const aad = jobReplyAad({ deploymentId, epoch, objectId: normId, listingObjectId: normListing });
  const ct = new Uint8Array(await subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    aesKey,
    utf8ToBytes(JSON.stringify(payload)),
  ));
  const innerBytes = concatBytes(xwingCt, iv, ct);
  const outerIv = randomBytesFn(12);
  const outerKey = await subtle.importKey('raw', outerKeyBytes, 'AES-GCM', false, ['encrypt']);
  const outerCt = new Uint8Array(await subtle.encrypt(
    { name: 'AES-GCM', iv: outerIv, additionalData: jobReplyOuterAad({ deploymentId, epoch, objectId: normId, listingObjectId: normListing }) },
    outerKey,
    innerBytes,
  ));
  const out = concatBytes(outerIv, outerCt);
  if (out.length > MAX_CONTENT_CIPHERTEXT_BYTES) {
    throw new Error('Private reply exceeds the maximum encrypted wire size (try shortening multi-byte text)');
  }
  return out;
}

/**
 * Decapsulates and verifies an incoming Roles/Talent private reply for the listing author.
 * Requires the epoch `boardKey` outer AEAD layer (defeating Coordinator fabrication) and
 * enforces `postingPolicy` (defaulting fail-closed to `HandleRequired`).
 */
export async function openAndVerifyJobReply({
  rawItem,
  boardKey,
  recipientSecretKey,
  deploymentId,
  epoch,
  protocolState,
  resolvedHandles = null,
  postingPolicy = PostingPolicy.HandleRequired,
  subtle = globalThis.crypto?.subtle,
}) {
  if (!rawItem || typeof rawItem !== 'object' || !(boardKey instanceof Uint8Array) || boardKey.length !== 32) {
    return { ok: false, reason: JobsRejectReason.MalformedEnvelope };
  }
  const objectId = typeof rawItem.object_id === 'string' ? rawItem.object_id.toLowerCase() : '';
  const listingObjectId = typeof rawItem.target_hash === 'string' ? rawItem.target_hash.toLowerCase() : '';
  const createdAt = Number(rawItem.created_at ?? 0);
  if (!HEX_32B_RE.test(objectId) || !HEX_32B_RE.test(listingObjectId)) {
    return { ok: false, reason: JobsRejectReason.MalformedEnvelope };
  }
  if (typeof rawItem.ciphertext !== 'string' || rawItem.ciphertext.length % 2 !== 0) {
    return { ok: false, reason: JobsRejectReason.MalformedEnvelope };
  }
  let rawBytes;
  try {
    rawBytes = hexToBytes(rawItem.ciphertext);
  } catch {
    return { ok: false, reason: JobsRejectReason.MalformedEnvelope };
  }
  if (rawBytes.length < XWING_CIPHERTEXT_BYTES + 28) {
    return { ok: false, reason: JobsRejectReason.MalformedEnvelope };
  }

  let innerBytes = null;
  let hasOuterBoardLayer = false;
  if (rawBytes.length >= 28 + XWING_CIPHERTEXT_BYTES + 28) {
    try {
      const outerKeyBytes = deriveJobReplyBoardKey(boardKey, deploymentId, epoch);
      const outerKey = await subtle.importKey('raw', outerKeyBytes, 'AES-GCM', false, ['decrypt']);
      const unwrapped = new Uint8Array(await subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: rawBytes.slice(0, 12),
          additionalData: jobReplyOuterAad({ deploymentId, epoch, objectId, listingObjectId }),
        },
        outerKey,
        rawBytes.slice(12),
      ));
      if (unwrapped.length >= XWING_CIPHERTEXT_BYTES + 28) {
        innerBytes = unwrapped;
        hasOuterBoardLayer = true;
      }
    } catch {
      // Fall through to read-only legacy fallback (strictly limited to named Ed25519-verified replies).
    }
  }
  if (!innerBytes) {
    innerBytes = rawBytes;
  }

  let envelope;
  try {
    const xwingCt = innerBytes.slice(0, XWING_CIPHERTEXT_BYTES);
    const iv = innerBytes.slice(XWING_CIPHERTEXT_BYTES, XWING_CIPHERTEXT_BYTES + 12);
    const ct = innerBytes.slice(XWING_CIPHERTEXT_BYTES + 12);
    const sharedSecret = xwing.decapsulate(xwingCt, recipientSecretKey);
    const replyKey = deriveHkdf(sharedSecret, ['proxeny-jobs-reply-aead-v2', deploymentId, String(BigInt(epoch)), listingObjectId], 32);
    const aesKey = await subtle.importKey('raw', replyKey, 'AES-GCM', false, ['decrypt']);
    const aad = jobReplyAad({ deploymentId, epoch, objectId, listingObjectId });
    const pt = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, aesKey, ct));
    envelope = JSON.parse(new TextDecoder().decode(pt));
  } catch {
    return { ok: false, reason: JobsRejectReason.DecryptFailed };
  }

  if (
    !envelope
    || typeof envelope !== 'object'
    || typeof envelope.body !== 'string'
    || typeof envelope.reveal !== 'string'
  ) {
    return { ok: false, reason: JobsRejectReason.InvalidPayload };
  }
  let cleanBody;
  let cleanReveal;
  try {
    cleanBody = boundedText(envelope.body, 'Reply message', 1, MAX_JOB_REPLY_LEN, { allowMultiline: true });
    cleanReveal = envelope.reveal ? boundedText(envelope.reveal, 'Contact details', 1, 2000, { allowMultiline: true }) : '';
  } catch {
    return { ok: false, reason: JobsRejectReason.InvalidPayload };
  }

  const ep = BigInt(epoch);

  // Ephemeral anonymous job reply (v2): zero senderClaimSeq, zero primary persona_pk.
  // Strictly requires BOTH the outer boardKey AEAD layer (defeating Coordinator fabrication without
  // board_key) AND submission_route === 'anonymous' (enforcing the per-member slot budget).
  if (envelope.v === 2 && envelope.senderMode === 'anon_ephemeral') {
    if (!hasOuterBoardLayer) {
      return { ok: false, reason: JobsRejectReason.DecryptFailed };
    }
    if (postingPolicy === PostingPolicy.HandleRequired) {
      return { ok: false, reason: JobsRejectReason.AnonymousDisallowed };
    }
    // Coordinator-asserted route guard: reject anon_ephemeral rows tagged with a non-anonymous
    // route while keeping unlabeled pre-upgrade NULL rows readable.
    if (rawItem.submission_route != null && rawItem.submission_route !== SubmissionRoute.Anonymous) {
      return { ok: false, reason: JobsRejectReason.AnonymousRouteRequired };
    }
    const anonSenderPkHex = typeof envelope.anonSenderPk === 'string' ? envelope.anonSenderPk.toLowerCase() : '';
    const anonSigHex = typeof envelope.anonSig === 'string' ? envelope.anonSig.toLowerCase() : '';
    if (!HEX_32B_RE.test(anonSenderPkHex) || !HEX_64B_RE.test(anonSigHex)) {
      return { ok: false, reason: JobsRejectReason.InvalidPayload };
    }
    const sigPreimage = jobReplyAnonSigPreimage({
      deploymentId,
      epoch: ep,
      objectId,
      listingObjectId,
      anonSenderPkHex,
      body: cleanBody,
      reveal: cleanReveal,
    });
    let anonSigOk = false;
    try {
      anonSigOk = verifyEd25519StrictBytes(hexToBytes(anonSenderPkHex), sigPreimage, hexToBytes(anonSigHex));
    } catch {
      anonSigOk = false;
    }
    if (!anonSigOk) {
      return { ok: false, reason: JobsRejectReason.InvalidAuthorSig };
    }
    return {
      ok: true,
      reply: {
        objectId,
        listingObjectId,
        epoch: String(ep),
        createdAt,
        body: cleanBody,
        reveal: cleanReveal,
        parsedReveal: parseRevealPacket(cleanReveal),
        attribution: 'anonymous',
        senderClaimSeq: null,
        senderPkHex: null,
        senderHandle: null,
        anonSenderPkHex,
      },
    };
  }

  if (
    envelope.v !== 1
    || typeof envelope.senderClaimSeq !== 'string'
    || !DECIMAL_RE.test(envelope.senderClaimSeq)
    || typeof envelope.senderSig !== 'string'
    || !HEX_64B_RE.test(envelope.senderSig)
  ) {
    return { ok: false, reason: JobsRejectReason.InvalidPayload };
  }
  const attribution = envelope.attribution === 'anonymous' ? 'anonymous' : 'handle';
  if (attribution === 'anonymous' && postingPolicy === PostingPolicy.HandleRequired) {
    return { ok: false, reason: JobsRejectReason.AnonymousDisallowed };
  }
  const claim = protocolState?.claims instanceof Map
    ? protocolState.claims.get(BigInt(envelope.senderClaimSeq))
    : null;
  if (!claim || BigInt(claim.epoch) !== ep || Number(claim.slot) !== PersonaSlot.Primary || typeof claim.pk !== 'string') {
    return { ok: false, reason: JobsRejectReason.UnknownAuthorClaim };
  }

  const senderPkHex = claim.pk.toLowerCase();
  if (isModeratedAuthor({ protocolState, personaPkHex: senderPkHex })) {
    return { ok: false, reason: JobsRejectReason.AuthorModerated };
  }
  const sigPreimage = jobReplySigPreimage({
    deploymentId,
    epoch: ep,
    objectId,
    listingObjectId,
    senderClaimSeq: envelope.senderClaimSeq,
    body: cleanBody,
    reveal: cleanReveal,
    attribution,
  });
  let sigOk = false;
  try {
    sigOk = verifyEd25519StrictBytes(hexToBytes(senderPkHex), sigPreimage, hexToBytes(envelope.senderSig));
  } catch {
    sigOk = false;
  }
  if (!sigOk) {
    return { ok: false, reason: JobsRejectReason.InvalidAuthorSig };
  }

  const owned = findOwnedHandle({ resolvedHandles, personaPkHex: senderPkHex });
  return {
    ok: true,
    reply: {
      objectId,
      listingObjectId,
      epoch: String(ep),
      createdAt,
      body: cleanBody,
      reveal: cleanReveal,
      parsedReveal: parseRevealPacket(cleanReveal),
      attribution,
      senderClaimSeq: envelope.senderClaimSeq,
      senderPkHex,
      senderHandle: owned?.handle ?? null,
    },
  };
}
