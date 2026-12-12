import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js';
import { bytes, canonical, deployment, epoch, unsigned } from './types.mjs';
import { encodeBase64 } from './tlog.mjs';
import { wireDecimal, wireHex } from './wire.mjs';

export class V2HttpError extends Error {
  constructor(status, message, body, retryAfterSecs) {
    super(message);
    this.name = 'V2HttpError';
    this.status = status;
    this.body = body;
    if (retryAfterSecs !== undefined) this.retryAfterSecs = retryAfterSecs;
  }
}

function integer(value) {
  return typeof value === 'string' ? wireDecimal(value) : unsigned(value);
}

function hex(value, size) {
  return bytesToHex(typeof value === 'string' ? wireHex(value, size) : bytes(value, size));
}

function contentKind(kind) {
  if (!['board', 'comments', 'responses', 'mailbox', 'polls'].includes(kind)) throw new Error('Unknown content kind');
  return kind;
}

function anonymousContentKind(kind) {
  if (kind !== 'board' && kind !== 'responses') {
    throw new Error('Anonymous content not supported for this kind');
  }
  return kind;
}

function credentialHeaders(credential) {
  if (credential == null) return {};
  switch (credential.kind) {
    case 'read-token': return { 'X-Proxeny-Read-Token': hex(credential.token, 32) };
    case 'pow': return { 'X-Proxeny-PoW': JSON.stringify(credential.submission) };
    default: throw new Error('Unknown credential kind');
  }
}

async function httpError(response) {
  const raw = await response.text();
  let body;
  try { body = JSON.parse(raw); } catch { body = raw; }
  const retry = response.headers.get('Retry-After');
  const secs = response.status === 429 && retry !== null && /^\d+$/u.test(retry) ? Number(retry) : undefined;
  return new V2HttpError(response.status, body?.error ?? (raw || response.statusText), body, secs);
}

// Credentials are tagged as { kind: 'read-token', token } or { kind: 'pow', submission }.
// POST bodies accept wire objects or already-canonical JSON bytes for proof submissions.
export function createDirectTransport({ baseUrl, deploymentId, fetchImpl = globalThis.fetch }) {
  const base = new URL(baseUrl);
  const id = deployment(deploymentId);
  if (!['http:', 'https:'].includes(base.protocol) || base.username || base.password || base.search || base.hash) {
    throw new Error('Expected HTTP coordinator base URL');
  }
  const prefix = base.href.replace(/\/$/u, '') + '/v2/';
  const at = (e, path) => 'epochs/' + epoch(integer(e)) + '/' + path;

  async function request(path, method, body, headers, format) {
    const init = { method, headers: { 'X-Proxeny-Deployment': id, ...headers }, redirect: 'error', credentials: 'omit' };
    if (method === 'POST') {
      init.headers['Content-Type'] = 'application/json';
      init.body = body instanceof Uint8Array ? body : canonical(body);
    }
    const response = await fetchImpl(prefix + path, init);
    if (!response.ok) throw await httpError(response);
    switch (format) {
      case 'head': return { raw: await response.text(), controlSeq: wireDecimal(response.headers.get('X-Proxeny-Control-Seq')) };
      case 'text': return response.text();
      case 'bitmap': {
        const count = response.headers.get('X-Proxeny-Total-Pages');
        const totalPages = count === null ? null : Number(wireDecimal(count, 0xffffffffn));
        if (totalPages === 0) throw new Error('Empty wrap page range');
        return { bytes: new Uint8Array(await response.arrayBuffer()), totalPages };
      }
      case 'bytes': return new Uint8Array(await response.arrayBuffer());
      case 'json': return response.json();
      default: throw new Error('Unknown response format');
    }
  }

  const get = (path, format, credential) => request(path, 'GET', undefined, credentialHeaders(credential), format);
  const post = (path, body, credential, headers) => request(path, 'POST', body, { ...credentialHeaders(credential), ...headers }, 'json');
  const control = (path, sig, body = {}) => post(path, body, undefined, { 'X-Proxeny-Operator-Sig': hex(sig, 64) });
  return Object.freeze({
    health: () => get('health', 'json'),
    checkpoint: () => get('checkpoint', 'text'),
    checkpointHead: () => get('checkpoint/head', 'head'),
    checkpointAt: size => get('checkpoints/' + integer(size), 'text'),
    leafEvidence: seq => get('state-log/evidence/' + integer(seq), 'json'),
    bootstrap: () => get('bootstrap', 'json'),
    bootstrapJson: () => get('bootstrap.json', 'json'),
    tile(path) {
      if (!/^tile\/(?:data|\d+)\/(?:x\d{3}\/)*\d{3}(?:\.p\/[1-9]\d*)?$/u.test(path)) throw new Error('Invalid tile path');
      return get(path, 'bytes');
    },
    blob: (digest, credential) => get('blobs/' + hex(digest, 32), 'bytes', credential),
    powParams: e => get(at(e, 'pow-params'), 'json'),
    claimInvite: (e, body) => post(at(e, 'claim'), body),
    ackInvite: (e, body) => post(at(e, 'claim/ack'), body),
    directAdmit: (e, body) => post(at(e, 'direct-admit'), body),
    fetchDirectAdmit: (e, hash) => get(at(e, 'direct-admit/' + hex(hash, 32)), 'bytes'),
    uploadMigrationWraps: (e, body) => post(at(e, 'migration-wraps'), body),
    fetchMigrationWraps: (e, page, cred) => get(at(e, 'migration-wraps/' + integer(page)), 'bytes', cred),
    joinEpoch: (e, body, cred) => post(at(e, 'join'), body, cred),
    sealEpoch: (e, sig) => control(at(e, 'seal'), sig),
    claimPersona: (e, body, cred, { slot, key, signature }) => post(at(e, 'persona-claims'), body, cred, {
      'X-Proxeny-Persona-Slot': String(unsigned(slot, 1n)),
      'X-Proxeny-Persona-Key': hex(key, 32), 'X-Proxeny-Persona-Sig': hex(signature, 64),
    }),
    publishPersonaName: (e, body) => post(at(e, 'persona-names'), body),
    activateEpoch: (e, sig) => control(at(e, 'activate'), sig),
    uploadWraps: (e, body, cred, note) => post(at(e, 'wraps'), body, cred,
      note == null ? {} : { 'X-Proxeny-Checkpoint': encodeBase64(utf8ToBytes(note)) }),
    deleteWrap: (e, body, cred) => post(at(e, 'wraps/delete'), body, cred),
    fetchWrapPage: (e, page, cred) => get(at(e, 'wraps/' + integer(page)), 'bytes', cred),
    fetchWrapBitmap: (e, cred) => get(at(e, 'wrap-bitmap'), 'bitmap', cred),
    readContent: (e, kind, page, cred) => get(at(e, 'content/' + contentKind(kind) + '?page=' + integer(page)), 'bytes', cred),
    postContent: (kind, body, cred) => post('content/' + contentKind(kind), body, cred),
    postAnonymousContent: (kind, body, cred) => post('content/' + anonymousContentKind(kind) + '/anonymous', body, cred),
    votePoll: (body, cred) => post('content/polls/vote', body, cred),
    listIntros: (e, body, cred) => post(at(e, 'intros/list'), body, cred),
    depositIntro: (e, body, cred) => post(at(e, 'intros/deposit'), body, cred),
    acceptIntro: (e, body, cred) => post(at(e, 'intros/accept'), body, cred),
    ackIntro: (e, body, cred) => post(at(e, 'intros/ack'), body, cred),
    cancelIntro: (e, body, cred) => post(at(e, 'intros/cancel'), body, cred),
    cosign: body => post('state-log/cosign', body),
    freezeWitnessTransition: sig => control('state-log/freeze', sig, { reason: 'witness_transition' }),
    unfreezeWitnessTransition: sig => control('state-log/unfreeze', sig),
    reseed: (body, sig) => control('state-log/reseed', sig, body),
    gatewayConfig: (body, sig) => control('gateway-config', sig, body),
    submitGovernance: body => post('governance', body),
    submitModeration: body => post('moderation', body),
    submitModAccept: body => post('mod-accept', body),
    createInvite: body => post('invites', body),
  });
}
