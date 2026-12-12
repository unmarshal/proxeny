import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToNumberBE, numberToBytesBE } from '@noble/curves/utils.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { bytesToHex, concatBytes } from '@noble/hashes/utils.js';
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';
import { Group } from '@semaphore-protocol/group';
import { poseidon2 } from 'poseidon-lite';
import * as c from './crypto.mjs';
import { PowScope, PROOF_BUCKET_SECS, WRAP_BUCKET_SECS, solvePow } from './pow.mjs';
import { proveClaimGate, proveJoinGate, proveSemaphoreMember } from './prover.mjs';
import { V2ClientState } from './state.mjs';
import { StateOwnership, syncStateLog } from './sync.mjs';
import { decodeBase64, encodeBase64, parseSignedNote, verifyWitnessedCheckpoint } from './tlog.mjs';
import { AdmitKind, AuthorityGovKind, ModerationKind, PersonaSlot, bytes, unsigned } from './types.mjs';
import { signHybridValue, signOperatorControl, unpackPaddedBitmapBucket, unpackPaddedJsonPage,
  unpackWrapPageEnvelope, validateWrapRecord, wireDecimal, wireHex, wireFields } from './wire.mjs';

const random = size => crypto.getRandomValues(new Uint8Array(size));
const sign = (seed, value) => bytesToHex(ed25519.sign(c.canonical(value), bytes(seed, 32)));
const indexed = (admin, value) => ({ signer_index: String(unsigned(admin.index, 65535n)), signature: signHybridValue(admin, value, random(32)) });
const quorum = (admins, value) => ({ signatures: admins.map(admin => indexed(admin, value)) });
const signal = value => String(BigInt('0x' + c.hashValue(value)));

export async function bootstrapAndSync({ transport, genesis, anchor, pin, verifyingKeys, bootstrapSth, ...options }) {
  const bundle = await transport.bootstrap();
  const state = V2ClientState.fromGenesis(genesis, verifyingKeys);
  try {
    // serve-v2 adds the circuit digests when initializing an offline genesis.
    const expected = { ...genesis, verifying_key_digests: state.verifyingKeyDigests };
    if (c.hashValue(expected) !== c.hashValue(bundle.genesis)) throw new Error('Bootstrap differs from trusted genesis');
    return await syncStateLog({
      ...options,
      transport,
      anchor,
      pin,
      verifyingKeys,
      bootstrap: bundle,
      bootstrapSth: bootstrapSth === undefined ? bundle.signed_checkpoint : bootstrapSth,
      state,
      ownership: StateOwnership.DisposeSupersededState,
    });
  } catch (err) {
    state.free();
    throw err;
  }
}

async function aes(operation, secret, iv, additionalData, input) {
  const key = await crypto.subtle.importKey('raw', bytes(secret, 32), 'AES-GCM', false, [operation]);
  const params = { name: 'AES-GCM', iv: bytes(iv, 12), additionalData };
  return new Uint8Array(await crypto.subtle[operation](params, key, input));
}

async function wrapKey(publicKey, aad, boardKey) {
  const { cipherText, sharedSecret } = xwing.encapsulate(bytes(publicKey, 1216));
  const nonce = random(12);
  const wrapped = await aes('encrypt', sharedSecret, nonce, aad, bytes(boardKey, 32));
  return { xwing_ct: encodeBase64(cipherText), aead_nonce: bytesToHex(nonce), wrapped_board_key: bytesToHex(wrapped) };
}

async function unwrapKey(secretKey, aad, wrap) {
  const shared = xwing.decapsulate(bytes(decodeBase64(wrap.xwing_ct), 1120), secretKey);
  return aes('decrypt', shared, wireHex(wrap.aead_nonce, 12), aad, wireHex(wrap.wrapped_board_key, 48));
}

function checkBoardKey(state, epoch, key) {
  if (typeof state.verifyEpochBoardKey === 'function') {
    state.verifyEpochBoardKey(epoch, key);
    return key;
  }
  const record = state.epochRecord(epoch);
  if (c.epochKeyCommitE(state.deploymentId, epoch, key) !== record.epochKeyCommit) throw new Error('Wrong epoch key commitment');
  if (c.readTokenHash(c.deriveReadToken(key, state.deploymentId, epoch)) !== record.readTokenHash) throw new Error('Wrong read token commitment');
  return key;
}

export async function unwrapAdminEpochKey({ state, epoch, entropy }) {
  const keys = c.deriveAdminKemKeypair(entropy, state.deploymentId);
  const wrap = state.epochRecord(epoch).adminKeyWraps.findLast(w => w.publicKey === encodeBase64(keys.publicKey));
  if (!wrap) throw new Error('No epoch wrap for this admin');
  const aad = c.adminKeyWrapAad(state.deploymentId, epoch, wireDecimal(wrap.member_index), keys.publicKey);
  return checkBoardKey(state, epoch, await unwrapKey(keys.secretKey, aad, wrap));
}

function admissionCert(admin, deploymentId, epoch, validEpochs, kind, hash, directoryId) {
  const value = c.admissionCertPreimage(deploymentId, kind, wireHex(hash, 32), directoryId, epoch, validEpochs);
  return { admit_kind: String(kind), code_hash_or_zero: hash, directory_id_hash: String(directoryId), e_mint: String(epoch),
    valid_epochs: String(validEpochs), admin_pk: bytesToHex(ed25519.getPublicKey(admin.ed25519)), admin_sig: sign(admin.ed25519, value) };
}

export async function createInvite({ transport, deploymentId, epoch, admin, directoryId, boardKey, validEpochs = 2,
  code = bytesToHex(random(16)) }) {
  const codeHash = c.deriveInviteCodeHash(deploymentId, code);
  const key = c.deriveInviteWrapKey(deploymentId, epoch, code);
  const nonce = random(12);
  const aad = c.inviteWrapAad(deploymentId, epoch, wireHex(codeHash));
  const wrapped = concatBytes(nonce, await aes('encrypt', key, nonce, aad, bytes(boardKey, 32)));
  const cert = admissionCert(admin, deploymentId, epoch, validEpochs, AdmitKind.InviteClaim, codeHash, directoryId);
  const statement = ['proxeny-invite-v2', deploymentId, String(epoch), codeHash, String(validEpochs), c.digest(wrapped)];
  await transport.createInvite({ code_hash: codeHash, e_mint: String(epoch), valid_epochs: Number(unsigned(validEpochs, BigInt(Number.MAX_SAFE_INTEGER))),
    wrapped_board_key: bytesToHex(wrapped), signature: indexed(admin, statement) });
  return { code, codeHash, cert };
}

export async function createBearerInvite({ transport, deploymentId, epoch, admin, boardKey, validEpochs = 2,
  code = bytesToHex(random(16)), nonce = random(12) }) {
  const hash = c.deriveInviteCodeHash(deploymentId, code);
  const bearerSeed = c.deriveBearerClaimSeed(deploymentId, code);
  const bearerPkHex = bytesToHex(ed25519.getPublicKey(bearerSeed));
  const wrapped = await aes('encrypt', c.deriveInviteWrapKey(deploymentId, epoch, code), nonce,
    c.inviteWrapAad(deploymentId, epoch, wireHex(hash)), bytes(boardKey, 32));
  const payload = concatBytes(nonce, wrapped);
  const signature = indexed(admin, ['proxeny-invite-v2', deploymentId, String(epoch), hash, String(validEpochs), c.digest(payload)]);
  await transport.createInvite({
    code_hash: hash,
    e_mint: String(epoch),
    valid_epochs: Number(unsigned(validEpochs, BigInt(Number.MAX_SAFE_INTEGER))),
    wrapped_board_key: bytesToHex(payload),
    signature,
  });
  const adminSig = sign(admin.ed25519, c.bearerCertPreimage(deploymentId, hash, bearerPkHex, epoch, validEpochs));
  const cert = {
    admit_kind: String(AdmitKind.BearerInvite),
    code_hash_or_zero: hash,
    e_mint: String(epoch),
    valid_epochs: String(validEpochs),
    admin_pk: bytesToHex(ed25519.getPublicKey(admin.ed25519)),
    admin_sig: adminSig,
    bearer_pk: bearerPkHex,
  };
  return { code, codeHash: hash, cert };
}

export async function claimInviteAndAck({ transport, state, epoch, code, cert, entropy, expectedDirectoryId }) {
  const d = state.deploymentId;
  const hash = c.deriveInviteCodeHash(d, code);
  const directoryId = expectedDirectoryId ?? c.deriveDirectoryId(c.deploymentHash(d), c.deriveRootSecretS(entropy, d));
  let wireCert;
  if (String(cert?.admit_kind) === String(AdmitKind.BearerInvite)) {
    wireFields(cert, 'admit_kind', 'code_hash_or_zero', 'e_mint', 'valid_epochs', 'admin_pk', 'admin_sig', 'bearer_pk');
    if (cert.code_hash_or_zero !== hash) throw new Error('Certificate binds a different invite');
    const bearerSeed = c.deriveBearerClaimSeed(d, code);
    const derivedBearerPk = bytesToHex(ed25519.getPublicKey(bearerSeed));
    if (cert.bearer_pk !== derivedBearerPk) throw new Error('Bearer invite key does not match code');
    const bearerSig = sign(bearerSeed, c.bearerClaimSigPreimage(d, hash, directoryId, wireDecimal(cert.e_mint), wireDecimal(cert.valid_epochs)));
    wireCert = {
      admit_kind: String(AdmitKind.BearerInvite),
      code_hash_or_zero: cert.code_hash_or_zero,
      directory_id_hash: String(directoryId),
      e_mint: cert.e_mint,
      valid_epochs: cert.valid_epochs,
      admin_pk: cert.admin_pk,
      admin_sig: cert.admin_sig,
      bearer_pk: cert.bearer_pk,
      bearer_sig: bearerSig,
    };
  } else {
    wireFields(cert, 'admit_kind', 'code_hash_or_zero', 'directory_id_hash', 'e_mint', 'valid_epochs', 'admin_pk', 'admin_sig');
    if (cert.code_hash_or_zero !== hash) throw new Error('Certificate binds a different invite');
    if (cert.directory_id_hash !== String(directoryId)) throw new Error('Certificate binds a different directory ID');
    wireCert = cert;
  }
  const response = await transport.claimInvite(epoch, { code_hash: hash, cert: wireCert });
  if (response.e_mint !== wireCert.e_mint) throw new Error('Incorrect invite mint epoch');
  const mint = wireDecimal(response.e_mint);
  const raw = wireHex(response.wrapped_board_key, 60);
  const boardKey = await aes('decrypt', c.deriveInviteWrapKey(d, mint, code), raw.slice(0, 12),
    c.inviteWrapAad(d, mint, wireHex(hash)), raw.slice(12));
  // Acknowledge only after authenticating the exact key committed by OpenEpoch.
  checkBoardKey(state, mint, boardKey);
  await transport.ackInvite(epoch, { code_hash: hash, directory_id_hash: wireCert.directory_id_hash, cert_digest: c.hashValue(wireCert) });
  return { boardKey, mintEpoch: mint };
}

export function generateAdminNonce() {
  return random(16);
}

// The QR handoff body is opaque to the coordinator. Bind this SDK's envelope to the signed certificate.
export async function directAdmit({ transport, deploymentId, epoch, admin, directoryId, publicKey, boardKey,
  adminNonce, confirmedSas, validEpochs = 2 }) {
  const sas = c.qrSas6Digit(deploymentId, directoryId, publicKey, adminNonce);
  if (confirmedSas !== sas && confirmedSas !== String(sas).padStart(6, '0')) throw new Error('Direct admission SAS mismatch');
  const cert = admissionCert(admin, deploymentId, epoch, validEpochs, AdmitKind.DirectQr, '00'.repeat(32), directoryId);
  const certDigest = c.hashValue(cert);
  const wrapped = c.canonical(await wrapKey(publicKey, wireHex(certDigest), boardKey));
  const hash = c.digest(publicKey);
  const signature = indexed(admin, ['proxeny-direct-handoff-v2', deploymentId, certDigest, hash, c.digest(wrapped)]);
  const response = await transport.directAdmit(epoch, { cert, handoff_key_hash: hash, wrapped_board_key: bytesToHex(wrapped), signature });
  return { ...response, cert };
}

export async function fetchDirectAdmit({ transport, state, epoch, cert, keypair }) {
  const raw = await transport.fetchDirectAdmit(epoch, c.digest(keypair.publicKey));
  const wrap = JSON.parse(new TextDecoder().decode(raw));
  return checkBoardKey(state, epoch, await unwrapKey(keypair.secretKey, wireHex(c.hashValue(cert)), wrap));
}

export async function solveRoutePow({ transport, deploymentId, epoch, scope, linkTag, difficulty, nowSecs }) {
  if (difficulty == null) {
    const params = await transport.powParams(epoch);
    if (params.epoch !== String(epoch)) throw new Error('Unexpected PoW epoch');
    difficulty = params.pow_bits;
  }
  const now = unsigned(nowSecs ?? Math.floor(Date.now() / 1000));
  const target = scope === PowScope.ProofSubmit
    ? { hour_bucket: String(now / BigInt(PROOF_BUCKET_SECS)), link_tag_l: String(linkTag) }
    : { minute_bucket: String(now / BigInt(WRAP_BUCKET_SECS)), client_nonce: bytesToHex(random(16)) };
  return { kind: 'pow', submission: solvePow({ deployment_id: deploymentId, epoch: String(epoch), scope, target, bits: String(difficulty) }) };
}

async function routeCredential(options, scope, linkTag) {
  const epoch = scope === PowScope.BlobFetch ? options.state.liveEpoch ?? options.epoch : options.epoch;
  if (typeof options.credential === 'function') return options.credential(scope, epoch, linkTag);
  return options.credential ?? solveRoutePow({ ...options, epoch, deploymentId: options.state.deploymentId, scope, linkTag });
}

function proofContext({ state, epoch, entropy, artifacts }) {
  return { deploymentId: state.deploymentId, epoch, entropy, artifacts, enrollmentMembers: state.epochRecord(epoch).enrollmentMembers };
}

export async function joinEpoch(options) {
  const { transport, state, epoch, entropy, artifacts } = options;
  const d = state.deploymentId;
  const record = state.epochRecord(epoch);
  const member = c.deriveDirectoryId(c.deploymentHash(d), c.deriveRootSecretS(entropy, d));
  const body = await proveJoinGate({ deploymentId: d, epoch, entropy, artifacts, linkNonce: c.randomLinkNonce(random(32)),
    admissionLeafHash: member, admissionTreeLeaves: record.admissionTreeLeaves, banEntries: record.frozenBans });
  return transport.joinEpoch(epoch, body, await routeCredential(options, PowScope.ProofSubmit, body.link_tag_l));
}

export async function claimPersona(options) {
  const { transport, state, epoch, entropy, slot } = options;
  const d = state.deploymentId;
  const personaSeed = options.personaSeed ?? c.derivePersonaSeed(entropy, d, epoch, slot);
  const pk = ed25519.getPublicKey(personaSeed);
  const kemField = slot === PersonaSlot.Primary ? c.kemPubField(slot, c.deriveEpochKemKeypair(entropy, d, epoch).publicKey,
    c.deriveWrapOwnerKeypair(entropy, d, epoch).publicKey) : c.kemPubField(slot);
  const pkField = c.personaPkField(pk);
  const body = await proveClaimGate({ ...proofContext(options), slot, kemPubField: kemField, personaPkField: pkField,
    banEntries: state.epochRecord(epoch).frozenBans });
  const p = body.claim_gate_inputs;
  const msg = c.personaClaimSigPreimage(d, epoch, slot, BigInt(p.link_tag_l), BigInt(p.nullifier),
    BigInt(p.persona_tag), BigInt(p.tag_nonce), pkField, kemField, BigInt(p.merkle_root_e));
  const auth = { slot, key: pk, signature: sign(personaSeed, msg) };
  const response = await transport.claimPersona(epoch, body, await routeCredential(options, PowScope.ProofSubmit, p.link_tag_l), auth);
  return { claimSeq: wireDecimal(response.log_seq), personaSeed, personaPk: pk };
}

export async function publishPersonaName({ transport, state, epoch, claimSeq, personaSeed, boardKey, handle }) {
  const d = state.deploymentId;
  const pk = ed25519.getPublicKey(personaSeed);
  const hash = wireHex(c.digest(pk));
  const ciphertext = await c.sealPersonaName(c.derivePersonaLogKey(boardKey, d, epoch), handle.replace(/^@/u, ''), d,
    epoch, claimSeq, hash, random(12));
  const signature = sign(personaSeed, c.personaNameSigPreimage(d, hash, claimSeq, epoch, wireHex(c.digest(ciphertext))));
  return transport.publishPersonaName(epoch, { claim_seq: String(claimSeq), persona_pk: bytesToHex(pk),
    ciphertext: bytesToHex(ciphertext), persona_sig: signature });
}

export async function resolveHandles(options) {
  const { state, epoch, boardKey, transport } = options;
  let { nameBlobs } = options;
  if (!nameBlobs) {
    nameBlobs = new Map();
    for (const [seq, name] of state.names) {
      if (name.epoch <= epoch) nameBlobs.set(seq, await transport.blob(name.digest, await routeCredential(options, PowScope.BlobFetch)));
    }
  }
  return state.resolveHandles(epoch, boardKey, nameBlobs);
}

export async function submitGovernance({ transport, state, payload, admins, nonce = random(16), authorization,
  auditNote, newOrigin }) {
  const record = { expected_auth_seq: String(state.authSeq), nonce: bytesToHex(bytes(nonce, 16)), payload };
  if (authorization === undefined) {
    const msg = c.authorityGovSigPreimage(state.deploymentId, AuthorityGovKind[payload.kind],
      state.authSeq + 1n, state.authSeq, wireHex(c.hashValue(record)));
    const cert = quorum(admins, msg);
    if (payload.kind === 'OpenEpoch') authorization = ['open', cert, ...auditNote];
    else if (payload.kind === 'SetCheckpointKey' && newOrigin !== undefined) {
      authorization = ['migration', cert, newOrigin, quorum(admins, c.migrationOriginPreimage(msg, newOrigin))];
    } else authorization = ['quorum', cert];
  }
  const result = await transport.submitGovernance({ record, authorization });
  return { ...result, authorization };
}

export async function submitModAccept({ transport, state, personaSeed, moderator }) {
  const personaPk = ed25519.getPublicKey(bytes(personaSeed, 32));
  const personaPkHex = bytesToHex(personaPk);
  const personaPkHash = wireHex(c.digest(personaPk));
  const modEdPkHex = bytesToHex(ed25519.getPublicKey(bytes(moderator?.ed25519, 32)));
  const modMldsaPkHex = typeof moderator?.mldsa65PkHex === 'string'
    ? moderator.mldsa65PkHex.toLowerCase()
    : bytesToHex(bytes(moderator?.mldsa65PublicKey));
  const keys = { ed25519: modEdPkHex, mldsa65: modMldsaPkHex };
  const keysDigest = wireHex(c.hashValue(keys));
  const msg = c.modAcceptSigPreimage(state.deploymentId, personaPkHash, keysDigest);
  const personaSig = sign(personaSeed, msg);
  const signatures = signHybridValue(moderator, msg, random(32));
  const result = await transport.submitModAccept({
    persona_pk: personaPkHex,
    keys,
    signatures,
    persona_sig: personaSig,
  });
  return { ...result, keys, personaPkHex };
}

export async function submitModeration({ transport, state, action, admin, admins, moderator, actorIndex, nonce = random(16) }) {
  const authModes = [Boolean(admin), Boolean(admins), Boolean(moderator)].filter(Boolean).length;
  if (authModes !== 1) {
    throw new Error('Expected exactly one moderation authority (admin, admins, or moderator)');
  }
  const role = moderator ? 'bound_moderator' : 'admin';
  const msg = c.moderationSigPreimage(state.deploymentId, wireDecimal(action.epoch), ModerationKind[action.kind],
    role, wireHex(c.hashValue(action)), nonce);
  let authorization;
  if (moderator) {
    const modEdPkHex = bytesToHex(ed25519.getPublicKey(bytes(moderator.ed25519, 32)));
    authorization = ['moderator', modEdPkHex, signHybridValue(moderator, msg, random(32))];
  } else if (admins) {
    authorization = ['quorum', Number(unsigned(actorIndex, 65535n)), quorum(admins, msg)];
  } else {
    authorization = ['admin', indexed(admin, msg)];
  }
  const result = await transport.submitModeration({ action, nonce: bytesToHex(nonce), authorization });
  return { ...result, authorization };
}

export async function openEpoch({ transport, state, epoch, admins, opensAtSecs, nextOpenDeadlineSecs,
  mode = 'normal', boardKey = random(32), previousBoardKey }) {
  const d = state.deploymentId;
  const heads = state.typeHeads;
  const base = new Group(state.admissionRoster(epoch)).root;
  const adminWraps = [];
  for (const [i, m] of state.adminSet.members.entries()) {
    const aad = c.adminKeyWrapAad(d, epoch, i, m.admin_kem_pub);
    adminWraps.push({ member_index: String(i), ...await wrapKey(decodeBase64(m.admin_kem_pub), aad, boardKey) });
  }
  let previous = null;
  if (state.latestEpoch !== null) {
    checkBoardKey(state, state.latestEpoch, previousBoardKey);
    previous = bytesToHex(await c.sealPrevKeyWrap(c.deriveBackchainWrapKey(boardKey, d, epoch), previousBoardKey, d, epoch, random(12)));
  }
  const payload = { kind: 'OpenEpoch', epoch: String(epoch), opens_at_secs: String(opensAtSecs),
    audit_checkpoint_size: String(state.treeSize), audit_checkpoint_root: bytesToHex(state.rootHash),
    audit_note_digest: c.epochAuditNoteDigest(heads, base, nextOpenDeadlineSecs, mode),
    ban_list_digest: c.banListDigest(state.globalBans), ban_entries: state.globalBans.map(pair => pair.map(String)),
    read_token_hash: c.readTokenHash(c.deriveReadToken(boardKey, d, epoch)), epoch_key_commit: c.epochKeyCommitE(d, epoch, boardKey),
    prev_key_wrap: previous, admin_key_wraps: adminWraps, admission_cutoff_seq: String(state.treeSize) };
  const auditNote = [heads.map(h => [String(h.count), String(h.lastSeq), bytesToHex(h.chainHash)]),
    String(base), String(nextOpenDeadlineSecs), mode];
  const result = await submitGovernance({ transport, state, admins, payload, auditNote });
  return { ...result, boardKey };
}

async function controlSignature({ transport, state, operatorSeed }, action) {
  // The nonce for freeze/unfreeze and the signed head must come from one response.
  const { raw, controlSeq } = await transport.checkpointHead();
  const { body } = verifyWitnessedCheckpoint({ note: parseSignedNote(raw), expectedOrigin: state.origin,
    coordPk: state.coordCheckpointPk, witnesses: [], thresholdK: 0 });
  if (body.treeSize < state.treeSize) throw new Error('Operator checkpoint rollback');
  if (body.treeSize === state.treeSize && bytesToHex(body.rootHash) !== bytesToHex(state.rootHash)) throw new Error('Operator checkpoint conflict');
  return signOperatorControl(operatorSeed, state.deploymentId, body.treeSize, body.rootHash, action(controlSeq));
}

export async function activateEpoch(options) {
  return options.transport.activateEpoch(options.epoch, await controlSignature(options, () => ['activate', String(options.epoch)]));
}

export async function sealEpoch(options) {
  return options.transport.sealEpoch(options.epoch, await controlSignature(options, () => ['seal', String(options.epoch)]));
}

export async function freezeWitnessTransition(options) {
  return options.transport.freezeWitnessTransition(await controlSignature(options, seq => ['freeze', 'witness_transition', String(seq)]));
}

export async function unfreezeWitnessTransition(options) {
  return options.transport.unfreezeWitnessTransition(await controlSignature(options, seq => ['unfreeze', 'witness_transition', String(seq)]));
}

function recipient(claims, epoch, seq) {
  const claim = claims.get(unsigned(seq));
  if (claim?.epoch !== unsigned(epoch) || claim.slot !== PersonaSlot.Primary) throw new Error('Expected a primary claim in the wrap epoch');
  return claim;
}

async function wrapRecords({ state, epoch, claimSeqs, boardKey }, role) {
  checkBoardKey(state, epoch, boardKey);
  const claims = state.claims;
  return Promise.all(claimSeqs.map(async seq => {
    const claim = recipient(claims, epoch, seq);
    const aad = c.keyWrapAad(state.deploymentId, epoch, seq, claim.kemPubField);
    return { epoch: String(epoch), claim_seq: String(seq), kem_pub_field: String(claim.kemPubField), wrapper_role: role,
      ...await wrapKey(decodeBase64(claim.kemPubE), aad, boardKey) };
  }));
}

export async function uploadAdminWrapBatch(options) {
  const { state, transport, epoch, admin, rawCheckpoint } = options;
  const records = await wrapRecords(options, 'admin');
  const nonce = random(16);
  const msg = c.adminWrapBatchSigPreimage(state.deploymentId, epoch, state.authSeq, nonce, wireHex(c.hashValue(records)));
  const auth = { mode: 'Admin', auth_seq: String(state.authSeq), batch_nonce: bytesToHex(nonce), signer: indexed(admin, msg) };
  return transport.uploadWraps(epoch, { epoch: String(epoch), records, auth }, await routeCredential(options, PowScope.BlobUpload), rawCheckpoint);
}

const MAX_WRAPS_PER_OPEN = 3;

export async function uploadMemberWrapBatch(options) {
  const { state, transport, epoch, batchSlot, claimSeqs } = options;
  if (!Array.isArray(claimSeqs) || claimSeqs.length < 1 || claimSeqs.length > MAX_WRAPS_PER_OPEN) {
    throw new Error('Member batch must contain one to three wraps');
  }
  const records = await wrapRecords(options, 'member');
  const proof = await proveSemaphoreMember({ ...proofContext(options),
    scope: c.wrapBatchScopeDecimal(state.deploymentId, epoch, batchSlot),
    message: c.wrapBatchMessageDecimal(state.deploymentId, epoch, wireHex(c.hashValue(records))) });
  const auth = { mode: 'Member', batch_slot: String(batchSlot), merkle_root_e: proof.merkleTreeRoot,
    nullifier: proof.nullifier, semaphore_proof: proof.proof };
  return transport.uploadWraps(epoch, { epoch: String(epoch), records, auth }, await routeCredential(options, PowScope.BlobUpload));
}

function randomIndex(count) {
  const limit = 0x100000000 - (0x100000000 % count);
  let sample;
  do { sample = crypto.getRandomValues(new Uint32Array(1))[0]; } while (sample >= limit);
  return sample % count;
}

export function pickRandomWrapBatchSlot(usedSlots) {
  const used = new Set(Array.from(usedSlots, slot => Number(unsigned(slot, 15n))));
  const free = Array.from({ length: 16 }, (_, i) => i).filter(slot => !used.has(slot));
  if (!free.length) throw new Error('No unused wrap batch slots');
  return free[randomIndex(free.length)];
}

async function readWrapPages(options, progress) {
  const { totalPages, fetchedPages, records } = progress;
  const seen = new Set(fetchedPages);
  if (seen.size !== fetchedPages.length || [...seen].some(i => !Number.isInteger(i) || i < 0 || i >= totalPages)) {
    throw new Error('Invalid fetched wrap page indices');
  }
  const order = Array.from({ length: totalPages }, (_, i) => i).filter(i => !seen.has(i));
  while (order.length) {
    const index = randomIndex(order.length);
    const pageNumber = order[index];
    order[index] = order.at(-1);
    order.pop();
    const credential = await routeCredential(options, PowScope.WrapsFetch);
    const page = unpackWrapPageEnvelope(await options.transport.fetchWrapPage(options.epoch, pageNumber, credential));
    if (page.epoch !== String(options.epoch) || page.page_index !== String(pageNumber)) throw new Error('Wrong wrap page');
    if (page.total_pages !== String(totalPages)) throw new Error('Wrap page count changed during read');
    for (const record of page.records) {
      // Keep the recipient's record for diagnosis and owner-signed deletion after the full sweep.
      if (record?.claim_seq !== String(options.claimSeq)) validateWrapRecord(record, page.epoch);
    }
    records.push(...page.records);
    fetchedPages.push(pageNumber);
    await options.onProgress?.(progress);
  }
}

function uniqueRecipientWraps(records, claimSeq) {
  const target = String(claimSeq);
  const unique = new Map();
  for (const record of records) {
    if (record?.claim_seq !== target) continue;
    const recordDigest = c.hashValue(record);
    if (!unique.has(recordDigest)) unique.set(recordDigest, record);
  }
  return [...unique.values()];
}

async function fetchWrapPageCount(options, epoch) {
  const bitmap = await options.transport.fetchWrapBitmap(epoch, await routeCredential(options, PowScope.WrapsFetch));
  if (unpackPaddedBitmapBucket(bitmap.bytes).epoch !== String(epoch)) throw new Error('Wrong bitmap epoch');
  const count = bitmap.totalPages;
  if (!Number.isSafeInteger(count) || count < 1 || count > 65536) throw new Error('Invalid wrap page count');
  return count;
}

async function sweepWrapPages(options, progress) {
  try {
    await readWrapPages(options, progress);
  } catch (error) {
    error.progress = progress;
    throw error;
  }
}

export async function fetchWrapForClaim(options) {
  const { state, epoch, claimSeq, entropy } = options;
  const claim = recipient(state.claims, epoch, claimSeq);
  const count = await fetchWrapPageCount(options, epoch);
  const resumed = Boolean(options.progress?.fetchedPages?.length);
  let progress = options.progress ?? { totalPages: count, fetchedPages: [], records: [] };
  if (progress.totalPages !== count) throw new Error('Wrap page count changed during read');
  await sweepWrapPages(options, progress);
  const target = String(claimSeq);
  let matches = resumed ? uniqueRecipientWraps(progress.records, claimSeq)
    : progress.records.filter(r => r?.claim_seq === target);
  if (resumed && matches.length !== 1) {
    // New lower claim_seq uploads can shift records across pages between resumed reads.
    const freshCount = await fetchWrapPageCount(options, epoch);
    progress = { totalPages: freshCount, fetchedPages: [], records: [] };
    await sweepWrapPages(options, progress);
    matches = progress.records.filter(r => r?.claim_seq === target);
  }
  if (!matches.length) return { status: 'pending', progress };
  const [record] = matches;
  const d = state.deploymentId;
  const keys = c.deriveEpochKemKeypair(entropy, d, epoch);
  if (encodeBase64(keys.publicKey) !== claim.kemPubE) throw new Error('Entropy differs from recipient claim');
  let boardKey;
  try {
    if (matches.length !== 1) throw new Error('Duplicate recipient wrap');
    validateWrapRecord(record, String(epoch));
    if (record.kem_pub_field !== String(claim.kemPubField)) throw new Error('Invalid wrap recipient');
    const aad = c.keyWrapAad(d, epoch, claimSeq, claim.kemPubField);
    boardKey = checkBoardKey(state, epoch, await unwrapKey(keys.secretKey, aad, record));
  } catch (error) {
    return { status: 'malformed', record, error, progress };
  }
  let boardKeys;
  if (typeof state.unwrapBackchainKeys === 'function') {
    boardKeys = state.unwrapBackchainKeys(epoch, boardKey);
  } else {
    boardKeys = new Map([[unsigned(epoch), boardKey]]);
    let key = boardKey;
    for (let e = unsigned(epoch); state.epochRecord(e).prevKeyWrap !== null; e--) {
      key = await c.openPrevKeyWrap(c.deriveBackchainWrapKey(key, d, e), wireHex(state.epochRecord(e).prevKeyWrap, 60), d, e);
      boardKeys.set(e - 1n, checkBoardKey(state, e - 1n, key));
    }
  }
  return { status: 'found', boardKey, boardKeys, record, progress };
}

export async function deleteMalformedWrap(options) {
  const { transport, state, epoch, claimSeq, entropy, record } = options;
  const claim = recipient(state.claims, epoch, claimSeq);
  if (record.epoch !== String(epoch) || record.claim_seq !== String(claimSeq)) throw new Error('Wrong wrap record');
  const owner = c.deriveWrapOwnerKeypair(entropy, state.deploymentId, epoch);
  if (bytesToHex(owner.publicKey) !== claim.wrapOwnerPkE) throw new Error('Wrong wrap owner');
  const wrapDigest = c.hashValue(record);
  const value = c.wrapDeleteSigPreimage(state.deploymentId, epoch, claimSeq, claim.kemPubField, wireHex(wrapDigest));
  return transport.deleteWrap(epoch, { epoch: String(epoch), claim_seq: String(claimSeq),
    kem_pub_field: String(claim.kemPubField), wrap_digest: wrapDigest, owner_sig: sign(owner.secretKey, value) },
  await routeCredential(options, PowScope.BlobUpload));
}

const contentTags = new Map(Object.entries({ board: 'post', comments: 'comment', responses: 'response', mailbox: 'mailbox', polls: 'poll' }));

export async function postContent(kind, options) {
  const { transport, state, epoch, claimSeq, personaSeed, entropy, ciphertext, objectId = bytesToHex(random(32)), targetHash = null } = options;
  const tag = contentTags.get(kind);
  if (!tag) throw new Error('Unknown content kind');
  const d = state.deploymentId;
  const scope = signal(['proxeny-content-scope-v2', d, String(epoch), tag, objectId]);
  // The author signs the same nullifier that Semaphore exposes as a public signal.
  const scopeField = bytesToNumberBE(keccak_256(numberToBytesBE(BigInt(scope), 32))) >> 8n;
  const scalar = c.deriveEpochSecretScalar(c.deploymentHash(d), c.deriveRootSecretS(entropy, d), epoch);
  const nullifier = String(poseidon2([scopeField, scalar]));
  const root = state.epochRecord(epoch).sealRoots.at(-1);
  if (root === undefined) throw new Error('Missing enrollment seal');
  const statement = ['proxeny-content-v2', d, String(epoch), tag, objectId, targetHash, c.digest(ciphertext),
    String(claimSeq), String(root), nullifier];
  const proof = await proveSemaphoreMember({ ...proofContext(options), message: signal(statement), scope });
  if (proof.nullifier !== nullifier || proof.merkleTreeRoot !== String(root)) throw new Error('Unexpected content proof signals');
  await transport.postContent(kind, { epoch: String(epoch), object_id: objectId, target_hash: targetHash, ciphertext: bytesToHex(ciphertext),
    claim_seq: String(claimSeq), persona_sig: sign(personaSeed, statement), merkle_root: String(root), nullifier, proof: proof.proof },
  await routeCredential(options, PowScope.BlobUpload));
  return { objectId };
}

export const MAX_ANON_CONTENT_SLOTS = 64;

export function pickRandomAnonContentSlot(usedSlots = []) {
  const used = new Set(Array.from(usedSlots, slot => Number(unsigned(slot, BigInt(MAX_ANON_CONTENT_SLOTS - 1)))));
  const free = Array.from({ length: MAX_ANON_CONTENT_SLOTS }, (_, i) => i).filter(slot => !used.has(slot));
  if (!free.length) throw new Error('Anonymous write limit reached for this term');
  return free[randomIndex(free.length)];
}

export async function postAnonymousContent(kind, options) {
  if (kind !== 'board' && kind !== 'responses') {
    throw new Error('Anonymous content not supported for this kind');
  }
  if (options.claimSeq !== undefined || options.personaSeed !== undefined) {
    throw new Error('Anonymous content must not receive claimSeq or personaSeed');
  }
  const {
    transport,
    state,
    epoch,
    entropy,
    ciphertext,
    objectId = bytesToHex(random(32)),
    targetHash = null,
    usedSlots = [],
    onBeforeSend = null,
  } = options;
  const normalizedObjectId = bytesToHex(wireHex(objectId, 32));
  const normalizedTargetHash = targetHash === null ? null : bytesToHex(wireHex(targetHash, 32));
  if (kind === 'board' && normalizedTargetHash !== null) {
    throw new Error('Unexpected content target');
  }
  if (kind === 'responses' && normalizedTargetHash === null) {
    throw new Error('Missing content target');
  }
  const tag = contentTags.get(kind);
  const d = state.deploymentId;
  const root = state.epochRecord(epoch).sealRoots.at(-1);
  if (root === undefined) throw new Error('Missing enrollment seal');
  const scalar = c.deriveEpochSecretScalar(c.deploymentHash(d), c.deriveRootSecretS(entropy, d), epoch);
  const slot = options.anonSlot !== undefined
    ? Number(unsigned(options.anonSlot, BigInt(MAX_ANON_CONTENT_SLOTS - 1)))
    : pickRandomAnonContentSlot(usedSlots);
  const slotStr = String(slot);
  const scope = signal(['proxeny-anon-content-slot-v2', d, String(epoch), tag, slotStr]);
  const scopeField = bytesToNumberBE(keccak_256(numberToBytesBE(BigInt(scope), 32))) >> 8n;
  const nullifier = String(poseidon2([scopeField, scalar]));
  const statement = [
    'proxeny-anon-content-v2',
    d,
    String(epoch),
    tag,
    normalizedObjectId,
    normalizedTargetHash,
    c.digest(ciphertext),
    slotStr,
    String(root),
    nullifier,
  ];
  const proof = await proveSemaphoreMember({ ...proofContext(options), message: signal(statement), scope });
  if (proof.nullifier !== nullifier || proof.merkleTreeRoot !== String(root)) {
    throw new Error('Unexpected content proof signals');
  }
  const credential = await routeCredential(options, PowScope.BlobUpload);
  // Persist the chosen slot AFTER proof generation succeeds and BEFORE transmitting over the wire,
  // failing closed if persistence fails so a local prover error never burns a slot and an unrecorded
  // slot is never sent.
  if (typeof onBeforeSend === 'function') {
    await onBeforeSend({ objectId: normalizedObjectId, anonSlot: slot });
  }
  // Never automatically re-prove the same objectId/ciphertext under a second slot on HTTP 409:
  // doing so lets an active Coordinator harvest multiple slot nullifiers for the same member.
  try {
    await transport.postAnonymousContent(
      kind,
      {
        epoch: String(epoch),
        object_id: normalizedObjectId,
        target_hash: normalizedTargetHash,
        ciphertext: bytesToHex(ciphertext),
        anon_slot: slotStr,
        merkle_root: String(root),
        nullifier,
        proof: proof.proof,
      },
      credential,
    );
    return { objectId: normalizedObjectId, anonSlot: slot };
  } catch (err) {
    if (err && typeof err === 'object') {
      err.anonSlot = slot;
    }
    throw err;
  }
}

export async function votePoll(options) {
  const { state, transport, epoch, pollId, encryptedChoice } = options;
  const [message, scope] = c.pollVoteStatement(state.deploymentId, epoch, wireHex(pollId, 32), encryptedChoice);
  const proof = await proveSemaphoreMember({ ...proofContext(options), message, scope });
  return transport.votePoll({ epoch: String(epoch), poll_id: pollId, encrypted_choice: encodeBase64(encryptedChoice),
    merkle_root_e_p: proof.merkleTreeRoot, nullifier: proof.nullifier, semaphore_proof: proof.proof }, await routeCredential(options, PowScope.BlobUpload));
}

export async function readContentPage(options) {
  const { transport, epoch, kind, page = 0 } = options;
  const result = unpackPaddedJsonPage(await transport.readContent(epoch, kind, page, await routeCredential(options, PowScope.ReadFetch)));
  if (result.page_index !== String(page)) throw new Error('Wrong content page');
  const objectKind = { board: 'Post', comments: 'Comment', polls: 'Poll' }[kind];
  const hidden = new Set();
  for (const action of options.state.moderationLog.values()) {
    if (action.epoch !== String(epoch) || action.object_kind !== objectKind) continue;
    if (action.kind === 'HideObject') hidden.add(action.object_id);
    if (action.kind === 'UnhideObject') hidden.delete(action.object_id);
  }
  return { ...result, items: result.items.map(item => ({ ...item, visibility: hidden.has(item.object_id) ? 'hidden' : 'visible' })) };
}

export async function listIntros(options) {
  const { transport, state, epoch, personaSeed, timestamp = Math.floor(Date.now() / 1000) } = options;
  const personaPkHex = bytesToHex(ed25519.getPublicKey(personaSeed)).toLowerCase();
  const ts = Number(timestamp);
  if (!Number.isSafeInteger(ts) || ts < 0) {
    throw new Error('Invalid intro list timestamp');
  }
  const statement = [
    'proxeny-intro-list-v3',
    state.deploymentId,
    String(epoch),
    personaPkHex,
    ts,
  ];
  return transport.listIntros(
    epoch,
    {
      persona_pk: personaPkHex,
      timestamp: ts,
      signature: sign(personaSeed, statement),
    },
    await routeCredential(options, PowScope.ReadFetch),
  );
}

export async function depositIntro(options) {
  const {
    transport,
    state,
    epoch,
    hid,
    role,
    reqPkHex,
    respPkHex,
    ciphertext,
    claimSeq,
    personaSeed,
    entropy,
  } = options;
  if (role !== 'requester' && role !== 'responder') throw new Error('Invalid intro role');
  const d = state.deploymentId;
  const epStr = String(epoch);
  const pkgHash = c.digest(ciphertext);
  const scope = signal(['proxeny-intro-scope-v2', d, epStr, hid, role, pkgHash]);
  const scopeField = bytesToNumberBE(keccak_256(numberToBytesBE(BigInt(scope), 32))) >> 8n;
  const scalar = c.deriveEpochSecretScalar(c.deploymentHash(d), c.deriveRootSecretS(entropy, d), epoch);
  const nullifier = String(poseidon2([scopeField, scalar]));
  const root = state.epochRecord(epoch).sealRoots.at(-1);
  if (root === undefined) throw new Error('Missing enrollment seal');
  const statement = [
    'proxeny-intro-deposit-v2',
    d,
    epStr,
    hid,
    role,
    reqPkHex.toLowerCase(),
    respPkHex.toLowerCase(),
    pkgHash,
    String(claimSeq),
    String(root),
    nullifier,
  ];
  const proof = await proveSemaphoreMember({ ...proofContext(options), message: signal(statement), scope });
  if (proof.nullifier !== nullifier || proof.merkleTreeRoot !== String(root)) {
    throw new Error('Unexpected intro deposit proof signals');
  }
  return transport.depositIntro(
    epoch,
    {
      hid,
      role,
      req_pk: reqPkHex.toLowerCase(),
      resp_pk: respPkHex.toLowerCase(),
      ciphertext: bytesToHex(ciphertext),
      claim_seq: String(claimSeq),
      persona_sig: sign(personaSeed, statement),
      merkle_root: String(root),
      nullifier,
      proof: proof.proof,
    },
    await routeCredential(options, PowScope.BlobUpload),
  );
}

export async function applyIntroAction(action, options) {
  const { transport, epoch, hid, role, signature, keyWrap = null } = options;
  const cred = await routeCredential(options, PowScope.BlobUpload);
  const body = {
    hid,
    role,
    signature,
    ...(keyWrap != null
      ? { key_wrap: typeof keyWrap === 'string' ? keyWrap : bytesToHex(keyWrap) }
      : {}),
  };
  switch (action) {
    case 'accept': return transport.acceptIntro(epoch, body, cred);
    case 'ack': return transport.ackIntro(epoch, body, cred);
    case 'cancel': return transport.cancelIntro(epoch, body, cred);
    default: throw new Error(`Unknown intro action: ${String(action)}`);
  }
}
