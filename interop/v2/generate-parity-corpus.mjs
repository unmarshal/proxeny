import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { readFile, rename, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex as hex } from '@noble/hashes/utils.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { LeanIMT } from '@zk-kit/lean-imt';
import { poseidon2 } from 'poseidon-lite';
import * as v from '../../sdk/v2/index.mjs';

const leanImtRoot = members => new LeanIMT((a, b) => poseidon2([a, b]), members.map(BigInt)).root ?? 0n;

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '../..');
const vectors = JSON.parse(await readFile(path.join(here, 'vectors.json'), 'utf8'));
const proofs = JSON.parse(
  await readFile(path.join(root, 'crates/proxeny-coordinator/src/v2/service/tests/proofs.json'), 'utf8'),
);

const { inputs, keys } = vectors;
const d = inputs.deployment;
const e = BigInt(inputs.epoch);
const fill = (size, value) => new Uint8Array(size).fill(value);
const coord = v.wireHex(inputs.coordinatorSeed, 32);
const coord2 = fill(32, 0x22);
const boardKey = v.wireHex(inputs.boardKey, 32);
const boardKeyNext = fill(32, 0x55);
const persona = v.wireHex(inputs.personaSeed, 32);
const competitorSeed = fill(32, 13);
const witness1Seed = fill(32, 0x41);
const witness2Seed = fill(32, 0x42);
const signEd = (seed, value) => ed25519.sign(v.canonical(value), seed);

function signingKeys(byte) {
  const seed = fill(32, byte);
  const pq = ml_dsa65.keygen(seed);
  return {
    secret: { ed25519: seed, mldsa65: pq.secretKey },
    public: { ed25519: hex(ed25519.getPublicKey(seed)), mldsa65: hex(pq.publicKey) },
  };
}

const admin = signingKeys(1);
const secondAdmin = signingKeys(2);
const recoveryAdmin = signingKeys(3);
const rogueAdmin = signingKeys(4);
const moderator = signingKeys(12);
const moderator2 = signingKeys(14);
const moderatorRogue = signingKeys(15);

const genesis = {
  deployment_id: d,
  origin: 'fixture-log',
  proof_system: v.ProofSystem.Bn254Groth16,
  coord_checkpoint_pk: hex(ed25519.getPublicKey(coord)),
  admin_set: {
    members: [{ signing: admin.public, admin_kem_pub: keys.adminKemPub }],
    threshold_m: '1',
    admin_notes_key_version: '1',
    admin_notes_key_hash: '00'.repeat(32),
  },
  witnesses: { threshold_k: '0', witnesses: [] },
  transport_mode: 'Direct',
  recovery_root_pk: null,
  policy: {
    mod_ban_cap: '1',
    mod_hide_cap: '1',
    mod_mute_cap: '1',
    mod_badge_cap: '1',
    pow_bits_default: '18',
    recovery_lock_secs: '86400',
    open_epoch_lead_secs_min: '0',
    open_epoch_lead_secs_max: '60',
  },
  initial_epoch: String(e),
  directory: keys.directoryMembers,
  bans: vectors.bans[2].entries,
  verifying_key_digests: ['join_gate', 'claim_gate', 'ban_chunk_gate', 'member_gate'].map(k => vectors.vkeyDigests[k]),
};

const blobPool = new Map();
function putBlob(bytes) {
  const h = v.digest(bytes);
  if (!blobPool.has(h)) {
    blobPool.set(h, hex(bytes));
  }
  return h;
}

const nonceAt = state => v.wireHex((state.treeSize + 1n).toString(16).padStart(32, '0'), 16);

function buildItem(state, leafClassName, fields, payload = {}, auxJson = undefined) {
  const leaf = {
    class: v.StateLeafClass[leafClassName],
    header: new v.LeafHeader(state.treeSize, state.typeHeads),
    ...fields,
  };
  const blobs = new Map();
  const blobRefs = {};
  for (const [field, value] of Object.entries(payload)) {
    const raw = value instanceof Uint8Array ? value : v.canonical(value);
    const key = putBlob(raw);
    leaf[field] = v.wireHex(key, 32);
    blobs.set(key, raw);
    blobRefs[key] = key;
  }
  return {
    leafClassName,
    leaf,
    companions: { blobs, aux_json: auxJson },
    blobRefs,
  };
}

function cloneItem(item) {
  return {
    leafClassName: item.leafClassName,
    leaf: structuredClone(item.leaf),
    companions: {
      blobs: new Map(item.companions.blobs),
      aux_json: item.companions.aux_json === undefined ? undefined : structuredClone(item.companions.aux_json),
    },
    blobRefs: { ...item.blobRefs },
  };
}

function makeGov(
  state,
  payload,
  {
    nonce = nonceAt(state),
    expected = state.authSeq,
    authSeq = state.authSeq + 1n,
    auditNote,
    newOrigin,
    authMode,
    signer = admin,
    signerIndex = '0',
    coordKeySigner = admin,
  } = {},
) {
  const record = { expected_auth_seq: String(expected), nonce: hex(nonce), payload };
  const kind = v.AuthorityGovKind[payload.kind];
  const item = buildItem(state, 'AuthorityGov', { kind, authSeq, nonce }, { payloadDigest: record });
  const value = v.authorityGovSigPreimage(d, kind, authSeq, expected, item.leaf.payloadDigest);
  const sigEntry = (s, idx = signerIndex) => ({
    signer_index: idx,
    signature: v.signHybridValue(s.secret, value, new Uint8Array(32)),
  });
  const quorum = (s, idx = signerIndex) => ({ signatures: [sigEntry(s, idx)] });
  let auth = ['quorum', quorum(signer)];
  if (auditNote) auth = ['open', quorum(signer), ...auditNote];
  if (newOrigin !== undefined) {
    auth = [
      'migration',
      quorum(signer),
      newOrigin,
      {
        signatures: [{
          signer_index: signerIndex,
          signature: v.signHybridValue(
            coordKeySigner.secret,
            v.migrationOriginPreimage(value, newOrigin),
            new Uint8Array(32),
          ),
        }],
      },
    ];
  }
  if (authMode === 'root') auth = ['root'];
  if (authMode === 'cancel') auth = ['cancel', sigEntry(signer)];
  if (authMode === 'execute') auth = ['execute'];
  item.companions.aux_json = auth;
  return item;
}

function makeOpen(state, overrides = {}, noteOverrides = {}, govOpts = {}) {
  const epochNum = state.latestEpoch === null ? e : state.latestEpoch + 1n;
  const base = leanImtRoot(state.admissionRoster(epochNum));
  const heads = state.typeHeads;
  const openBoardKey = overrides._boardKey ?? (epochNum === e ? boardKey : boardKeyNext);
  const payloadOverrides = { ...overrides };
  delete payloadOverrides._boardKey;
  const modeStr = noteOverrides.mode ?? 'normal';
  const nextDeadline = noteOverrides.nextDeadline ?? 100;
  const noteHeads = noteOverrides.heads ?? heads;
  const noteBase = noteOverrides.base ?? base;
  const auditNote = [
    noteHeads.map(h => [String(h.count), String(h.lastSeq), hex(h.chainHash)]),
    String(noteBase),
    String(nextDeadline),
    modeStr,
  ];
  const payload = {
    kind: 'OpenEpoch',
    epoch: String(epochNum),
    opens_at_secs: epochNum === e ? '10' : '20',
    audit_checkpoint_size: String(state.treeSize),
    audit_checkpoint_root: hex(state.rootHash),
    audit_note_digest: v.epochAuditNoteDigest(noteHeads, noteBase, nextDeadline, modeStr),
    ban_list_digest: v.banListDigest(state.globalBans),
    ban_entries: state.globalBans.map(pair => pair.map(String)),
    read_token_hash: keys.readTokenHash,
    epoch_key_commit: v.epochKeyCommitE(d, epochNum, openBoardKey),
    prev_key_wrap: state.latestEpoch === null ? null : '00'.repeat(60),
    admission_cutoff_seq: String(state.treeSize),
    admin_key_wraps: [{
      member_index: '0',
      xwing_ct: v.encodeBase64(fill(1120, 0)),
      aead_nonce: '00'.repeat(12),
      wrapped_board_key: '00'.repeat(48),
    }],
    ...payloadOverrides,
  };
  return makeGov(state, payload, { auditNote, ...govOpts });
}

function makeActivate(state, { epochNum = state.latestEpoch, seed = coord } = {}) {
  return buildItem(state, 'EpochActivate', {
    epoch: epochNum,
    coordSig: signEd(seed, v.epochActivateSigPreimage(d, state.treeSize, epochNum)),
  });
}

const standardJoin = vectors.blobDigests.enrollmentSeal.value[0];
function extraJoin({ c, r, l, proof, chunk }) {
  return {
    ...standardJoin,
    commitment_c: c,
    r_root: r,
    link_tag_l: l,
    proof,
    ban_chunks: [{ ...standardJoin.ban_chunks[0], proof: chunk }],
  };
}

function makeSeal(state, batch, { epochNum = state.liveEpoch ?? e, seed = coord, merkleRootE, batchCount } = {}) {
  const members = [...state.epochRecord(epochNum).enrollmentMembers, ...batch.map(j => BigInt(j.commitment_c))];
  const computedRoot = merkleRootE ?? leanImtRoot([...new Set(members)]);
  const count = batchCount ?? batch.length;
  const item = buildItem(state, 'EnrollmentSeal', {
    epoch: epochNum,
    batchCount: count,
    merkleRootE: computedRoot,
  }, { batchDigest: batch });
  item.leaf.coordSig = signEd(
    seed,
    v.enrollmentSealSigPreimage(d, state.treeSize, epochNum, count, item.leaf.batchDigest, computedRoot),
  );
  return item;
}

const primaryClaim = vectors.blobDigests.personaClaimProof.value;
function makeClaim(
  state,
  {
    epochNum = state.liveEpoch ?? e,
    proof = primaryClaim,
    seed = persona,
    inputsObj = proof.claim_gate_inputs,
    overrideFields = {},
  } = {},
) {
  const i = inputsObj;
  const slot = overrideFields.slot ?? Number(i.slot);
  const linkTagL = overrideFields.linkTagL ?? BigInt(i.link_tag_l);
  const nullifier = overrideFields.nullifier ?? BigInt(i.nullifier);
  const personaTag = overrideFields.personaTag ?? BigInt(i.persona_tag);
  const tagNonce = overrideFields.tagNonce ?? BigInt(i.tag_nonce);
  const personaPk = overrideFields.personaPk ?? ed25519.getPublicKey(seed);
  const kemPubField = overrideFields.kemPubField ?? BigInt(i.kem_pub_field);
  const merkleRootE = overrideFields.merkleRootE ?? BigInt(i.merkle_root_e);
  return buildItem(state, 'PersonaClaim', {
    epoch: epochNum,
    slot,
    personaPk,
    tagNonce,
    personaTag,
    kemPubField,
    nullifier,
    linkTagL,
    merkleRootE,
    personaSig: signEd(
      seed,
      v.personaClaimSigPreimage(
        d,
        epochNum,
        slot,
        linkTagL,
        nullifier,
        personaTag,
        tagNonce,
        BigInt(i.persona_pk_field),
        kemPubField,
        merkleRootE,
      ),
    ),
  }, { claimProofDigest: proof });
}

function makeName(state, raw, { claimSeq, epochNum = e, seed = persona } = {}) {
  const pk = ed25519.getPublicKey(seed);
  return buildItem(state, 'PersonaName', {
    claimSeq,
    claimEpoch: epochNum,
    personaPk: pk,
    personaSig: signEd(
      seed,
      v.personaNameSigPreimage(d, v.wireHex(v.digest(pk), 32), claimSeq, epochNum, v.wireHex(v.digest(raw), 32)),
    ),
  }, { ciphertextDigest: raw });
}

function makeModAccept(state, { mod = moderator, personaSeed = persona, auxOverride } = {}) {
  const pk = ed25519.getPublicKey(personaSeed);
  const pkHash = v.wireHex(v.digest(pk), 32);
  const msg = v.modAcceptSigPreimage(d, pkHash, v.wireHex(v.hashValue(mod.public), 32));
  return buildItem(state, 'ModAccept', {
    personaPkHash: pkHash,
    personaSig: signEd(personaSeed, msg),
  }, {
    modSigningPksDigest: mod.public,
    modSigsDigest: v.signHybridValue(mod.secret, msg, new Uint8Array(32)),
  }, auxOverride === undefined ? hex(pk) : auxOverride);
}

function makeAdmission(state, { admitKind = v.AdmitKind.DirectQr, directoryId = 77n, epochNum = e, validEpochs = 1n, signerSeed = admin.secret.ed25519, adminPkHex = admin.public.ed25519, code = fill(32, 0) } = {}) {
  const cert = {
    admit_kind: String(admitKind),
    code_hash_or_zero: hex(code),
    directory_id_hash: String(directoryId),
    e_mint: String(epochNum),
    valid_epochs: String(validEpochs),
    admin_pk: adminPkHex,
    admin_sig: hex(signEd(signerSeed, v.admissionCertPreimage(d, admitKind, code, directoryId, epochNum, validEpochs))),
  };
  return buildItem(state, 'Admission', { admitKind, directoryId }, { certDigest: cert });
}

function makeModeration(state, action, { epochNum = BigInt(action.epoch), signer = admin, role = 'admin', nonce = nonceAt(state), signerIndex = '0', auxOverride } = {}) {
  const kind = v.ModerationKind[action.kind];
  const item = buildItem(state, 'Moderation', { epoch: epochNum, kind, nonce }, { payloadDigest: action });
  const msg = v.moderationSigPreimage(d, epochNum, kind, role, item.leaf.payloadDigest, nonce);
  const signature = v.signHybridValue(signer.secret, msg, new Uint8Array(32));
  item.companions.aux_json = auxOverride !== undefined
    ? auxOverride
    : role === 'admin'
      ? ['admin', { signer_index: signerIndex, signature }]
      : ['moderator', signer.public.ed25519, signature];
  return item;
}

function makeGatewayConfig(state, { keyId = v.wireHex('0102030405060708', 8), validFromSeq = state.treeSize, hpkeBytes = fill(48, 7), seed = coord, payloadOverrides = {} } = {}) {
  const payload = {
    key_id: hex(keyId),
    hpke_config: v.encodeBase64(hpkeBytes),
    valid_from_seq: String(validFromSeq),
    ...payloadOverrides,
  };
  const item = buildItem(state, 'GatewayConfig', { keyId, validFromSeq }, { hpkeConfigDigest: payload });
  item.leaf.coordSig = signEd(
    seed,
    v.gatewayConfigSigPreimage(d, state.treeSize, keyId, item.leaf.hpkeConfigDigest, validFromSeq),
  );
  return item;
}

function makePollSeal(state, { epochNum = e, pollId = fill(32, 0x55), votes = [], voteCount = votes.length, seed = coord } = {}) {
  const item = buildItem(state, 'PollSeal', { epoch: epochNum, pollId, voteCount }, { sortedVotesDigest: votes });
  item.leaf.coordSig = signEd(
    seed,
    v.pollSealSigPreimage(d, state.treeSize, pollId, epochNum, voteCount, item.leaf.sortedVotesDigest),
  );
  return item;
}

function stateSummary(st) {
  return {
    treeSize: String(st.treeSize),
    rootHash: hex(st.rootHash),
    liveEpoch: st.liveEpoch === null ? null : String(st.liveEpoch),
    authSeq: String(st.authSeq),
    banCount: String(st.globalBans.length),
    moderationCount: String(st.moderationLog.size),
    gatewayConfigCount: String(st.gatewayConfigs.size),
  };
}

function serializeBlobsFromRefs(blobRefs) {
  const m = new Map();
  for (const [claimedHex, poolKey] of Object.entries(blobRefs ?? {})) {
    m.set(claimedHex, v.wireHex(blobPool.get(poolKey)));
  }
  return m;
}

// --- Build valid milestone prefixes across all 10 leaf classes ---
const prefixes = [];
const prefixStates = new Map();

function buildPrefix(name, baseName, builderFn) {
  const baseState = baseName ? prefixStates.get(baseName) : v.V2ClientState.fromGenesis(genesis, vectors.vkeys);
  let cur = baseState.clone();
  const rawSteps = [];
  const push = item => {
    const rawLeaf = v.encodeStateLeaf(item.leaf);
    const next = cur.applyLeaf(null, rawLeaf, {
      blobs: serializeBlobsFromRefs(item.blobRefs),
      aux_json: item.companions.aux_json,
    });
    cur.free();
    cur = next;
    rawSteps.push({
      leafClass: item.leafClassName,
      leafWireHex: hex(rawLeaf),
      blobRefs: item.blobRefs,
      auxJson: item.companions.aux_json ?? null,
    });
    return cur;
  };
  builderFn(cur, push);
  prefixes.push({ name, base: baseName, steps: rawSteps });
  prefixStates.set(name, cur);
  return cur;
}

const stInitial = buildPrefix('initial', null, () => {});
const stOpened = buildPrefix('opened', 'initial', (cur, push) => {
  push(makeOpen(cur));
});
const stLive = buildPrefix('live', 'opened', (cur, push) => {
  push(makeActivate(cur));
});

const joins = proofs.extra.map(extraJoin);
joins.splice(3, 0, standardJoin);
const stEnrolled = buildPrefix('enrolled', 'live', (cur, push) => {
  let s = cur;
  for (const join of joins) {
    s = push(makeSeal(s, [join]));
  }
});
const claimSeq = stEnrolled.treeSize;
const stClaimed = buildPrefix('claimed', 'enrolled', (cur, push) => {
  push(makeClaim(cur));
});
const personaPk = ed25519.getPublicKey(persona);
const personaPkHash = v.wireHex(v.digest(personaPk), 32);
const ct42 = await v.sealPersonaName(
  v.derivePersonaLogKey(boardKey, d, e),
  'alice',
  d,
  e,
  claimSeq,
  personaPkHash,
  fill(12, 1),
);
const stOps = buildPrefix('ops', 'claimed', (cur, push) => {
  let s = cur;
  for (const fn of [
    st => makeName(st, ct42, { claimSeq }),
    st => makeModAccept(st),
    st => makeGov(st, { kind: 'SetModeratorRoster', moderators: [moderator.public.ed25519] }),
    st => makeAdmission(st, { directoryId: 77n }),
    st => makeModeration(st, {
      kind: 'HideObject',
      epoch: String(e),
      object_kind: 'Post',
      object_id: 'ab'.repeat(32),
      reason: 'parity-hide',
    }, { signer: moderator, role: 'bound_moderator' }),
    st => makeGatewayConfig(st),
  ]) {
    s = push(fn(s));
  }
});

const targetClaim = stOps.claims.get(claimSeq);
const banSlot0 = BigInt(stOps.globalBans.length);
const banCertSig = hex(signEd(
  admin.secret.ed25519,
  v.banCertPreimage(d, e, claimSeq, targetClaim.tag, v.wireHex(targetClaim.pkHash, 32), banSlot0),
));
const prevWrap43 = await v.sealPrevKeyWrap(
  v.deriveBackchainWrapKey(boardKeyNext, d, e + 1n),
  boardKey,
  d,
  e + 1n,
  fill(12, 2),
);
const stGoverned = buildPrefix('governed', 'ops', (cur, push) => {
  let s = cur;
  for (const fn of [
    st => makeModeration(st, {
      kind: 'BanHandleTag',
      epoch: String(e),
      target_claim_log_seq: String(claimSeq),
      target_tag: String(targetClaim.tag),
      target_persona_pk_hash: targetClaim.pkHash,
      ban_cert_sig: banCertSig,
      reason: 'parity-ban',
    }),
    st => makeGov(st, {
      kind: 'SetTransport',
      mode: 'Ohttp',
      ohttp_relay_url: 'https://relay.example/ohttp',
      ohttp_gateway_key_digest: 'cc'.repeat(32),
    }),
    st => makeGov(st, {
      kind: 'SetWitnesses',
      new_witnesses: {
        witnesses: [{ name: 'witness1.example', pub_key: hex(ed25519.getPublicKey(witness1Seed)) }],
        threshold_k: '1',
      },
      freeze_tree_size: String(st.treeSize),
      prev_checkpoint_root: hex(st.rootHash),
    }),
    st => makeGov(st, {
      kind: 'SetRecoveryRoot',
      recovery_root_pk: recoveryAdmin.public,
    }),
    st => makeOpen(st, { prev_key_wrap: hex(prevWrap43) }),
    st => makeActivate(st),
  ]) {
    s = push(fn(s));
  }
});

const recoveryProposedAdminSet = {
  members: [{ signing: secondAdmin.public, admin_kem_pub: v.encodeBase64(fill(1216, 2)) }],
  threshold_m: '1',
  admin_notes_key_version: '2',
  admin_notes_key_hash: '11'.repeat(32),
};
function makeRecoveryPropose(state, { atSecs = 200000, signer = recoveryAdmin, adminSet = recoveryProposedAdminSet, nonce = nonceAt(state), authSeq = state.authSeq } = {}) {
  const msg = v.recoveryProposeSigPreimage(
    d,
    state.authSeq,
    nonce,
    v.wireHex(v.hashValue(adminSet), 32),
    atSecs,
  );
  return makeGov(state, {
    kind: 'RecoveryPropose',
    proposed_admin_set: adminSet,
    proposed_at_secs: String(atSecs),
    recovery_sig: v.signHybridValue(signer.secret, msg, new Uint8Array(32)),
  }, { nonce, authSeq, authMode: 'root' });
}
const stProposalItem = makeRecoveryPropose(stGoverned);
const proposalDigestHex = hex(stProposalItem.leaf.payloadDigest);
const stProposal = buildPrefix('proposal', 'governed', (_cur, push) => {
  push(makeRecoveryPropose(stGoverned));
});

// --- Helper to evaluate a case against WASM SDK ---
const cases = [];
const seenIds = new Set();
function recordCase(id, prefixName, leafClass, rawLeaf, blobRefs, auxJson) {
  assert.ok(!seenIds.has(id), `Duplicate corpus case id: ${id}`);
  seenIds.add(id);
  const st = prefixStates.get(prefixName);
  assert.ok(st, `Unknown prefix: ${prefixName}`);
  let expected;
  let errorMsg = '';
  let next = null;
  try {
    next = st.applyLeaf(null, rawLeaf, {
      blobs: serializeBlobsFromRefs(blobRefs),
      aux_json: auxJson ?? undefined,
    });
    expected = { verdict: 'ok', summary: stateSummary(next) };
  } catch (err) {
    errorMsg = err?.message || String(err);
    if (err instanceof v.V2AuditAlarm) {
      expected = { verdict: 'alarm', alarm: err.kind };
    } else {
      expected = { verdict: 'rejected' };
    }
  } finally {
    if (next) next.free();
  }
  cases.push({
    id,
    leafClass,
    prefix: prefixName,
    leafWireHex: hex(rawLeaf),
    blobRefs: blobRefs ?? {},
    auxJson: auxJson ?? null,
    expected,
  });
  if (id.endsWith('_ok')) {
    assert.equal(expected.verdict, 'ok', `Expected ok verdict for ${id}, got ${JSON.stringify(expected)} (${errorMsg})`);
  } else if (id.endsWith('_rejected')) {
    assert.equal(expected.verdict, 'rejected', `Expected rejected verdict for ${id}, got ${JSON.stringify(expected)} (${errorMsg})`);
  } else if (id.endsWith('_alarm')) {
    assert.equal(expected.verdict, 'alarm', `Expected alarm verdict for ${id}, got ${JSON.stringify(expected)} (${errorMsg})`);
  }
  return expected;
}

function addItemCase(id, prefixName, item, mutateRaw = null) {
  const raw = mutateRaw ? mutateRaw(v.encodeStateLeaf(item.leaf)) : v.encodeStateLeaf(item.leaf);
  return recordCase(id, prefixName, item.leafClassName, raw, item.blobRefs, item.companions.aux_json);
}

// --- Generate corpus cases systematically across all 10 leaf classes ---

// 1. Generic wire & header invariants across classes
{
  const pol = makeGov(stInitial, { kind: 'SetPolicy', ...stInitial.policy });
  const polRaw = v.encodeStateLeaf(pol.leaf);
  recordCase('wire_empty_rejected', 'initial', 'AuthorityGov', new Uint8Array(0), pol.blobRefs, pol.companions.aux_json);
  recordCase('wire_truncated_rejected', 'initial', 'AuthorityGov', polRaw.slice(0, 50), pol.blobRefs, pol.companions.aux_json);
  const trailing = new Uint8Array(polRaw.length + 1);
  trailing.set(polRaw);
  trailing[polRaw.length] = 0xff;
  recordCase('wire_trailing_byte_rejected', 'initial', 'AuthorityGov', trailing, pol.blobRefs, pol.companions.aux_json);
  const badClass = polRaw.slice();
  badClass[0] = 0x7f;
  recordCase('wire_unknown_class_rejected', 'initial', 'AuthorityGov', badClass, pol.blobRefs, pol.companions.aux_json);

  // Wrong log_seq / skewed type heads -> TypeHeadsStepMismatch
  addItemCase('hdr_wrong_log_seq_alarm', 'opened', pol);
  const polLive = makeGov(stLive, { kind: 'SetPolicy', ...stLive.policy });
  addItemCase('hdr_future_log_seq_alarm', 'initial', polLive);
  // Predecessor chain divergence (same size and class count, different predecessor chain_hash)
  const openPol = makeGov(stInitial, { kind: 'SetPolicy', ...stInitial.policy });
  const polBranch = stInitial.applyLeaf(null, v.encodeStateLeaf(openPol.leaf), openPol.companions);
  addItemCase('hdr_divergent_predecessor_alarm', 'opened', makeGov(polBranch, { kind: 'SetPolicy', ...polBranch.policy }));
  polBranch.free();
}

// 2. AuthorityGov: valid variants + negative rules
{
  addItemCase('gov_set_policy_ok', 'initial', makeGov(stInitial, { kind: 'SetPolicy', ...stInitial.policy }));
  addItemCase('gov_set_mod_roster_unbound_rejected', 'claimed', makeGov(stClaimed, { kind: 'SetModeratorRoster', moderators: [moderator.public.ed25519] }));
  addItemCase('gov_set_mod_roster_clear_ok', 'ops', makeGov(stOps, { kind: 'SetModeratorRoster', moderators: [] }));
  addItemCase('gov_set_admin_set_ok', 'initial', makeGov(stInitial, {
    kind: 'SetAdminSet',
    new_admin_set: {
      members: [
        { signing: admin.public, admin_kem_pub: keys.adminKemPub },
        { signing: secondAdmin.public, admin_kem_pub: v.encodeBase64(fill(1216, 2)) },
      ],
      threshold_m: '2',
      admin_notes_key_version: '2',
      admin_notes_key_hash: '22'.repeat(32),
    },
    open_epoch_key_wraps: [],
  }));
  addItemCase('gov_set_transport_ohttp_ok', 'ops', makeGov(stOps, {
    kind: 'SetTransport',
    mode: 'Ohttp',
    ohttp_relay_url: 'https://relay.example/ohttp',
    ohttp_gateway_key_digest: 'aa'.repeat(32),
  }));
  addItemCase('gov_set_transport_tor_ok', 'ops', makeGov(stOps, {
    kind: 'SetTransport',
    mode: 'Tor',
    ohttp_relay_url: null,
    ohttp_gateway_key_digest: null,
  }));
  addItemCase('gov_set_witnesses_ok', 'ops', makeGov(stOps, {
    kind: 'SetWitnesses',
    new_witnesses: {
      witnesses: [
        { name: 'w1.example', pub_key: hex(ed25519.getPublicKey(witness1Seed)) },
        { name: 'w2.example', pub_key: hex(ed25519.getPublicKey(witness2Seed)) },
      ],
      threshold_k: '2',
    },
    freeze_tree_size: String(stOps.treeSize),
    prev_checkpoint_root: hex(stOps.rootHash),
  }));
  addItemCase('gov_set_recovery_root_ok', 'ops', makeGov(stOps, { kind: 'SetRecoveryRoot', recovery_root_pk: recoveryAdmin.public }));
  addItemCase('gov_revoke_ban_ok', 'governed', makeGov(stGoverned, {
    kind: 'RevokeBan',
    target_ban_id: String(banSlot0),
    reason: 'parity-revoke-ban',
  }));
  addItemCase('gov_revoke_member_too_early_rejected', 'ops', makeGov(stOps, {
    kind: 'RevokeMember',
    target_directory_id_hash: '77',
    effective_epoch: String(e + 1n),
    reason: 'too-early',
  }));
  addItemCase('gov_revoke_member_ok', 'ops', makeGov(stOps, {
    kind: 'RevokeMember',
    target_directory_id_hash: '77',
    effective_epoch: String(e + 2n),
    reason: 'parity-revoke-member',
  }));
  addItemCase('gov_unrevoke_member_ok', 'ops', makeGov(stOps, {
    kind: 'UnrevokeMember',
    target_directory_id_hash: '77',
    effective_epoch: String(e + 2n),
    reason: 'parity-unrevoke',
  }));
  addItemCase('gov_recovery_propose_ok', 'governed', makeRecoveryPropose(stGoverned));
  addItemCase('gov_recovery_cancel_ok', 'proposal', makeGov(stProposal, {
    kind: 'RecoveryCancel',
    proposal_digest: proposalDigestHex,
    reason: 'parity-cancel',
  }, { authSeq: stProposal.authSeq, authMode: 'cancel' }));
  addItemCase('gov_recovery_cancel_wrong_digest_rejected', 'proposal', makeGov(stProposal, {
    kind: 'RecoveryCancel',
    proposal_digest: 'ff'.repeat(32),
    reason: 'bad-digest',
  }, { authSeq: stProposal.authSeq, authMode: 'cancel' }));
  addItemCase('gov_recovery_cancel_bad_signer_rejected', 'proposal', makeGov(stProposal, {
    kind: 'RecoveryCancel',
    proposal_digest: proposalDigestHex,
    reason: 'bad-signer',
  }, { authSeq: stProposal.authSeq, authMode: 'cancel', signer: rogueAdmin }));
  function makeRecoveryCheckpointNote(state, tsSec) {
    const body = new v.CheckpointBody(state.origin, state.treeSize, state.rootHash);
    const signatures = [
      v.signCheckpointEd25519(state.origin, coord, body),
      v.signCosignatureV1('witness1.example', witness1Seed, tsSec, body),
    ];
    return v.formatSignedNote({ body: body.formatBody(), signatures });
  }
  const witnessedRecoveryCheckpoints = {
    covering_proposal: makeRecoveryCheckpointNote(stProposal, 200000),
    before_execution: makeRecoveryCheckpointNote(stProposal, 200000 + 1_209_600),
  };
  addItemCase('gov_recovery_execute_ok', 'proposal', makeGov(stProposal, {
    kind: 'RecoveryExecute',
    proposal_digest: proposalDigestHex,
    executed_at_secs: String(200000 + 1_209_600),
    checkpoints: witnessedRecoveryCheckpoints,
  }, { authMode: 'execute' }));
  addItemCase('gov_recovery_execute_missing_checkpoints_rejected', 'proposal', makeGov(stProposal, {
    kind: 'RecoveryExecute',
    proposal_digest: proposalDigestHex,
    executed_at_secs: String(200000 + 1_209_600),
    checkpoints: null,
  }, { authMode: 'execute' }));
  addItemCase('gov_recovery_execute_before_lock_rejected', 'proposal', makeGov(stProposal, {
    kind: 'RecoveryExecute',
    proposal_digest: proposalDigestHex,
    executed_at_secs: String(200000 + 1_209_599),
    checkpoints: {
      covering_proposal: makeRecoveryCheckpointNote(stProposal, 200000),
      before_execution: makeRecoveryCheckpointNote(stProposal, 200000 + 1_209_599),
    },
  }, { authMode: 'execute' }));
  addItemCase('gov_recovery_execute_wrong_digest_rejected', 'proposal', makeGov(stProposal, {
    kind: 'RecoveryExecute',
    proposal_digest: 'ff'.repeat(32),
    executed_at_secs: String(200000 + 1_209_600),
    checkpoints: witnessedRecoveryCheckpoints,
  }, { authMode: 'execute' }));
  addItemCase('gov_recovery_execute_without_proposal_rejected', 'governed', makeGov(stGoverned, {
    kind: 'RecoveryExecute',
    proposal_digest: proposalDigestHex,
    executed_at_secs: String(200000 + 1_209_600),
    checkpoints: witnessedRecoveryCheckpoints,
  }, { authMode: 'execute' }));
  // Additional Policy / Gov / Mod / Claim / GW / Poll checks (>= 150 total cases)
  addItemCase('gov_policy_lead_min_gt_max_rejected', 'initial', makeGov(stInitial, {
    kind: 'SetPolicy',
    ...stInitial.policy,
    open_epoch_lead_secs_min: '100',
    open_epoch_lead_secs_max: '10',
  }));
  addItemCase('gov_policy_pow_bits_too_low_rejected', 'initial', makeGov(stInitial, {
    kind: 'SetPolicy',
    ...stInitial.policy,
    pow_bits_default: '1',
  }));
  addItemCase('gov_policy_pow_bits_too_high_rejected', 'initial', makeGov(stInitial, {
    kind: 'SetPolicy',
    ...stInitial.policy,
    pow_bits_default: '99',
  }));
  addItemCase('gov_witness_dup_name_rejected', 'ops', makeGov(stOps, {
    kind: 'SetWitnesses',
    new_witnesses: {
      witnesses: [
        { name: 'dup.example', pub_key: hex(ed25519.getPublicKey(witness1Seed)) },
        { name: 'dup.example', pub_key: hex(ed25519.getPublicKey(witness2Seed)) },
      ],
      threshold_k: '1',
    },
    freeze_tree_size: String(stOps.treeSize),
    prev_checkpoint_root: hex(stOps.rootHash),
  }));
  addItemCase('gov_witness_dup_key_rejected', 'ops', makeGov(stOps, {
    kind: 'SetWitnesses',
    new_witnesses: {
      witnesses: [
        { name: 'w1.example', pub_key: hex(ed25519.getPublicKey(witness1Seed)) },
        { name: 'w2.example', pub_key: hex(ed25519.getPublicKey(witness1Seed)) },
      ],
      threshold_k: '1',
    },
    freeze_tree_size: String(stOps.treeSize),
    prev_checkpoint_root: hex(stOps.rootHash),
  }));
  addItemCase('gov_admin_dup_key_rejected', 'initial', makeGov(stInitial, {
    kind: 'SetAdminSet',
    new_admin_set: {
      members: [
        { signing: admin.public, admin_kem_pub: keys.adminKemPub },
        { signing: admin.public, admin_kem_pub: keys.adminKemPub },
      ],
      threshold_m: '2',
      admin_notes_key_version: '1',
      admin_notes_key_hash: '00'.repeat(32),
    },
    open_epoch_key_wraps: [],
  }));
  addItemCase('gov_admin_zero_threshold_rejected', 'initial', makeGov(stInitial, {
    kind: 'SetAdminSet',
    new_admin_set: {
      members: [{ signing: admin.public, admin_kem_pub: keys.adminKemPub }],
      threshold_m: '0',
      admin_notes_key_version: '1',
      admin_notes_key_hash: '00'.repeat(32),
    },
    open_epoch_key_wraps: [],
  }));
  addItemCase('gov_transport_direct_with_relay_rejected', 'ops', makeGov(stOps, {
    kind: 'SetTransport',
    mode: 'Direct',
    ohttp_relay_url: 'https://relay.example/ohttp',
    ohttp_gateway_key_digest: null,
  }));
  addItemCase('gov_revoke_member_zero_id_rejected', 'ops', makeGov(stOps, {
    kind: 'RevokeMember',
    target_directory_id_hash: '0',
    effective_epoch: String(e + 1n),
    reason: 'zero-id',
  }));
  addItemCase('gov_set_mod_roster_dup_rejected', 'claimed', makeGov(stClaimed, {
    kind: 'SetModeratorRoster',
    moderators: [moderator.public.ed25519, moderator.public.ed25519],
  }));
  addItemCase('gov_set_checkpoint_key_migration_ok', 'ops', makeGov(stOps, {
    kind: 'SetCheckpointKey',
    new_coord_checkpoint_pk: hex(ed25519.getPublicKey(coord2)),
    audited_prefix_size: String(stOps.treeSize),
    audited_prefix_root: hex(stOps.rootHash),
    migration_reason: 'parity-rotation',
  }, { newOrigin: 'parity-migrated-log' }));

  // Negative AuthorityGov rules
  {
    const g = makeGov(stOpened, { kind: 'SetPolicy', ...stOpened.policy }, { expected: 0n });
    addItemCase('gov_stale_auth_seq_rejected', 'opened', g);
  }
  {
    const g = makeGov(stOpened, { kind: 'SetPolicy', ...stOpened.policy }, { authSeq: 99n });
    addItemCase('gov_future_auth_seq_rejected', 'opened', g);
  }
  {
    const usedNonce = v.wireHex('00'.repeat(15) + '01', 16);
    addItemCase('gov_repeated_nonce_rejected', 'opened', makeGov(stOpened, { kind: 'SetPolicy', ...stOpened.policy }, { nonce: usedNonce }));
  }
  {
    const g = makeGov(stInitial, { kind: 'SetPolicy', ...stInitial.policy });
    const ed = g.companions.aux_json[1].signatures[0].signature.ed25519;
    g.companions.aux_json[1].signatures[0].signature.ed25519 = (ed.startsWith('00') ? '01' : '00') + ed.slice(2);
    addItemCase('gov_bad_ed25519_sig_rejected', 'initial', g);
  }
  {
    const g = makeGov(stInitial, { kind: 'SetPolicy', ...stInitial.policy });
    const pq = g.companions.aux_json[1].signatures[0].signature.mldsa65;
    g.companions.aux_json[1].signatures[0].signature.mldsa65 = (pq.startsWith('00') ? '01' : '00') + pq.slice(2);
    addItemCase('gov_bad_mldsa65_sig_rejected', 'initial', g);
  }
  {
    const g = makeGov(stInitial, { kind: 'SetPolicy', ...stInitial.policy });
    g.companions.aux_json[1].signatures = [];
    addItemCase('gov_empty_quorum_rejected', 'initial', g);
  }
  {
    const g = makeGov(stInitial, { kind: 'SetPolicy', ...stInitial.policy }, { signer: rogueAdmin, signerIndex: '9' });
    addItemCase('gov_unknown_signer_index_rejected', 'initial', g);
  }
  {
    const g = makeGov(stInitial, { kind: 'SetPolicy', ...stInitial.policy });
    const digestHex = hex(g.leaf.payloadDigest);
    g.blobRefs[digestHex] = putBlob(v.canonical(null));
    addItemCase('gov_payload_digest_mismatch_rejected', 'initial', g);
  }
  {
    const g = makeGov(stInitial, { kind: 'SetPolicy', ...stInitial.policy });
    g.blobRefs = {};
    addItemCase('gov_missing_payload_blob_rejected', 'initial', g);
  }
  {
    const g = makeGov(stInitial, { kind: 'SetPolicy', ...stInitial.policy });
    g.companions.aux_json = null;
    addItemCase('gov_missing_aux_rejected', 'initial', g);
  }
  {
    const g = makeGov(stInitial, { kind: 'SetPolicy', ...stInitial.policy });
    const wrongKind = cloneItem(g);
    wrongKind.leaf.kind = v.AuthorityGovKind.OpenEpoch;
    addItemCase('gov_kind_mismatch_rejected', 'initial', wrongKind);
  }
  {
    const g = makeGov(stInitial, {
      kind: 'SetAdminSet',
      new_admin_set: {
        members: [{ signing: admin.public, admin_kem_pub: keys.adminKemPub }],
        threshold_m: '2',
        admin_notes_key_version: '1',
        admin_notes_key_hash: '00'.repeat(32),
      },
      open_epoch_key_wraps: [],
    });
    addItemCase('gov_admin_threshold_gt_members_rejected', 'initial', g);
  }
  {
    const g = makeGov(stOps, {
      kind: 'SetWitnesses',
      new_witnesses: {
        witnesses: [{ name: 'w1.example', pub_key: hex(ed25519.getPublicKey(witness1Seed)) }],
        threshold_k: '2',
      },
      freeze_tree_size: String(stOps.treeSize),
      prev_checkpoint_root: hex(stOps.rootHash),
    });
    addItemCase('gov_witness_threshold_gt_count_rejected', 'ops', g);
  }
  {
    const g = makeGov(stOps, {
      kind: 'SetTransport',
      mode: 'Ohttp',
      ohttp_relay_url: null,
      ohttp_gateway_key_digest: null,
    });
    addItemCase('gov_ohttp_missing_relay_rejected', 'ops', g);
  }
  {
    addItemCase('gov_revoke_missing_ban_rejected', 'governed', makeGov(stGoverned, {
      kind: 'RevokeBan',
      target_ban_id: '999999',
      reason: 'missing-ban',
    }));
  }
  {
    addItemCase('gov_migration_wrong_root_alarm', 'ops', makeGov(stOps, {
      kind: 'SetCheckpointKey',
      new_coord_checkpoint_pk: hex(ed25519.getPublicKey(coord2)),
      audited_prefix_size: String(stOps.treeSize),
      audited_prefix_root: 'ff'.repeat(32),
      migration_reason: 'bad-root',
    }, { newOrigin: 'parity-migrated-log' }));
  }
  {
    addItemCase('gov_set_checkpoint_key_same_origin_ok', 'ops', makeGov(stOps, {
      kind: 'SetCheckpointKey',
      new_coord_checkpoint_pk: hex(ed25519.getPublicKey(coord2)),
      audited_prefix_size: String(stOps.treeSize),
      audited_prefix_root: hex(stOps.rootHash),
      migration_reason: 'same-origin-key-rotation',
    }));
    addItemCase('gov_migration_empty_origin_rejected', 'ops', makeGov(stOps, {
      kind: 'SetCheckpointKey',
      new_coord_checkpoint_pk: hex(ed25519.getPublicKey(coord2)),
      audited_prefix_size: String(stOps.treeSize),
      audited_prefix_root: hex(stOps.rootHash),
      migration_reason: 'empty-origin',
    }, { newOrigin: '' }));
  }
  {
    const g = makeGov(stOps, {
      kind: 'SetCheckpointKey',
      new_coord_checkpoint_pk: hex(ed25519.getPublicKey(coord2)),
      audited_prefix_size: String(stOps.treeSize),
      audited_prefix_root: hex(stOps.rootHash),
      migration_reason: 'bad-origin-sig',
    }, { newOrigin: 'parity-migrated-log' });
    const ed = g.companions.aux_json[3].signatures[0].signature.ed25519;
    g.companions.aux_json[3].signatures[0].signature.ed25519 = (ed.startsWith('00') ? '01' : '00') + ed.slice(2);
    addItemCase('gov_migration_bad_origin_sig_rejected', 'ops', g);
  }
  {
    addItemCase('gov_recovery_propose_without_root_rejected', 'ops', makeRecoveryPropose(stOps));
    addItemCase('gov_recovery_propose_bad_signer_rejected', 'governed', makeRecoveryPropose(stGoverned, { signer: rogueAdmin }));
  }

  // OpenEpoch variants and negative checks
  addItemCase('open_epoch_ok_at_initial', 'initial', makeOpen(stInitial));
  addItemCase('open_wrong_epoch_num_rejected', 'initial', makeOpen(stInitial, { epoch: String(e + 1n) }));
  addItemCase('open_duplicate_epoch_rejected', 'opened', makeOpen(stOpened, { epoch: String(e) }));
  addItemCase('open_bad_audit_root_alarm', 'initial', makeOpen(stInitial, { audit_checkpoint_root: '01'.repeat(32) }));
  addItemCase('open_bad_audit_size_rejected', 'opened', makeOpen(stOpened, { audit_checkpoint_size: '99' }));
  addItemCase('open_bad_audit_note_digest_rejected', 'initial', makeOpen(stInitial, { audit_note_digest: '01'.repeat(32) }));
  addItemCase('open_bad_bans_rejected', 'initial', makeOpen(stInitial, { ban_entries: [], ban_list_digest: v.banListDigest([]) }));
  addItemCase('open_wrong_admission_cutoff_rejected', 'initial', makeOpen(stInitial, { admission_cutoff_seq: '99' }));
  addItemCase('open_missing_prev_key_wrap_next_epoch_rejected', 'ops', makeOpen(stOps, { prev_key_wrap: null }));
  addItemCase('open_unequal_base_root_rejected', 'initial', makeOpen(stInitial, {}, { base: 123n }));
  addItemCase('open_lead_time_above_max_rejected', 'initial', makeOpen(stInitial, { opens_at_secs: '9999999' }));
}

// 3. EpochActivate: valid + alarm/rejection variants
{
  addItemCase('activate_epoch_ok', 'opened', makeActivate(stOpened));
  {
    const a = makeActivate(stOpened);
    a.leaf.coordSig[0] ^= 1;
    addItemCase('activate_bad_coord_sig_alarm', 'opened', a);
  }
  addItemCase('activate_unopened_epoch_alarm', 'opened', makeActivate(stOpened, { epochNum: e + 5n }));
  addItemCase('activate_already_live_epoch_alarm', 'live', makeActivate(stLive, { epochNum: e }));
  addItemCase('activate_wrong_coord_key_alarm', 'opened', makeActivate(stOpened, { seed: coord2 }));
  {
    const a = makeActivate(stOpened);
    a.companions.aux_json = ['stray'];
    addItemCase('activate_stray_aux_alarm', 'opened', a);
  }
  {
    const a = makeActivate(stOpened);
    const badDigest = putBlob(new Uint8Array([1, 2, 3]));
    a.blobRefs[badDigest] = badDigest;
    addItemCase('activate_unused_blob_ok', 'opened', a);
  }
}

// 4. EnrollmentSeal: valid + Groth16 + ban-chunk + coordinator alarm variants
{
  addItemCase('seal_valid_ok', 'live', makeSeal(stLive, [joins[0]]));
  addItemCase('seal_missing_vkeys_handled_in_sdk', 'opened', makeSeal(stOpened, [joins[0]])); // unavailable epoch -> InvalidEnrollmentSeal
  {
    const s = makeSeal(stLive, [joins[0]]);
    s.leaf.coordSig[0] ^= 1;
    addItemCase('seal_bad_coord_sig_alarm', 'live', s);
  }
  addItemCase('seal_wrong_merkle_root_alarm', 'live', makeSeal(stLive, [joins[0]], { merkleRootE: 1234567n }));
  addItemCase('seal_wrong_batch_count_alarm', 'live', makeSeal(stLive, [joins[0]], { batchCount: 2 }));
  {
    const s = makeSeal(stLive, [{ ...joins[0], proof: standardJoin.proof }]);
    addItemCase('seal_mismatched_groth16_proof_alarm', 'live', s);
  }
  {
    const badChunk = structuredClone(joins[0]);
    badChunk.ban_chunks[0].proof = proofs.extra[1].chunk;
    addItemCase('seal_mismatched_ban_chunk_alarm', 'live', makeSeal(stLive, [badChunk]));
  }
  addItemCase('seal_duplicate_link_tag_alarm', 'enrolled', makeSeal(stEnrolled, [standardJoin]));
  {
    const s = makeSeal(stLive, [joins[0]]);
    s.blobRefs = {};
    addItemCase('seal_missing_batch_blob_alarm', 'live', s);
  }
  {
    const s = makeSeal(stLive, [joins[0]]);
    const dHex = hex(s.leaf.batchDigest);
    s.blobRefs[dHex] = putBlob(v.canonical(null));
    addItemCase('seal_corrupted_batch_blob_alarm', 'live', s);
  }
  {
    const s = makeSeal(stLive, [joins[0]]);
    s.companions.aux_json = ['stray'];
    addItemCase('seal_stray_aux_alarm', 'live', s);
  }
  {
    const s = makeSeal(stLive, []);
    addItemCase('seal_empty_batch_alarm', 'live', s);
  }
  {
    const badR = { ...joins[0], r_root: '999' };
    addItemCase('seal_wrong_r_root_alarm', 'live', makeSeal(stLive, [badR]));
  }
  addItemCase('seal_closed_epoch_alarm', 'governed', makeSeal(stGoverned, [standardJoin], { epochNum: e }));
}

// 5. PersonaClaim: valid + Groth16 + slot/root/nullifier/signature variants
{
  const dupClaimSpec = vectors.extraProofs.claim0DuplicateNullifier;
  const dupProof = {
    ...primaryClaim,
    proof: dupClaimSpec.compact,
    ban_chunks: dupClaimSpec.ban_chunks,
    claim_gate_inputs: { ...primaryClaim.claim_gate_inputs, link_tag_l: dupClaimSpec.publicSignals[9] },
  };
  const secondClaimSeed = competitorSeed;
  const competitorProof = structuredClone(primaryClaim);
  const comp = proofs.competitor;
  for (const [i, k] of ['tag_nonce', 'persona_tag', 'nullifier', 'link_tag_l', 'persona_pk_field'].entries()) {
    competitorProof.claim_gate_inputs[k] = comp.inputs[i];
  }
  competitorProof.proof = comp.proof;
  competitorProof.ban_chunks[0].proof = comp.chunk;

  addItemCase('claim_primary_ok', 'enrolled', makeClaim(stEnrolled));
  addItemCase('claim_competitor_second_persona_ok', 'claimed', makeClaim(stClaimed, { proof: competitorProof, seed: secondClaimSeed }));
  {
    const c = makeClaim(stEnrolled);
    c.leaf.personaSig[0] ^= 1;
    addItemCase('claim_bad_persona_sig_rejected', 'enrolled', c);
  }
  addItemCase('claim_signed_by_wrong_key_rejected', 'enrolled', makeClaim(stEnrolled, { seed: coord }));
  addItemCase('claim_wrong_groth16_proof_rejected', 'enrolled', makeClaim(stEnrolled, {
    proof: { ...primaryClaim, proof: standardJoin.proof },
    inputsObj: primaryClaim.claim_gate_inputs,
  }));
  addItemCase('claim_duplicate_nullifier_rejected', 'claimed', makeClaim(stClaimed, { proof: dupProof }));
  {
    const roots = stEnrolled.epochRecord(e).sealRoots;
    addItemCase('claim_expired_seal_root_rejected', 'enrolled', makeClaim(stEnrolled, { overrideFields: { merkleRootE: roots.at(-4) } }));
  }
  for (const field of ['slot', 'kem_pub_field', 'persona_pk_field', 'persona_tag', 'tag_nonce', 'link_tag_l']) {
    const pBad = structuredClone(primaryClaim);
    pBad.claim_gate_inputs[field] = String(BigInt(pBad.claim_gate_inputs[field]) + 1n);
    addItemCase(`claim_mismatched_${field}_rejected`, 'enrolled', makeClaim(stEnrolled, { proof: pBad, inputsObj: primaryClaim.claim_gate_inputs }));
  }
  addItemCase('claim_before_epoch_live_rejected', 'opened', makeClaim(stOpened));
  addItemCase('claim_closed_epoch_rejected', 'governed', makeClaim(stGoverned, { epochNum: e }));
  {
    const c = makeClaim(stEnrolled);
    c.blobRefs = {};
    addItemCase('claim_missing_blob_rejected', 'enrolled', c);
  }
  {
    const c = makeClaim(stEnrolled);
    c.companions.aux_json = { extra: true };
    addItemCase('claim_stray_aux_rejected', 'enrolled', c);
  }
}

// 6. PersonaName: valid lengths + boundary + auth + replay rules
{
  addItemCase('name_min_len_28_ok', 'claimed', makeName(stClaimed, fill(28, 1), { claimSeq }));
  addItemCase('name_max_len_256_ok', 'claimed', makeName(stClaimed, fill(256, 1), { claimSeq }));
  addItemCase('name_too_short_27_rejected', 'claimed', makeName(stClaimed, fill(27, 1), { claimSeq }));
  addItemCase('name_too_long_257_rejected', 'claimed', makeName(stClaimed, fill(257, 1), { claimSeq }));
  addItemCase('name_already_named_rejected', 'ops', makeName(stOps, fill(32, 2), { claimSeq }));
  addItemCase('name_nonexistent_claim_seq_rejected', 'claimed', makeName(stClaimed, fill(32, 1), { claimSeq: 999n }));
  addItemCase('name_wrong_epoch_rejected', 'claimed', makeName(stClaimed, fill(32, 1), { claimSeq, epochNum: e + 1n }));
  addItemCase('name_wrong_signer_rejected', 'claimed', makeName(stClaimed, fill(32, 1), { claimSeq, seed: competitorSeed }));
  {
    const n = makeName(stClaimed, fill(32, 1), { claimSeq });
    n.leaf.personaSig[0] ^= 1;
    addItemCase('name_bad_persona_sig_rejected', 'claimed', n);
  }
  {
    const n = makeName(stClaimed, fill(32, 1), { claimSeq });
    n.blobRefs = {};
    addItemCase('name_missing_blob_rejected', 'claimed', n);
  }
  {
    const n = makeName(stClaimed, fill(32, 1), { claimSeq });
    n.companions.aux_json = 'unexpected';
    addItemCase('name_stray_aux_rejected', 'claimed', n);
  }
}

// 7. ModAccept: valid + hybrid sig + aux + persona sig variants
{
  addItemCase('mod_accept_ok', 'claimed', makeModAccept(stClaimed));
  addItemCase('mod_accept_second_mod_ok', 'claimed', makeModAccept(stClaimed, { mod: moderator2 }));
  {
    const m = makeModAccept(stClaimed);
    m.leaf.personaSig[0] ^= 1;
    addItemCase('mod_accept_bad_persona_sig_rejected', 'claimed', m);
  }
  addItemCase('mod_accept_wrong_persona_key_rejected', 'claimed', makeModAccept(stClaimed, { personaSeed: competitorSeed }));
  {
    const m = makeModAccept(stClaimed);
    const sigBlob = m.companions.blobs.get(hex(m.leaf.modSigsDigest));
    const parsedSig = JSON.parse(new TextDecoder().decode(sigBlob));
    parsedSig.ed25519 = (parsedSig.ed25519.startsWith('00') ? '01' : '00') + parsedSig.ed25519.slice(2);
    m.blobRefs[hex(m.leaf.modSigsDigest)] = putBlob(v.canonical(parsedSig));
    addItemCase('mod_accept_bad_mod_ed25519_sig_rejected', 'claimed', m);
  }
  {
    const m = makeModAccept(stClaimed);
    const sigBlob = m.companions.blobs.get(hex(m.leaf.modSigsDigest));
    const parsedSig = JSON.parse(new TextDecoder().decode(sigBlob));
    parsedSig.mldsa65 = (parsedSig.mldsa65.startsWith('00') ? '01' : '00') + parsedSig.mldsa65.slice(2);
    m.blobRefs[hex(m.leaf.modSigsDigest)] = putBlob(v.canonical(parsedSig));
    addItemCase('mod_accept_bad_mod_mldsa65_sig_rejected', 'claimed', m);
  }
  addItemCase('mod_accept_missing_aux_rejected', 'claimed', makeModAccept(stClaimed, { auxOverride: null }));
  addItemCase('mod_accept_wrong_persona_pk_hex_aux_rejected', 'claimed', makeModAccept(stClaimed, { auxOverride: hex(ed25519.getPublicKey(competitorSeed)) }));
  addItemCase('mod_accept_non_hex_aux_rejected', 'claimed', makeModAccept(stClaimed, { auxOverride: 'not-hex' }));
}

// 8. Admission: InviteClaim + DirectQr + replay + sig + zero/repeat ID
{
  addItemCase('admission_direct_qr_ok', 'live', makeAdmission(stLive, { admitKind: v.AdmitKind.DirectQr, directoryId: 77n }));
  addItemCase('admission_invite_claim_ok', 'live', makeAdmission(stLive, { admitKind: v.AdmitKind.InviteClaim, directoryId: 88n, code: fill(32, 0xaa) }));
  addItemCase('admission_duplicate_id_rejected', 'ops', makeAdmission(stOps, { directoryId: 77n }));
  addItemCase('admission_zero_id_rejected', 'live', makeAdmission(stLive, { directoryId: 0n }));
  addItemCase('admission_bad_signer_rejected', 'live', makeAdmission(stLive, { directoryId: 78n, signerSeed: coord }));
  addItemCase('admission_unknown_admin_pk_rejected', 'live', makeAdmission(stLive, {
    directoryId: 79n,
    signerSeed: rogueAdmin.secret.ed25519,
    adminPkHex: rogueAdmin.public.ed25519,
  }));
  addItemCase('admission_zero_valid_epochs_rejected', 'live', makeAdmission(stLive, { directoryId: 80n, validEpochs: 0n }));
  addItemCase('admission_while_epoch_opened_ok', 'opened', makeAdmission(stOpened, { directoryId: 81n }));
  addItemCase('admission_expired_mint_epoch_rejected', 'governed', makeAdmission(stGoverned, { directoryId: 81n, epochNum: e, validEpochs: 1n }));
  addItemCase('admission_mint_below_first_epoch_rejected', 'initial', makeAdmission(stInitial, { directoryId: 81n, epochNum: e - 1n }));
  {
    const a = makeAdmission(stLive, { directoryId: 85n });
    a.blobRefs[hex(a.leaf.certDigest)] = putBlob(v.canonical({ bad: true }));
    addItemCase('admission_corrupted_cert_blob_rejected', 'live', a);
  }
  {
    const a = makeAdmission(stLive, { directoryId: 82n });
    a.leaf.admitKind = v.AdmitKind.InviteClaim;
    addItemCase('admission_admit_kind_mismatch_rejected', 'live', a);
  }
  {
    const a = makeAdmission(stLive, { directoryId: 83n });
    a.blobRefs = {};
    addItemCase('admission_missing_cert_blob_rejected', 'live', a);
  }
  {
    const a = makeAdmission(stLive, { directoryId: 84n });
    a.companions.aux_json = ['unexpected'];
    addItemCase('admission_stray_aux_rejected', 'live', a);
  }
}

// 9. Moderation: all 6 kinds + cap + mod/admin auth + ban cert + nonce
{
  const objId2 = '22'.repeat(32);
  addItemCase('mod_hide_admin_ok', 'claimed', makeModeration(stClaimed, {
    kind: 'HideObject', epoch: String(e), object_kind: 'Post', object_id: objId2, reason: 'hide-ok',
  }));
  addItemCase('mod_unhide_admin_ok', 'ops', makeModeration(stOps, {
    kind: 'UnhideObject', epoch: String(e), object_kind: 'Post', object_id: 'ab'.repeat(32), reason: 'unhide-ok',
  }));
  addItemCase('mod_mute_admin_ok', 'ops', makeModeration(stOps, {
    kind: 'MutePersona', epoch: String(e), target_persona_pk: hex(personaPk), target_claim_log_seq: String(claimSeq), reason: 'mute-ok',
  }));
  addItemCase('mod_unmute_admin_ok', 'ops', makeModeration(stOps, {
    kind: 'UnmutePersona', epoch: String(e), target_persona_pk: hex(personaPk), target_claim_log_seq: String(claimSeq), reason: 'unmute-ok',
  }));
  addItemCase('mod_set_badge_ok', 'ops', makeModeration(stOps, {
    kind: 'SetHandleBadge', epoch: String(e), target_claim_log_seq: String(claimSeq), badge_label: { Set: 'Steward' },
  }));
  addItemCase('mod_clear_badge_ok', 'ops', makeModeration(stOps, {
    kind: 'SetHandleBadge', epoch: String(e), target_claim_log_seq: String(claimSeq), badge_label: 'Clear',
  }));
  addItemCase('mod_badge_unknown_claim_rejected', 'ops', makeModeration(stOps, {
    kind: 'SetHandleBadge', epoch: String(e), target_claim_log_seq: '9999', badge_label: { Set: 'Steward' },
  }));
  addItemCase('mod_badge_empty_label_rejected', 'ops', makeModeration(stOps, {
    kind: 'SetHandleBadge', epoch: String(e), target_claim_log_seq: String(claimSeq), badge_label: { Set: '' },
  }));
  addItemCase('mod_mute_unknown_claim_rejected', 'ops', makeModeration(stOps, {
    kind: 'MutePersona', epoch: String(e), target_persona_pk: hex(personaPk), target_claim_log_seq: '9999', reason: 'missing-claim',
  }));
  addItemCase('mod_moderator_cannot_ban_rejected', 'ops', makeModeration(stOps, {
    kind: 'BanHandleTag',
    epoch: String(e),
    target_claim_log_seq: String(claimSeq),
    target_tag: String(targetClaim.tag),
    target_persona_pk_hash: targetClaim.pkHash,
    ban_cert_sig: banCertSig,
    reason: 'mod-ban',
  }, { signer: moderator, role: 'bound_moderator' }));
  addItemCase('mod_cap_exceeded_bound_mod_rejected', 'ops', makeModeration(stOps, {
    kind: 'HideObject', epoch: String(e), object_kind: 'Post', object_id: objId2, reason: 'over-cap',
  }, { signer: moderator, role: 'bound_moderator' }));
  addItemCase('mod_unbound_moderator_rejected', 'ops', makeModeration(stOps, {
    kind: 'HideObject', epoch: String(e), object_kind: 'Post', object_id: objId2, reason: 'rogue-mod',
  }, { signer: moderatorRogue, role: 'bound_moderator' }));
  addItemCase('mod_ban_bad_cert_sig_rejected', 'claimed', makeModeration(stClaimed, {
    kind: 'BanHandleTag',
    epoch: String(e),
    target_claim_log_seq: String(claimSeq),
    target_tag: String(stClaimed.claims.get(claimSeq).tag),
    target_persona_pk_hash: stClaimed.claims.get(claimSeq).pkHash,
    ban_cert_sig: '00'.repeat(64),
    reason: 'bad-ban-cert',
  }));
  {
    const m = makeModeration(stOps, {
      kind: 'HideObject', epoch: String(e), object_kind: 'Post', object_id: objId2, reason: 'bad-ed',
    });
    const ed = m.companions.aux_json[1].signature.ed25519;
    m.companions.aux_json[1].signature.ed25519 = (ed.startsWith('00') ? '01' : '00') + ed.slice(2);
    addItemCase('mod_bad_ed25519_rejected', 'ops', m);
  }
  {
    const m = makeModeration(stOps, {
      kind: 'HideObject', epoch: String(e), object_kind: 'Post', object_id: objId2, reason: 'bad-pq',
    });
    const pq = m.companions.aux_json[1].signature.mldsa65;
    m.companions.aux_json[1].signature.mldsa65 = (pq.startsWith('00') ? '01' : '00') + pq.slice(2);
    addItemCase('mod_bad_mldsa65_rejected', 'ops', m);
  }
  addItemCase('mod_missing_aux_rejected', 'ops', makeModeration(stOps, {
    kind: 'HideObject', epoch: String(e), object_kind: 'Post', object_id: objId2, reason: 'no-aux',
  }, { auxOverride: null }));
  addItemCase('mod_wrong_epoch_rejected', 'ops', makeModeration(stOps, {
    kind: 'HideObject', epoch: String(e + 9n), object_kind: 'Post', object_id: objId2, reason: 'bad-epoch',
  }));
}

// 10. GatewayConfig: valid + coord sig + mismatch + stray aux
{
  const newId = v.wireHex('1122334455667788', 8);
  addItemCase('gw_valid_ok', 'ops', makeGatewayConfig(stOps, { keyId: newId }));
  {
    const gw = makeGatewayConfig(stOps, { keyId: newId });
    gw.leaf.coordSig[0] ^= 1;
    addItemCase('gw_bad_coord_sig_rejected', 'ops', gw);
  }
  addItemCase('gw_wrong_coord_key_rejected', 'ops', makeGatewayConfig(stOps, { keyId: newId, seed: coord2 }));
  addItemCase('gw_payload_key_id_mismatch_rejected', 'ops', makeGatewayConfig(stOps, {
    keyId: newId,
    payloadOverrides: { key_id: 'ff'.repeat(8) },
  }));
  addItemCase('gw_payload_valid_from_mismatch_rejected', 'ops', makeGatewayConfig(stOps, {
    keyId: newId,
    payloadOverrides: { valid_from_seq: '999' },
  }));
  addItemCase('gw_empty_hpke_rejected', 'ops', makeGatewayConfig(stOps, { keyId: newId, hpkeBytes: new Uint8Array(0) }));
  {
    const gw = makeGatewayConfig(stOps, { keyId: newId });
    gw.blobRefs = {};
    addItemCase('gw_missing_blob_rejected', 'ops', gw);
  }
  {
    const gw = makeGatewayConfig(stOps, { keyId: newId });
    gw.companions.aux_json = ['stray'];
    addItemCase('gw_stray_aux_rejected', 'ops', gw);
  }
}

// 11. PollSeal: valid empty + valid votes + bad tally/epoch/sig/stray aux -> InvalidPollSeal
{
  addItemCase('poll_empty_closed_epoch_ok', 'governed', makePollSeal(stGoverned, { epochNum: e }));
  {
    const ps = makePollSeal(stGoverned, { epochNum: e });
    ps.leaf.coordSig[0] ^= 1;
    addItemCase('poll_bad_coord_sig_alarm', 'governed', ps);
  }
  addItemCase('poll_still_live_epoch_alarm', 'ops', makePollSeal(stOps, { epochNum: e }));
  addItemCase('poll_wrong_vote_count_alarm', 'governed', makePollSeal(stGoverned, { epochNum: e, voteCount: 1 }));
  {
    const ps = makePollSeal(stGoverned, { epochNum: e });
    ps.blobRefs = {};
    addItemCase('poll_missing_votes_blob_alarm', 'governed', ps);
  }
  {
    const ps = makePollSeal(stGoverned, { epochNum: e });
    ps.blobRefs[hex(ps.leaf.sortedVotesDigest)] = putBlob(v.canonical({ not: 'an-array' }));
    addItemCase('poll_malformed_votes_blob_alarm', 'governed', ps);
  }
  {
    // Intentional parity difference vs historical pre-WASM JS: WASM + native classify stray aux on PollSeal as InvalidPollSeal alarm.
    const ps = makePollSeal(stGoverned, { epochNum: e });
    ps.companions.aux_json = ['stray'];
    addItemCase('poll_stray_aux_alarm', 'governed', ps);
  }
  // Duplicate poll_id on closed epoch
  const stPolled = buildPrefix('polled', 'governed', (cur, push) => {
    push(makePollSeal(cur, { epochNum: e, pollId: fill(32, 0x55) }));
  });
  addItemCase('poll_duplicate_poll_id_alarm', 'polled', makePollSeal(stPolled, { epochNum: e, pollId: fill(32, 0x55) }));
}

// Assert corpus invariants before writing
assert.ok(cases.length >= 150, `Expected >= 150 cases, got ${cases.length}`);
const coveredClasses = new Set(cases.map(c => c.leafClass));
for (const cls of Object.keys(v.StateLeafClass)) {
  assert.ok(coveredClasses.has(cls), `Missing StateLeafClass coverage: ${cls}`);
}
const verdicts = cases.reduce((acc, c) => {
  acc[c.expected.verdict] = (acc[c.expected.verdict] ?? 0) + 1;
  return acc;
}, {});
assert.ok(verdicts.ok >= 20, `Expected >= 20 ok cases, got ${verdicts.ok}`);
assert.ok(verdicts.rejected >= 50, `Expected >= 50 rejected cases, got ${verdicts.rejected}`);
assert.ok(verdicts.alarm >= 20, `Expected >= 20 alarm cases, got ${verdicts.alarm}`);

for (const st of prefixStates.values()) {
  st.free();
}

const corpus = {
  version: 1,
  genesis,
  blobs: Object.fromEntries(blobPool.entries()),
  prefixes,
  cases,
};

const outPath = path.join(here, 'parity-corpus.json');
const tmpPath = path.join(here, `.parity-corpus.${randomUUID()}.tmp`);
await writeFile(tmpPath, JSON.stringify(corpus, null, 2) + '\n');
try {
  await rename(tmpPath, outPath);
} catch (err) {
  await rm(tmpPath, { force: true });
  throw err;
}
console.log(JSON.stringify({
  outPath,
  prefixes: prefixes.length,
  cases: cases.length,
  leafClasses: coveredClasses.size,
  verdicts,
}));
