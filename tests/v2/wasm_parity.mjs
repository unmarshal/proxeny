import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import test from 'node:test';
import { pathToFileURL } from 'node:url';
import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex as hex } from '@noble/hashes/utils.js';
import { Group } from '@semaphore-protocol/group';
import * as v from '../../sdk/v2/index.mjs';
import {
  activate,
  admin,
  boardKey,
  coord,
  d,
  e,
  entry,
  fill,
  genesis,
  governance,
  inputs,
  nonceAt,
  open,
  policy,
  sign,
  signingKeys,
  vectors,
} from './fixtures.mjs';

const ROOT = resolve(new URL('../..', import.meta.url).pathname);
const TARGET_DIR = process.env.CARGO_TARGET_DIR
  ? resolve(ROOT, process.env.CARGO_TARGET_DIR)
  : resolve(ROOT, 'target');
const PKG_DIR = process.env.PROXENY_WASM_PKG_DIR
  ? resolve(process.env.PROXENY_WASM_PKG_DIR)
  : resolve(TARGET_DIR, 'wasm-pkg');

const wasmMod = await import(pathToFileURL(join(PKG_DIR, 'proxeny_core_wasm.js')).href);
const wasmBytes = await readFile(join(PKG_DIR, 'proxeny_core_wasm_bg.wasm'));
wasmMod.initSync({ module: wasmBytes });

const proofs = JSON.parse(
  await readFile(
    process.env.PROXENY_REPLAY_FIXTURE ??
      new URL('../../crates/proxeny-coordinator/src/v2/service/tests/proofs.json', import.meta.url),
    'utf8',
  ),
);
const wire = JSON.parse(await readFile(resolve(ROOT, 'interop/v2/wire-vectors.json'), 'utf8'));

const vkeys = new wasmMod.WasmVerifyingKeys(
  JSON.stringify(vectors.vkeys.join_gate),
  JSON.stringify(vectors.vkeys.claim_gate),
  JSON.stringify(vectors.vkeys.ban_chunk_gate),
);

let parityCasesChecked = 0;

function serializeCompanions(companions = {}) {
  const auxStr = companions.aux_json == null ? undefined : JSON.stringify(companions.aux_json);
  const blobObj = {};
  if (companions.blobs instanceof Map) {
    for (const [k, bytes] of companions.blobs.entries()) {
      blobObj[k] = hex(bytes);
    }
  } else if (companions.blobs && typeof companions.blobs === 'object') {
    Object.assign(blobObj, companions.blobs);
  }
  return { auxStr, blobsStr: JSON.stringify(blobObj) };
}

function classifyJsError(err) {
  if (err instanceof v.V2AuditAlarm) {
    return { kind: 'alarm', alarm: err.kind };
  }
  return { kind: 'rejected' };
}

function classifyWasmError(err) {
  const parsed = JSON.parse(err.message);
  if (parsed.kind === 'alarm') {
    return { kind: 'alarm', alarm: parsed.alarm };
  }
  return { kind: 'rejected' };
}

class PairState {
  constructor(jsState, wasmState) {
    this.js = jsState;
    this.wasm = wasmState;
  }

  static fromGenesis(gen = genesis) {
    const jsState = v.V2ClientState.fromGenesis(gen, vectors.vkeys);
    const wasmState = new wasmMod.WasmProtocolState(JSON.stringify(gen), vkeys);
    return new PairState(jsState, wasmState);
  }

  apply(item, label = 'step') {
    const raw = item.raw ?? v.encodeStateLeaf(item.leaf);
    const leaf = item.leaf ?? v.decodeStateLeaf(raw);
    const { auxStr, blobsStr } = serializeCompanions(item.companions);
    const nextJs = this.js.applyLeaf(leaf, raw, item.companions);
    const nextWasm = this.wasm.clone_state();
    try {
      nextWasm.apply_leaf(raw, auxStr, blobsStr);
    } catch (err) {
      nextWasm.free();
      throw err;
    }
    const summary = JSON.parse(nextWasm.summary_json());
    assert.equal(summary.tree_size, String(nextJs.treeSize), `${label}: treeSize mismatch`);
    assert.equal(summary.root_hash, hex(nextJs.rootHash), `${label}: rootHash mismatch`);
    assert.equal(summary.auth_seq, String(nextJs.authSeq), `${label}: authSeq mismatch`);
    assert.equal(
      summary.live_epoch,
      nextJs.liveEpoch === null ? null : String(nextJs.liveEpoch),
      `${label}: liveEpoch mismatch`,
    );
    assert.equal(
      summary.latest_epoch,
      nextJs.latestEpoch === null ? null : String(nextJs.latestEpoch),
      `${label}: latestEpoch mismatch`,
    );
    parityCasesChecked += 1;
    return new PairState(nextJs, nextWasm);
  }

  expectParityFailure(item, expected, label = 'negative') {
    const raw = item.raw ?? v.encodeStateLeaf(item.leaf);
    const leaf = item.leaf ?? v.decodeStateLeaf(raw);
    const { auxStr, blobsStr } = serializeCompanions(item.companions);

    let jsErr = null;
    try {
      this.js.applyLeaf(leaf, raw, item.companions);
    } catch (err) {
      jsErr = err;
    }
    assert.ok(jsErr instanceof Error, `${label}: expected JS applyLeaf to throw`);

    let wasmErr = null;
    const probeWasm = this.wasm.clone_state();
    try {
      probeWasm.apply_leaf(raw, auxStr, blobsStr);
    } catch (err) {
      wasmErr = err;
    } finally {
      probeWasm.free();
    }
    assert.ok(wasmErr instanceof Error, `${label}: expected WASM apply_leaf to throw`);

    const jsClass = classifyJsError(jsErr);
    const wasmClass = classifyWasmError(wasmErr);
    assert.deepEqual(wasmClass, jsClass, `${label}: JS ${JSON.stringify(jsClass)} vs WASM ${JSON.stringify(wasmClass)}`);

    if (expected) {
      assert.deepEqual(jsClass, expected, `${label}: unexpected classification ${JSON.stringify(jsClass)}`);
    }
    parityCasesChecked += 1;
  }

  free() {
    this.wasm.free();
  }
}

const A = v.AuditAlarmKind;
const primary = vectors.blobDigests.personaClaimProof.value;
const persona = v.wireHex(inputs.personaSeed);
const standard = vectors.blobDigests.enrollmentSeal.value[0];

function extraJoin({ c, r, l, proof, chunk }) {
  return {
    ...standard,
    commitment_c: c,
    r_root: r,
    link_tag_l: l,
    proof,
    ban_chunks: [{ ...standard.ban_chunks[0], proof: chunk }],
  };
}

function seal(state, join) {
  const members = [...state.epochRecord(e).enrollmentMembers, BigInt(join.commitment_c)];
  const merkleRootE = new Group([...new Set(members)]).root;
  const item = entry(state, 'EnrollmentSeal', { epoch: e, batchCount: 1, merkleRootE }, { batchDigest: [join] });
  item.leaf.coordSig = sign(
    coord,
    v.enrollmentSealSigPreimage(d, state.treeSize, e, 1, item.leaf.batchDigest, merkleRootE),
  );
  return item;
}

function claim(state, proof = primary, seed = persona, claimInputs = proof.claim_gate_inputs) {
  const i = claimInputs;
  return entry(
    state,
    'PersonaClaim',
    {
      epoch: e,
      slot: Number(i.slot),
      personaPk: ed25519.getPublicKey(seed),
      tagNonce: BigInt(i.tag_nonce),
      personaTag: BigInt(i.persona_tag),
      kemPubField: BigInt(i.kem_pub_field),
      nullifier: BigInt(i.nullifier),
      linkTagL: BigInt(i.link_tag_l),
      merkleRootE: BigInt(i.merkle_root_e),
      personaSig: sign(
        seed,
        v.personaClaimSigPreimage(
          d,
          e,
          Number(i.slot),
          BigInt(i.link_tag_l),
          BigInt(i.nullifier),
          BigInt(i.persona_tag),
          BigInt(i.tag_nonce),
          BigInt(i.persona_pk_field),
          BigInt(i.kem_pub_field),
          BigInt(i.merkle_root_e),
        ),
      ),
    },
    { claimProofDigest: proof },
  );
}

function name(state, raw, seq, seed = persona) {
  const pk = ed25519.getPublicKey(seed);
  return entry(
    state,
    'PersonaName',
    {
      claimSeq: seq,
      claimEpoch: e,
      personaPk: pk,
      personaSig: sign(seed, v.personaNameSigPreimage(d, v.wireHex(v.digest(pk)), seq, e, v.wireHex(v.digest(raw)))),
    },
    { ciphertextDigest: raw },
  );
}

function admission(state, id, seed = admin.secret.ed25519) {
  const code = fill(32, 0);
  const kind = v.AdmitKind.DirectQr;
  const cert = {
    admit_kind: String(kind),
    code_hash_or_zero: hex(code),
    directory_id_hash: String(id),
    e_mint: String(e),
    valid_epochs: '1',
    admin_pk: admin.public.ed25519,
    admin_sig: hex(sign(seed, v.admissionCertPreimage(d, kind, code, id, e, 1))),
  };
  return entry(state, 'Admission', { admitKind: kind, directoryId: id }, { certDigest: cert });
}

function moderation(state, action, signer, role) {
  const nonce = nonceAt(state);
  const kind = v.ModerationKind[action.kind];
  const item = entry(state, 'Moderation', { epoch: e, kind, nonce }, { payloadDigest: action });
  const msg = v.moderationSigPreimage(d, e, kind, role, item.leaf.payloadDigest, nonce);
  const signature = v.signHybridValue(signer.secret, msg);
  item.companions.aux_json =
    role === 'admin'
      ? ['admin', { signer_index: '0', signature }]
      : ['moderator', signer.public.ed25519, signature];
  return item;
}

const initial = PairState.fromGenesis();
const opened = initial.apply(open(initial.js), 'open');
const live = opened.apply(activate(opened.js), 'activate');
const joins = proofs.extra.map(extraJoin);
joins.splice(3, 0, standard);

const seals = [live];
for (const [idx, join] of joins.entries()) {
  const prev = seals.at(-1);
  seals.push(prev.apply(seal(prev.js, join), `seal-${idx}`));
}
const enrolled = seals.at(-1);
const claimSeq = enrolled.js.treeSize;
const claimed = enrolled.apply(claim(enrolled.js), 'primary-claim');

test('JS-WASM parity: Groth16 gate bindings, coordinator alarms, and hybrid quorum guards match', () => {
  live.expectParityFailure(
    seal(live.js, { ...joins[0], proof: standard.proof }),
    { kind: 'alarm', alarm: A.InvalidEnrollmentSeal },
    'wrong-enrollment-proof',
  );
  enrolled.expectParityFailure(
    claim(enrolled.js, { ...primary, proof: standard.proof }),
    { kind: 'rejected' },
    'wrong-claim-proof',
  );

  const next = live.apply(open(live.js), 'next-open');
  const closed = next.apply(activate(next.js), 'next-activate');
  const poll = entry(closed.js, 'PollSeal', { epoch: e, pollId: fill(32, 1), voteCount: 0 }, { sortedVotesDigest: [] });
  poll.leaf.coordSig = sign(
    coord,
    v.pollSealSigPreimage(d, closed.js.treeSize, poll.leaf.pollId, e, 0, poll.leaf.sortedVotesDigest),
  );
  const pollApplied = closed.apply(poll, 'poll-seal-ok');
  assert.equal(pollApplied.js.sealedPolls.size, 1);

  for (const [pair, item, kind, label] of [
    [opened, activate(opened.js), A.InvalidEpochActivate, 'bad-activate-sig'],
    [live, seal(live.js, joins[0]), A.InvalidEnrollmentSeal, 'bad-seal-sig'],
    [closed, poll, A.InvalidPollSeal, 'bad-poll-sig'],
  ]) {
    item.leaf.coordSig[0] ^= 1;
    pair.expectParityFailure(item, { kind: 'alarm', alarm: kind }, label);
  }
  pollApplied.free();
  closed.free();
  next.free();

  for (const [pair, item, label] of [
    [enrolled, claim(enrolled.js), 'bad-claim-persona-sig'],
    [claimed, name(claimed.js, fill(32, 1), claimSeq), 'bad-name-persona-sig'],
  ]) {
    item.leaf.personaSig[0] ^= 1;
    pair.expectParityFailure(item, { kind: 'rejected' }, label);
  }

  for (const half of ['mldsa65', 'ed25519']) {
    const item = policy(initial.js);
    const sig = item.companions.aux_json[1].signatures[0].signature;
    sig[half] = (sig[half].startsWith('00') ? '01' : '00') + sig[half].slice(2);
    initial.expectParityFailure(item, { kind: 'rejected' }, `bad-hybrid-${half}`);
  }

  const second = { signing: signingKeys(2).public, admin_kem_pub: v.encodeBase64(fill(1216, 2)) };
  const twoAdmin = PairState.fromGenesis({
    ...genesis,
    admin_set: { ...genesis.admin_set, members: [...genesis.admin_set.members, second], threshold_m: '2' },
  });
  twoAdmin.expectParityFailure(policy(twoAdmin.js), { kind: 'rejected' }, 'quorum-threshold-2');
  twoAdmin.free();
});

test('JS-WASM parity: governance sequencing, nullifiers, claim inputs, name bounds, and type heads match', () => {
  const afterPolicy = initial.apply(policy(initial.js), 'set-policy');
  const payload = { kind: 'SetPolicy', ...afterPolicy.js.policy };
  afterPolicy.expectParityFailure(
    governance(afterPolicy.js, payload, { nonce: nonceAt(initial.js) }),
    { kind: 'rejected' },
    'reused-gov-nonce',
  );
  afterPolicy.expectParityFailure(
    governance(afterPolicy.js, payload, { expected: 0n }),
    { kind: 'rejected' },
    'stale-auth-seq',
  );

  enrolled.expectParityFailure(
    seal(enrolled.js, standard),
    { kind: 'alarm', alarm: A.InvalidEnrollmentSeal },
    'repeated-enrollment-link',
  );
  const duplicate = vectors.extraProofs.claim0DuplicateNullifier;
  const dupProof = {
    ...primary,
    proof: duplicate.compact,
    ban_chunks: duplicate.ban_chunks,
    claim_gate_inputs: { ...primary.claim_gate_inputs, link_tag_l: duplicate.publicSignals[9] },
  };
  const secondClaimed = enrolled.apply(claim(enrolled.js, dupProof), 'same-epoch-distinct-nullifier');
  assert.equal(secondClaimed.js.claims.size, 1);
  claimed.expectParityFailure(
    claim(claimed.js, dupProof),
    { kind: 'rejected' },
    'repeated-epoch-nullifier',
  );
  secondClaimed.free();

  for (const field of ['slot', 'kem_pub_field', 'persona_pk_field']) {
    const proof = structuredClone(primary);
    proof.claim_gate_inputs[field] = String(BigInt(proof.claim_gate_inputs[field]) + 1n);
    enrolled.expectParityFailure(
      claim(enrolled.js, proof, persona, primary.claim_gate_inputs),
      { kind: 'rejected' },
      `claim-binds-${field}`,
    );
  }

  const roots = enrolled.js.epochRecord(e).sealRoots;
  const expiredClaim = claim(enrolled.js);
  expiredClaim.leaf.merkleRootE = roots.at(-4);
  enrolled.expectParityFailure(expiredClaim, { kind: 'rejected' }, 'expired-seal-root');

  for (const size of [27, 257]) {
    claimed.expectParityFailure(name(claimed.js, fill(size, 1), claimSeq), { kind: 'rejected' }, `name-size-${size}`);
  }
  for (const size of [28, 256]) {
    const raw = fill(size, 1);
    const named = claimed.apply(name(claimed.js, raw, claimSeq), `name-ok-${size}`);
    named.expectParityFailure(name(named.js, raw, claimSeq), { kind: 'rejected' }, `name-repeat-${size}`);
    named.free();
  }

  opened.expectParityFailure(
    policy(initial.js),
    { kind: 'alarm', alarm: A.TypeHeadsStepMismatch },
    'stale-step-log-seq',
  );
  opened.expectParityFailure(
    policy(afterPolicy.js),
    { kind: 'alarm', alarm: A.TypeHeadsStepMismatch },
    'wrong-chain-hash-same-counts',
  );
  afterPolicy.free();

  initial.expectParityFailure(
    open(initial.js, { audit_checkpoint_root: '01'.repeat(32) }),
    { kind: 'alarm', alarm: A.AuditCheckpointMismatch },
    'open-epoch-bad-audit-root',
  );
  initial.expectParityFailure(
    open(initial.js, { ban_entries: [], ban_list_digest: v.banListDigest([]) }),
    { kind: 'rejected' },
    'open-epoch-tampered-bans',
  );
});

test('JS-WASM parity: admission, moderation caps, companion digests, handles, and wire-vectors match', async () => {
  live.expectParityFailure(admission(live.js, 77n, coord), { kind: 'rejected' }, 'admission-wrong-signer');
  const admitted = live.apply(admission(live.js, 77n), 'admission-ok');
  admitted.expectParityFailure(admission(admitted.js, 77n), { kind: 'rejected' }, 'admission-duplicate-id');
  live.expectParityFailure(admission(live.js, 0n), { kind: 'rejected' }, 'admission-zero-id');
  admitted.free();

  const target = claimed.js.claims.get(claimSeq);
  const badBan = {
    kind: 'BanHandleTag',
    epoch: String(e),
    target_claim_log_seq: String(claimSeq),
    target_tag: String(target.tag),
    target_persona_pk_hash: target.pkHash,
    reason: 'fixture',
    ban_cert_sig: '00'.repeat(64),
  };
  claimed.expectParityFailure(
    moderation(claimed.js, badBan, admin, 'admin'),
    { kind: 'rejected' },
    'ban-cert-sig',
  );

  const moderator = signingKeys(12);
  const pk = ed25519.getPublicKey(persona);
  const pkHash = v.wireHex(v.digest(pk));
  const acceptMsg = v.modAcceptSigPreimage(d, pkHash, v.wireHex(v.hashValue(moderator.public)));
  const acceptItem = entry(
    claimed.js,
    'ModAccept',
    { personaPkHash: pkHash, personaSig: sign(persona, acceptMsg) },
    { modSigningPksDigest: moderator.public, modSigsDigest: v.signHybridValue(moderator.secret, acceptMsg) },
    hex(pk),
  );
  const bound = claimed.apply(acceptItem, 'mod-accept');
  const appointed = bound.apply(
    governance(bound.js, { kind: 'SetModeratorRoster', moderators: [moderator.public.ed25519] }),
    'set-mod-roster',
  );
  const hideAction = {
    kind: 'HideObject',
    epoch: String(e),
    object_kind: 'Post',
    object_id: '11'.repeat(32),
    reason: 'fixture',
  };
  const used = appointed.apply(moderation(appointed.js, hideAction, moderator, 'bound_moderator'), 'hide-1');
  used.expectParityFailure(
    moderation(used.js, { ...hideAction, object_id: '22'.repeat(32) }, moderator, 'bound_moderator'),
    { kind: 'rejected' },
    'hide-cap-exceeded',
  );
  used.free();
  appointed.free();
  bound.free();

  const badBlob = policy(initial.js);
  badBlob.companions.blobs.set(hex(badBlob.leaf.payloadDigest), v.canonical(null));
  initial.expectParityFailure(badBlob, { kind: 'rejected' }, 'companion-digest-mismatch');

  const wrongVkeyGenesis = { ...genesis, verifying_key_digests: Array(3).fill('00'.repeat(32)) };
  assert.throws(() => v.V2ClientState.fromGenesis(wrongVkeyGenesis, vectors.vkeys));
  assert.throws(() => new wasmMod.WasmProtocolState(JSON.stringify(wrongVkeyGenesis), vkeys));
  parityCasesChecked += 1;

  const secondSeed = fill(32, 13);
  const second = structuredClone(primary);
  const other = proofs.competitor;
  for (const [i, k] of ['tag_nonce', 'persona_tag', 'nullifier', 'link_tag_l', 'persona_pk_field'].entries()) {
    second.claim_gate_inputs[k] = other.inputs[i];
  }
  second.proof = other.proof;
  second.ban_chunks[0].proof = other.chunk;
  const competitorSeq = claimed.js.treeSize;
  let namedPair = claimed.apply(claim(claimed.js, second, secondSeed), 'competitor-claim');
  const ctBlobs = new Map();
  const ctObj = {};
  for (const [seq, seed] of [
    [claimSeq, persona],
    [competitorSeq, secondSeed],
  ]) {
    const raw = await v.sealPersonaName(
      v.derivePersonaLogKey(boardKey, d, e),
      'alice',
      d,
      e,
      seq,
      v.wireHex(v.digest(ed25519.getPublicKey(seed))),
      fill(12, Number(seq)),
    );
    const nextPair = namedPair.apply(name(namedPair.js, raw, seq, seed), `name-${seq}`);
    ctBlobs.set(namedPair.js.treeSize, raw);
    ctObj[String(namedPair.js.treeSize)] = hex(raw);
    if (namedPair !== claimed) namedPair.free();
    namedPair = nextPair;
  }
  const jsHandles = await namedPair.js.resolveHandles(e, boardKey, ctBlobs);
  const epochKeyHex = hex(v.derivePersonaLogKey(boardKey, d, e));
  const wasmHandles = JSON.parse(
    namedPair.wasm.resolve_handles_json(JSON.stringify(ctObj), JSON.stringify({ [String(e)]: epochKeyHex })),
  );
  assert.deepEqual(
    [...jsHandles.byNameLeaf.values()].map(o => o.handle),
    Object.values(wasmHandles.by_name_leaf).map(o => o.handle),
  );
  assert.equal(wasmHandles.owners.alice.owner_claim_seq, String(jsHandles.owners.get('alice').ownerClaimSeq));
  assert.equal(wasmHandles.owners.alice.persona_pk, hex(jsHandles.owners.get('alice').personaPk));
  parityCasesChecked += 1;
  namedPair.free();

  // Mirror interop/v2/wire-vectors.json replay side-by-side through JS and WASM.
  let wirePair = PairState.fromGenesis(wire.replay.genesis);
  for (const step of wire.replay.validSteps) {
    const raw = v.wireHex(step.leafWireHex);
    const blobs = new Map(Object.entries(step.companions.blobs ?? {}).map(([k, h]) => [k, v.wireHex(h)]));
    const nextWire = wirePair.apply(
      { raw, companions: { blobs, aux_json: step.companions.aux_json ?? undefined } },
      `wire-${step.name}`,
    );
    wirePair.free();
    wirePair = nextWire;
  }
  for (const neg of wire.replay.negatives) {
    const raw = v.wireHex(neg.leafWireHex);
    const blobs = new Map(Object.entries(neg.companions.blobs ?? {}).map(([k, h]) => [k, v.wireHex(h)]));
    const expected =
      neg.expectedClass === 'Rejected' ? { kind: 'rejected' } : { kind: 'alarm', alarm: neg.expectedClass };
    wirePair.expectParityFailure(
      { raw, companions: { blobs, aux_json: neg.companions.aux_json ?? undefined } },
      expected,
      `wire-neg-${neg.name}`,
    );
  }
  wirePair.free();

  for (const s of seals) s.free();
  claimed.free();
  opened.free();
  initial.free();
  vkeys.free();

  console.log(JSON.stringify({ parityCasesChecked }));
});
