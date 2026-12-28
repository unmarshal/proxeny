import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex as hex } from '@noble/hashes/utils.js';
import * as v from '../../sdk/v2/index.mjs';
import { admin, apply, boardKey, checkpoint, coord, d, e, fill, founding, inputs, keys, padded, policy, vectors } from './fixtures.mjs';

after(v.terminateProver);
const entropy = v.wireHex(inputs.entropy);
const directoryId = BigInt(keys.directoryId);
const signer = { ...admin.secret, index: 0 };
const keypair = v.deriveEpochKemKeypair(entropy, d, e);
const adminNonce = v.wireHex(inputs.adminNonce);
const confirmedSas = v.qrSas6Digit(d, directoryId, keypair.publicKey, adminNonce);
const base = { deploymentId: d, epoch: e, boardKey, admin: signer, directoryId };
const claimSeq = 4n;
const record = vectors.blobDigests.wrapRecord.value;
const recipientClaim = { epoch: e, slot: v.PersonaSlot.Primary, kemPubE: keys.kemPub,
  kemPubField: BigInt(keys.kemPubField), wrapOwnerPkE: keys.ownerPk };
const credential = { kind: 'read-token', token: v.wireHex(keys.readToken) };
const prev = v.wireHex(inputs.previousKey);
const foundingState = founding();
let openRecord;
await v.openEpoch({ ...base, state: foundingState, admins: [signer], opensAtSecs: 1, nextOpenDeadlineSecs: 100,
  transport: { submitGovernance({ record }) { openRecord = record.payload; return {}; } } });

function epochRecord(epoch, key) {
  return { epochKeyCommit: v.epochKeyCommitE(d, epoch, key), readTokenHash: v.readTokenHash(v.deriveReadToken(key, d, epoch)), prevKeyWrap: null };
}
function stateWith(change = {}, changedEpoch = e) {
  return { deploymentId: d, claims: new Map([[claimSeq, recipientClaim]]), epochRecord(epoch) {
    const current = BigInt(epoch);
    assert.ok(current === e || current === e - 1n);
    const record = current === e ? { ...epochRecord(e, boardKey), prevKeyWrap: vectors.prev_key_wrap,
      adminKeyWraps: openRecord.admin_key_wraps.map(w => ({ ...w, publicKey: keys.adminKemPub })),
      enrollmentMembers: keys.commitmentMembers } : epochRecord(current, prev);
    return current === changedEpoch ? { ...record, ...change } : record;
  } };
}

let inviteWrap, directWrap;
const invite = await v.createInvite({ ...base, code: vectors.invite.code, transport: { createInvite(body) { inviteWrap = body; } } });
const direct = await v.directAdmit({ ...base, publicKey: keypair.publicKey, adminNonce, confirmedSas,
  transport: { directAdmit(epoch, body) { directWrap = v.wireHex(body.wrapped_board_key); return {}; } } });
const claimTransport = { claimInvite: () => inviteWrap, ackInvite: () => assert.fail('Acknowledged an invalid key') };

function page(index, records = [], changes = {}) {
  return padded({ epoch: String(e), page_index: String(index), total_pages: '5', records, ...changes });
}
function wrapOptions({ state = stateWith(), pageAt = i => page(i, i === 3 ? [record] : []), totalPages = 5 } = {}) {
  const requests = [];
  const transport = {
    fetchWrapBitmap: () => ({ bytes: v.packPaddedBitmapBucket(e, fill(1, 0), 1), totalPages }),
    fetchWrapPage(epoch, index) { requests.push(index); return pageAt(index); },
  };
  return { state, epoch: e, entropy, claimSeq, credential, transport, requests };
}
for (const [field, message] of [['epochKeyCommit', 'Wrong epoch key commitment'], ['readTokenHash', 'Wrong read token commitment']]) {
  test('each board-key recovery path checks ' + field, async () => {
    const change = { [field]: '00'.repeat(32) };
    const state = stateWith(change);
    await assert.rejects(v.claimInviteAndAck({ ...invite, epoch: e, entropy, state, transport: claimTransport }), { message });
    await assert.rejects(v.unwrapAdminEpochKey({ state, epoch: e, entropy }), { message });
    await assert.rejects(v.fetchDirectAdmit({ state, epoch: e, cert: direct.cert, keypair,
      transport: { fetchDirectAdmit: () => directWrap } }), { message });
    const bad = await v.fetchWrapForClaim(wrapOptions({ state }));
    assert.equal(bad.status, 'malformed');
    assert.equal(bad.error.message, message);
    await assert.rejects(v.fetchWrapForClaim(wrapOptions({ state: stateWith(change, e - 1n) })), { message });
  });
}
test('invite certificate is bound before claim, mint epoch before acknowledgement', async () => {
  let claims = 0;
  const transport = { ...claimTransport, claimInvite() { claims++; return { ...inviteWrap, e_mint: '1' }; } };
  const options = { ...invite, state: stateWith(), epoch: e, entropy, transport };
  for (const [change, message] of [[{ code_hash_or_zero: '00'.repeat(32) }, 'Certificate binds a different invite'],
    [{ directory_id_hash: '1' }, 'Certificate binds a different directory ID']]) {
    await assert.rejects(v.claimInviteAndAck({ ...options, cert: { ...invite.cert, ...change } }), { message });
  }
  assert.equal(claims, 0);
  await assert.rejects(v.claimInviteAndAck(options), { message: 'Incorrect invite mint epoch' });
  assert.equal(claims, 1);
});
test('direct-admit SAS mismatch precedes signing and POST', async () => {
  const options = { ...base, adminNonce, publicKey: keypair.publicKey, confirmedSas: 'incorrect',
    admin: { get ed25519() { assert.fail('Accessed signing key'); } },
    transport: { directAdmit() { assert.fail('Posted direct admission'); } } };
  await assert.rejects(v.directAdmit(options), { message: 'Direct admission SAS mismatch' });
});
const sorted = indices => [...indices].sort((a, b) => a - b);
test('five-page sweep always reads every page once, including when the hint bit is clear', async t => {
  // Reproducible random draws for the permutation; a fixed page-zero start fails this test.
  let draw = 0;
  const original = crypto.getRandomValues.bind(crypto);
  t.mock.method(crypto, 'getRandomValues', bytes => bytes instanceof Uint32Array ? bytes.fill(++draw) : original(bytes));
  const first = new Set();
  for (let run = 0; run < 12; run++) {
    const options = wrapOptions();
    const result = await v.fetchWrapForClaim(options);
    assert.deepEqual(sorted(options.requests), [0, 1, 2, 3, 4]);
    assert.equal(result.status, 'found');
    assert.deepEqual(result.boardKey, boardKey);
    assert.deepEqual(result.boardKeys.get(e - 1n), prev);
    first.add(options.requests[0]);
    draw += run;
  }
  assert.ok(first.size > 1);
  assert.ok([...first].some(i => i !== 0));
});
test('interrupted sweep resumes from serialized progress', async () => {
  const options = wrapOptions();
  let progress;
  await assert.rejects(v.fetchWrapForClaim({ ...options, onProgress(update) {
    if (update.fetchedPages.length === 2) throw new Error('Interrupted');
  } }), err => {
    assert.equal(err.message, 'Interrupted');
    progress = JSON.parse(JSON.stringify(err.progress));
    return true;
  });
  assert.deepEqual(progress.fetchedPages, options.requests);
  const resume = wrapOptions();
  assert.equal((await v.fetchWrapForClaim({ ...resume, progress })).status, 'found');
  assert.equal(resume.requests.length, 3);
  assert.deepEqual(sorted([...options.requests, ...resume.requests]), [0, 1, 2, 3, 4]);
  await assert.rejects(v.fetchWrapForClaim({ ...wrapOptions({ totalPages: 4 }), progress }), { message: 'Wrap page count changed during read' });
});
test('each wrap page binds epoch, index and total to the requested range', async () => {
  for (const [changes, message] of [[i => ({ page_index: String((i + 1) % 5) }), 'Wrong wrap page'],
    [() => ({ epoch: '41' }), 'Wrong wrap page'], [() => ({ total_pages: '4' }), 'Wrap page count changed during read']]) {
    const options = wrapOptions({ pageAt: i => page(i, [], i < 4 ? changes(i) : {}) });
    await assert.rejects(v.fetchWrapForClaim(options), { message });
  }
  const options = wrapOptions();
  options.transport.fetchWrapBitmap = () => ({ totalPages: 5, bytes: v.packPaddedBitmapBucket(e - 1n, fill(1, 0), 1) });
  await assert.rejects(v.fetchWrapForClaim(options), { message: 'Wrong bitmap epoch' });
});
test('duplicate and mismatched recipient wraps return the offending record', async () => {
  for (const [records, message] of [[[record, record], 'Duplicate recipient wrap'],
    [[{ ...record, kem_pub_field: '1' }], 'Invalid wrap recipient']]) {
    const result = await v.fetchWrapForClaim(wrapOptions({ pageAt: i => page(i, i === 0 ? records : []) }));
    assert.equal(result.status, 'malformed');
    assert.equal(result.error.message, message);
    assert.deepEqual(result.record, records[0]);
    assert.equal(result.progress.fetchedPages.length, 5);
  }
});
test('undecryptable squatted wrap can be deleted with the recipient owner signature', async () => {
  const squat = { ...record, wrapped_board_key: '00'.repeat(48) };
  const options = wrapOptions({ pageAt: i => page(i, i === 2 ? [squat] : []) });
  const bad = await v.fetchWrapForClaim(options);
  assert.equal(bad.status, 'malformed');
  assert.equal(bad.error.name, 'OperationError');
  assert.deepEqual(bad.record, squat);
  assert.deepEqual(sorted(bad.progress.fetchedPages), [0, 1, 2, 3, 4]);
  let request;
  options.transport.deleteWrap = (epoch, body) => { assert.equal(epoch, e); request = body; };
  await v.deleteMalformedWrap({ ...options, record: bad.record });
  const { owner_sig, ...body } = request;
  assert.deepEqual(body, { epoch: String(e), claim_seq: String(claimSeq), kem_pub_field: keys.kemPubField, wrap_digest: v.hashValue(squat) });
  const value = v.wrapDeleteSigPreimage(d, e, claimSeq, BigInt(keys.kemPubField), v.wireHex(body.wrap_digest));
  assert.equal(v.verifyEd25519StrictValue(v.wireHex(keys.ownerPk), value, v.wireHex(owner_sig)), true);
});
test('member upload validates batch size before proof and omits the checkpoint header', async () => {
  await assert.rejects(v.uploadMemberWrapBatch({ claimSeqs: [1, 2, 3, 4] }), { message: 'Member batch must contain one to three wraps' });
  if (process.env.PROXENY_SKIP_LOCAL_CIRCUITS === '1') return;
  let uploads = 0;
  const transport = v.createDirectTransport({ baseUrl: 'http://test.invalid', deploymentId: d, fetchImpl(url, init) {
    assert.equal(new URL(url).pathname, '/v2/epochs/42/wraps');
    assert.equal(new Headers(init.headers).has('X-Proxeny-Checkpoint'), false);
    assert.equal(JSON.parse(new TextDecoder().decode(init.body)).auth.mode, 'Member');
    uploads++;
    return Response.json({});
  } });
  await v.uploadMemberWrapBatch({ ...wrapOptions(), transport, boardKey, batchSlot: 0, claimSeqs: [claimSeq], rawCheckpoint: 'local checkpoint' });
  assert.equal(uploads, 1);
});
test('random batch slot excludes every used slot', () => {
  const used = new Set();
  for (let i = 0; i < 16; i++) {
    const slot = v.pickRandomWrapBatchSlot(used);
    assert.ok(slot >= 0 && slot < 16 && !used.has(slot));
    used.add(slot);
  }
  assert.throws(() => v.pickRandomWrapBatchSlot(used), { message: 'No unused wrap batch slots' });
});
test('replayed HideObject and UnhideObject override both server visibility lies', async () => {
  const moderationLog = new Map();
  const state = { moderationLog };
  for (const [kind, lie, expected] of [['HideObject', 'visible', 'hidden'], ['UnhideObject', 'hidden', 'visible']]) {
    moderationLog.set(moderationLog.size, { kind, epoch: String(e), object_kind: 'Post', object_id: 'post' });
    const transport = { readContent: () => v.packPaddedJsonPage(0, 1, [{ object_id: 'post', visibility: lie }]) };
    const result = await v.readContentPage({ state, epoch: e, kind: 'board', credential, transport });
    assert.equal(result.items[0].visibility, expected);
  }
});
test('operator controls refuse rolled-back and conflicting heads before signing', async () => {
  const state = apply(foundingState, policy(foundingState));
  for (const action of [v.activateEpoch, v.sealEpoch, v.freezeWitnessTransition, v.unfreezeWitnessTransition]) {
    for (const [raw, message] of [[checkpoint(foundingState), 'Operator checkpoint rollback'],
      [checkpoint(state, { root: fill(32, 7) }), 'Operator checkpoint conflict']]) {
      await assert.rejects(action({ state, epoch: e, operatorSeed: coord, transport: { checkpointHead: () => ({ raw, controlSeq: 0n }) } }), { message });
    }
  }
});
test('resumed wrap fetch deduplicates shifted identical records and retries when shifted onto already-fetched pages', async () => {
  let step = 0;
  let bitmapCalls = 0;
  let resumeProgress;
  const shiftedTransport = {
    fetchWrapBitmap: () => {
      bitmapCalls++;
      return { bytes: v.packPaddedBitmapBucket(e, fill(1, 0), 1), totalPages: 5 };
    },
    fetchWrapPage(epoch, index) {
      assert.equal(epoch, e);
      return page(index, step === 0 ? [record] : []);
    },
  };
  await assert.rejects(v.fetchWrapForClaim({
    state: stateWith(),
    epoch: e,
    entropy,
    claimSeq,
    credential,
    transport: shiftedTransport,
    onProgress(p) {
      if (p.fetchedPages.length === 2) {
        step = 1;
        throw new Error('Interrupted');
      }
    },
  }), err => {
    resumeProgress = JSON.parse(JSON.stringify(err.progress));
    return err.message === 'Interrupted';
  });
  // Case A: same record already saved before interrupt AND seen again after a lower-claim_seq shift.
  resumeProgress.records = [record];
  const dedupTransport = {
    fetchWrapBitmap: () => {
      bitmapCalls++;
      return { bytes: v.packPaddedBitmapBucket(e, fill(1, 0), 1), totalPages: 5 };
    },
    fetchWrapPage: (epoch, index) => page(index, index === resumeProgress.fetchedPages.at(-1) ? [] : [record]),
  };
  const deduped = await v.fetchWrapForClaim({
    state: stateWith(),
    epoch: e,
    entropy,
    claimSeq,
    credential,
    progress: structuredClone(resumeProgress),
    transport: {
      fetchWrapBitmap: () => dedupTransport.fetchWrapBitmap(),
      fetchWrapPage: (epoch, index) => page(index, [record]),
    },
  });
  assert.equal(deduped.status, 'found');
  assert.deepEqual(deduped.boardKey, boardKey);

  // Case B: target wrap shifted onto an already-fetched page before resume finishes -> triggers one fresh sweep.
  let freshSweep = false;
  const missedBeforeSweep = new Set(resumeProgress.fetchedPages);
  const reswept = await v.fetchWrapForClaim({
    state: stateWith(),
    epoch: e,
    entropy,
    claimSeq,
    credential,
    progress: { ...structuredClone(resumeProgress), records: [] },
    transport: {
      fetchWrapBitmap() {
        bitmapCalls++;
        if (bitmapCalls >= 4) freshSweep = true;
        return { bytes: v.packPaddedBitmapBucket(e, fill(1, 0), 1), totalPages: 5 };
      },
      fetchWrapPage(epoch, index) {
        const present = freshSweep ? index === 0 : missedBeforeSweep.has(index);
        return page(index, present ? [record] : []);
      },
    },
  });
  assert.equal(freshSweep, true);
  assert.equal(reswept.status, 'found');
  assert.deepEqual(reswept.boardKey, boardKey);
});
test('admin hybrid invite signatures use hedged ML-DSA randomness', async () => {
  const sigs = [];
  const action = { kind: 'HideObject', epoch: String(e), object_kind: 'Post', object_id: '11'.repeat(32), reason: 'hedged' };
  const nonce = fill(16, 5);
  for (let i = 0; i < 2; i++) {
    await v.submitModeration({
      state: { ...foundingState, deploymentId: d },
      action,
      admin: signer,
      nonce,
      transport: { submitModeration(body) { sigs.push(body.authorization[1].signature); return {}; } },
    });
  }
  assert.equal(sigs[0].ed25519, sigs[1].ed25519);
  assert.notEqual(sigs[0].mldsa65, sigs[1].mldsa65);
});
