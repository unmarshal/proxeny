// Run inside nix develop after just build. All private keys are ephemeral test keys.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { setTimeout as delay } from 'node:timers/promises';
import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import * as sdk from '../sdk/v2/index.mjs';

const random = n => crypto.getRandomValues(new Uint8Array(n));
const deploymentId = 'sdk-live-test';
const origin = 'sdk-test-log';
const operatorSeed = random(32);
const adminEntropy = random(16);
const adminPqSeed = random(32);
const pq = ml_dsa65.keygen(adminPqSeed);
const admin = { index: 0, ed25519: random(32), mldsa65: pq.secretKey };
const genesis = {
  deployment_id: deploymentId, origin, proof_system: sdk.ProofSystem.Bn254Groth16,
  coord_checkpoint_pk: bytesToHex(ed25519.getPublicKey(operatorSeed)),
  admin_set: { members: [{ signing: { ed25519: bytesToHex(ed25519.getPublicKey(admin.ed25519)), mldsa65: bytesToHex(pq.publicKey) },
    admin_kem_pub: sdk.encodeBase64(sdk.deriveAdminKemKeypair(adminEntropy, deploymentId).publicKey) }],
  threshold_m: '1', admin_notes_key_version: '1', admin_notes_key_hash: '00'.repeat(32) },
  policy: { mod_ban_cap: '2', mod_hide_cap: '2', mod_mute_cap: '2', mod_badge_cap: '2', pow_bits_default: '18',
    recovery_lock_secs: '1209600', open_epoch_lead_secs_min: '0', open_epoch_lead_secs_max: '60' },
  witnesses: { witnesses: [], threshold_k: '0' }, transport_mode: 'Direct', recovery_root_pk: null,
  initial_epoch: null, directory: [], bans: [],
};

async function ready(child) {
  const lines = createInterface({ input: child.stdout });
  const timer = AbortSignal.timeout(15_000);
  try {
    const [line] = await Promise.race([once(lines, 'line', { signal: timer }),
      once(child, 'exit', { signal: timer }).then(([code]) => { throw new Error('Coordinator exited ' + code); })]);
    const match = /^Coordinator ready at (http:\/\/127\.0\.0\.1:\d+)$/u.exec(line);
    assert.ok(match, line);
    return match[1];
  } finally {
    lines.close();
  }
}

async function published(transport, size) {
  const deadline = Date.now() + 25_000;
  do {
    const head = await transport.checkpointHead();
    if (sdk.CheckpointBody.parseBody(sdk.parseSignedNote(head.raw).body).treeSize >= size) return;
    await delay(250);
  } while (Date.now() < deadline);
  throw new Error('Checkpoint publication timed out at ' + size);
}

// serve-v2 stages replacement checkpoint seeds only on migration import. Exercise the
// receiving client's trust change with the same retained envelope a new host serves.
async function verifyMigration(prior) {
  const seed = random(32);
  const newOrigin = 'sdk-migrated-log';
  const { state } = prior;
  const payload = { kind: 'SetCheckpointKey', new_coord_checkpoint_pk: bytesToHex(ed25519.getPublicKey(seed)),
    audited_prefix_size: '0', audited_prefix_root: bytesToHex(state.rootHash), migration_reason: 'test migration' };
  let envelope;
  await sdk.submitGovernance({ state, admins: [admin], payload, newOrigin, transport: {
    async submitGovernance(body) { envelope = body; return { log_seq: '0' }; },
  } });
  const raw = sdk.canonical(envelope.record);
  const leaf = { class: sdk.StateLeafClass.AuthorityGov, header: new sdk.LeafHeader(0n, state.typeHeads),
    kind: sdk.AuthorityGovKind.SetCheckpointKey, authSeq: 1n, payloadDigest: sdk.wireHex(sdk.digest(raw)), nonce: sdk.wireHex(envelope.record.nonce) };
  const rawLeaf = sdk.encodeStateLeaf(leaf);
  const head = new sdk.CheckpointBody(newOrigin, 1n, sdk.rfc6962LeafHash(rawLeaf));
  const signed = sdk.formatSignedNote({ body: head.formatBody(), signatures: [sdk.signCheckpointEd25519(newOrigin, seed, head)] });
  const transport = {
    checkpointHead: async () => ({ raw: signed, controlSeq: 0n }),
    tile: async path => { assert.equal(path, 'tile/data/000.p/1'); return rawLeaf; },
    blob: async digest => { assert.equal(digest, sdk.digest(raw)); return raw; },
  };
  const options = { ...prior, transport, anchor: { ...prior.anchor, origin: newOrigin, coordPk: ed25519.getPublicKey(seed) } };
  const update = await sdk.syncStateLog({ ...options, evidence: new Map([[0n, envelope.authorization]]) });
  assert.equal(update.pin.origin, newOrigin);
  assert.deepEqual(update.pin.coordPk, ed25519.getPublicKey(seed));
  const damaged = structuredClone(envelope.authorization);
  damaged[3] = damaged[1]; // Valid governance quorum, wrong signature domain for the new origin.
  await assert.rejects(() => sdk.syncStateLog({ ...options, evidence: new Map([[0n, damaged]]) }), /Invalid Ed25519 signature/i);
  assert.equal(prior.pin.origin, origin);
  assert.equal(prior.state.treeSize, 0n);
}

async function exercise(baseUrl, verifyingKeys) {
  // Register private material before the first operation that could transmit it.
  const needles = new Set();
  function secret(value) {
    const raw = typeof value === 'bigint' ? sdk.wireHex(value.toString(16).padStart(64, '0')) : value;
    const hex = bytesToHex(raw);
    for (const text of [hex, hex.toUpperCase(), sdk.encodeBase64(raw), BigInt('0x' + hex).toString(), raw.join(',')]) needles.add(text);
    return value;
  }
  function memberSecrets(entropy, epoch) {
    secret(sdk.deriveEpochSecretScalar(sdk.deploymentHash(deploymentId), sdk.deriveRootSecretS(entropy, deploymentId), epoch));
    secret(sdk.deriveEpochKemSeed(entropy, deploymentId, epoch));
    secret(sdk.deriveEpochKemKeypair(entropy, deploymentId, epoch).secretKey);
    secret(sdk.deriveWrapOwnerKeypair(entropy, deploymentId, epoch).secretKey);
  }
  const entropy = secret(random(16));
  const rootSecret = secret(sdk.deriveRootSecretS(entropy, deploymentId));
  for (const epoch of [1, 2]) memberSecrets(entropy, epoch);
  for (const value of [operatorSeed, adminEntropy, admin.ed25519, adminPqSeed, admin.mldsa65,
    sdk.deriveAdminKemSeed(adminEntropy, deploymentId), sdk.deriveAdminKemKeypair(adminEntropy, deploymentId).secretKey]) secret(value);
  const code = bytesToHex(secret(random(16)));
  secret(sdk.deriveInviteWrapKey(deploymentId, 1, code));

  function actor() {
    const paths = new Set();
    const transport = sdk.createDirectTransport({ baseUrl, deploymentId, async fetchImpl(url, init) {
      const body = new TextDecoder().decode(init.body);
      const headers = new Headers(init.headers);
      // Proof generation and PoW can outlast serve-v2's idle socket deadline.
      // Start a fresh HTTP connection for each observation, including signed POSTs.
      headers.set('Connection', 'close');
      const path = new URL(url).pathname;
      const inputs = [url, decodeURIComponent(url), ...Array.from(headers).flat(), body];
      for (const needle of needles) {
        assert.ok(inputs.every(input => !input.includes(needle)), 'Private material in ' + init.method + ' request');
      }
      if (init.method === 'POST' && path.endsWith('/wraps') && JSON.parse(body).auth.mode === 'Member') {
        assert.equal(headers.has('X-Proxeny-Checkpoint'), false);
      }
      if (init.method === 'POST' && /\/content\/[^/]+\/anonymous$/u.test(path)) {
        const parsed = JSON.parse(body);
        assert.equal('claim_seq' in parsed, false, 'Anonymous content POST must omit claim_seq');
        assert.equal('persona_sig' in parsed, false, 'Anonymous content POST must omit persona_sig');
      }
      paths.add(path);
      return fetch(url, { ...init, headers });
    } });
    return { transport, evidence: new Map(), paths };
  }
  const administrator = actor(), recipient = actor();
  const { transport, evidence } = administrator;
  let anchor = { origin, coordPk: genesis.coord_checkpoint_pk, witnesses: [], thresholdK: 0 };
  const boot = (actor, options) => sdk.bootstrapAndSync({ ...actor, genesis, verifyingKeys, anchor, ...options });
  let session = await boot(administrator);
  let member = await boot(recipient);
  assert.equal(session.state.treeSize, 0n);
  assert.equal(session.controlSeq, 0n);
  const emptyHead = await transport.checkpointHead();
  await verifyMigration(session);
  console.log('1. Verified empty genesis checkpoint');

  const token = (e, key) => ({ kind: 'read-token', token: sdk.deriveReadToken(key, deploymentId, e) });
  const sync = (actor, prior, credential) => sdk.syncStateLog({ ...prior, ...actor, anchor, blobCredential: credential });
  const syncAdmin = credential => sync(administrator, session, credential);
  const syncMember = credential => sync(recipient, member, credential);
  async function rollover(epoch, previousBoardKey) {
    const now = Math.floor(Date.now() / 1000);
    const opensAtSecs = now + 3;
    const opened = await sdk.openEpoch({ transport, state: session.state, epoch, admins: [admin], opensAtSecs,
      nextOpenDeadlineSecs: now + 3600, previousBoardKey, boardKey: secret(random(32)) });
    evidence.set(BigInt(opened.log_seq), opened.authorization);
    const activate = () => sdk.activateEpoch({ transport, state: session.state, epoch, operatorSeed });
    await assert.rejects(activate, e => e instanceof sdk.V2HttpError && e.status === 425);
    await delay(Math.max(0, opensAtSecs * 1000 - Date.now()));
    try {
      await activate();
    } catch (e) {
      // The scheduler can commit activation between the head GET and signed POST.
      // A new request must authenticate at the new head and confirm the exact conflict.
      if (e.status === 403 && e.message === 'Invalid operator authorization') {
        await assert.rejects(activate, err => err.status === 409 && err.message === 'Epoch unavailable for activation');
      } else if (e.status !== 409 || e.message !== 'Epoch unavailable for activation') {
        throw e;
      }
    }
    const credential = token(epoch, opened.boardKey);
    session = await syncAdmin(credential);
    assert.equal(session.state.liveEpoch, BigInt(epoch));
    assert.deepEqual(await sdk.unwrapAdminEpochKey({ state: session.state, epoch, entropy: adminEntropy }), opened.boardKey);
    return opened.boardKey;
  }
  const firstKey = await rollover(1);

  // A recipient can bootstrap with fresh PoW before it has any epoch read token.
  member = await syncMember(() => sdk.solveRoutePow({ transport: recipient.transport, deploymentId, epoch: 1, scope: sdk.PowScope.BlobFetch }));
  console.log('2. Opened and activated epoch 1, replayed quorum evidence and unwrapped the admin key');

  const directoryId = sdk.deriveDirectoryId(sdk.deploymentHash(deploymentId), rootSecret);
  const invite = await sdk.createInvite({ transport, deploymentId, epoch: 1, admin, boardKey: firstKey, directoryId, code });
  const claimInvite = () => sdk.claimInviteAndAck({ transport: recipient.transport, state: member.state, epoch: 1, entropy, ...invite });
  const claimed = await claimInvite();
  assert.deepEqual(claimed.boardKey, firstKey);
  const firstToken = token(1, claimed.boardKey);
  await assert.rejects(claimInvite, e => e instanceof sdk.V2HttpError && e.status === 410);
  console.log('3. Claimed and acknowledged invite, verified key, secret exclusion and HTTP 410 on reuse');

  const admittedSize = member.state.treeSize + 1n;
  await published(transport, admittedSize);
  member = await syncMember(firstToken);
  assert.deepEqual(member.state.directory, [directoryId]);

  async function enroll(epoch, joinCredential) {
    await sdk.joinEpoch({ transport: recipient.transport, state: member.state, epoch, entropy, credential: joinCredential });
    await sdk.sealEpoch({ transport, state: session.state, epoch, operatorSeed });
    member = await syncMember(firstToken);
    assert.equal(member.state.epochRecord(epoch).enrollmentMembers.length, 1);
  }
  await enroll(1);
  console.log('4. Submitted join_gate proof with ProofSubmit work and replayed EnrollmentSeal');

  const persona = await sdk.claimPersona({ personaSeed: secret(random(32)), transport: recipient.transport, state: member.state, epoch: 1, slot: 0, entropy, credential: firstToken });
  const named = await sdk.publishPersonaName({ transport: recipient.transport, state: member.state, epoch: 1, ...persona, handle: '@alice', boardKey: claimed.boardKey });
  await published(transport, BigInt(named.log_seq) + 1n);
  member = await syncMember(firstToken);
  const handles = await sdk.resolveHandles({ transport: recipient.transport, state: member.state, epoch: 1, boardKey: claimed.boardKey, credential: firstToken });
  assert.deepEqual(handles.owners.get('alice').personaPk, persona.personaPk);
  console.log('5. Verified claim_gate proof and resolved @alice to the claimed persona');

  const ciphertext = random(64);
  const { objectId } = await sdk.postContent('board', { transport: recipient.transport, state: member.state, epoch: 1, entropy, ...persona, ciphertext, credential: firstToken });
  const anonBoardCt = random(64);
  const { objectId: anonBoardId, anonSlot: anonBoardSlot } = await sdk.postAnonymousContent('board', {
    transport: recipient.transport,
    state: member.state,
    epoch: 1,
    entropy,
    ciphertext: anonBoardCt,
    anonSlot: 3,
    credential: firstToken,
  });
  assert.equal(anonBoardSlot, 3);
  // Replaying the exact same anonymous slot (even with a brand-new objectId) MUST fail closed with 409!
  await assert.rejects(
    sdk.postAnonymousContent('board', {
      transport: recipient.transport,
      state: member.state,
      epoch: 1,
      entropy,
      ciphertext: anonBoardCt,
      anonSlot: 3,
      credential: firstToken,
    }),
    e => e instanceof sdk.V2HttpError && e.status === 409,
  );
  const anonRespCt = random(48);
  const { objectId: anonRespId } = await sdk.postAnonymousContent('responses', {
    transport: recipient.transport,
    state: member.state,
    epoch: 1,
    entropy,
    ciphertext: anonRespCt,
    targetHash: anonBoardId,
    credential: firstToken,
  });
  const page = await sdk.readContentPage({ transport: recipient.transport, state: member.state, epoch: 1, kind: 'board', credential: firstToken });
  assert.equal(page.items.length, 2);
  const byId = new Map(page.items.map(item => [item.object_id, item]));
  const post = byId.get(objectId);
  const anonPost = byId.get(anonBoardId);
  assert.deepEqual(post, { object_id: objectId, ciphertext: bytesToHex(ciphertext), target_hash: null, visibility: 'visible', submission_route: 'named', created_at: post.created_at });
  assert.deepEqual(anonPost, { object_id: anonBoardId, ciphertext: bytesToHex(anonBoardCt), target_hash: null, visibility: 'visible', submission_route: 'anonymous', created_at: anonPost.created_at });
  assert.ok(Number.isInteger(post.created_at));
  const respPage = await sdk.readContentPage({ transport: recipient.transport, state: member.state, epoch: 1, kind: 'responses', credential: firstToken });
  assert.equal(respPage.items.length, 1);
  assert.equal(respPage.items[0].object_id, anonRespId);
  assert.equal(respPage.items[0].target_hash, anonBoardId);
  assert.equal(respPage.items[0].submission_route, 'anonymous');
  assert.equal(respPage.items[0].ciphertext, bytesToHex(anonRespCt));
  assert.ok(recipient.paths.has('/v2/content/board/anonymous'));
  assert.ok(recipient.paths.has('/v2/content/responses/anonymous'));
  console.log('6. Submitted attributed + member_gate anonymous board/responses content and decoded padded pages');

  session = await syncAdmin(token(1, firstKey));
  const beforeRollover = member;
  const secondKey = await rollover(2, firstKey);
  member = await syncMember(firstToken);
  await enroll(2, firstToken);
  const next = await sdk.claimPersona({ personaSeed: secret(random(32)), transport: recipient.transport, state: member.state, epoch: 2, slot: 0, entropy, credential: firstToken });
  await published(transport, next.claimSeq + 1n);
  session = await syncAdmin(token(1, firstKey));
  member = await syncMember(firstToken);
  const uploaded = await sdk.uploadAdminWrapBatch({ transport, ...session, epoch: 2, claimSeqs: [next.claimSeq], admin,
    boardKey: secondKey, credential: token(2, secondKey) });
  assert.deepEqual(uploaded.outcomes, ['inserted']);
  const recovered = await sdk.fetchWrapForClaim({ transport: recipient.transport, state: member.state, epoch: 2, entropy, claimSeq: next.claimSeq, credential: firstToken });
  assert.equal(recovered.status, 'found');
  assert.deepEqual(recovered.boardKey, secondKey);
  assert.deepEqual(recovered.boardKeys.get(1n), firstKey);
  for (const route of ['wrap-bitmap', 'wraps/0']) assert.ok(recipient.paths.has('/v2/epochs/2/' + route));
  console.log('7. Verified epoch-2 X-Wing recipient wrap, bitmap, wrap page and epoch-1 back-chain');

  const head = await transport.checkpointHead();
  const signed = sdk.parseSignedNote(head.raw);
  const badSignature = structuredClone(signed);
  badSignature.signatures[0].signature[0] ^= 1;
  const fork = new sdk.CheckpointBody(origin, member.state.treeSize, random(32));
  const badRoot = sdk.formatSignedNote({ body: fork.formatBody(), signatures: [sdk.signCheckpointEd25519(origin, operatorSeed, fork)] });
  async function reject(prior, overrides, error) {
    const pin = structuredClone(prior.pin);
    const root = prior.state.rootHash;
    const epoch = prior.state.liveEpoch;
    await assert.rejects(() => sdk.syncStateLog({ ...prior, transport: { ...recipient.transport, ...overrides }, evidence: recipient.evidence, blobCredential: firstToken }), error);
    assert.deepEqual(prior.pin, pin);
    assert.deepEqual(prior.state.rootHash, root);
    assert.equal(prior.state.treeSize, pin.treeSize);
    assert.equal(prior.state.liveEpoch, epoch);
  }
  const replace = raw => ({ checkpointHead: async () => ({ ...head, raw }) });
  await reject(member, replace(sdk.formatSignedNote(badSignature)), /signature/i);
  await reject(member, replace(emptyHead.raw), /rollback/i);
  await reject(member, replace(badRoot), /root conflicts/i);
  await reject(beforeRollover, replace(badRoot), /root conflicts/i);
  const lastProof = member.newLeaves.findLast(leaf => leaf.class === sdk.StateLeafClass.PersonaClaim);
  const corruptDigest = bytesToHex(lastProof.claimProofDigest);
  await reject(beforeRollover, { async blob(...args) {
    const raw = await recipient.transport.blob(...args);
    if (args[0] === corruptDigest) raw[0] ^= 1;
    return raw;
  } }, /blob digest mismatch/i);
  console.log('8. Rejected signature corruption, rollback, signed conflicting root and corrupt blob, preserving state and pin');

  const epoch2 = { transport: recipient.transport, state: member.state, epoch: 2, entropy, credential: firstToken };
  const peerUpload = await sdk.uploadMemberWrapBatch({ ...epoch2, boardKey: recovered.boardKey, claimSeqs: [next.claimSeq],
    batchSlot: 0, rawCheckpoint: member.rawCheckpoint });
  assert.deepEqual(peerUpload.outcomes, ['skipped_existing_for_member']);
  const poll = await sdk.postContent('polls', { ...epoch2, ...next, ciphertext: random(48) });
  assert.equal((await sdk.votePoll({ ...epoch2, pollId: poll.objectId, encryptedChoice: random(32) })).ok, true);
  const moderation = await sdk.submitModeration({ transport, state: session.state, admins: [admin], actorIndex: 0,
    action: { kind: 'HideObject', epoch: '2', object_kind: 'Poll', object_id: poll.objectId, reason: 'test' } });
  evidence.set(BigInt(moderation.log_seq), moderation.authorization);
  await published(transport, BigInt(moderation.log_seq) + 1n);
  member = await syncMember(firstToken);
  const polls = await sdk.readContentPage({ ...epoch2, state: member.state, kind: 'polls' });
  assert.equal(polls.items[0].visibility, 'hidden');

  const handoffEntropy = secret(random(16));
  memberSecrets(handoffEntropy, 2);
  const handoff = sdk.deriveEpochKemKeypair(handoffEntropy, deploymentId, 2);
  const handoffId = sdk.deriveDirectoryId(sdk.deploymentHash(deploymentId), secret(sdk.deriveRootSecretS(handoffEntropy, deploymentId)));
  const adminNonce = secret(sdk.generateAdminNonce());
  const confirmedSas = sdk.qrSas6Digit(deploymentId, handoffId, handoff.publicKey, adminNonce);
  const direct = await sdk.directAdmit({ transport, deploymentId, epoch: 2, admin, publicKey: handoff.publicKey,
    directoryId: handoffId, adminNonce, confirmedSas, boardKey: secondKey });
  assert.deepEqual(await sdk.fetchDirectAdmit({ ...epoch2, cert: direct.cert, keypair: handoff }), secondKey);
  await published(transport, BigInt(direct.log_seq) + 1n);
  session = await syncAdmin(token(2, secondKey));
  const thirdKey = await rollover(3, secondKey);
  // EpochActivate can already be published while its following PollSeal is pending.
  const closeSize = session.state.epochRecord(3).openSeq + 3n;
  await published(transport, closeSize);
  session = await syncAdmin(token(3, thirdKey));
  // Reopen the member store with only its persisted pin. The member's own
  // read token is still valid in the read window for the new epoch.
  const secondToken = token(2, recovered.boardKey);
  member = await boot(recipient, { pin: sdk.parsePin(sdk.serializePin(member.pin)), blobCredential: secondToken });
  assert.equal(member.state.sealedPolls.get(poll.objectId).length, 1);
  assert.ok(recipient.paths.has('/v2/state-log/evidence/' + moderation.log_seq));
  const cold = actor();
  const reboot = await boot(cold, { blobCredential: () => sdk.solveRoutePow({
    transport: cold.transport, deploymentId, epoch: 3, scope: sdk.PowScope.BlobFetch,
  }) });
  assert.equal(reboot.state.liveEpoch, 3n);
  assert.deepEqual(reboot.state.rootHash, member.state.rootHash);
  assert.deepEqual(reboot.state.sealedPolls.get(poll.objectId), member.state.sealedPolls.get(poll.objectId));
  assert.ok(cold.paths.has('/v2/bootstrap'));
  assert.ok(await cold.transport.leafEvidence(0n));
  assert.ok(cold.paths.has('/v2/state-log/evidence/0'));
  assert.ok(cold.paths.has('/v2/state-log/evidence/' + moderation.log_seq));
  assert.equal(cold.evidence.size, 0);
  console.log('9. Reopened member and cold-booted through moderation and the voted PollSeal at epoch 3');

  // Enroll both member and direct-admitted peer into epoch 3 and verify live member_gate intro deposit (positive + negative).
  const thirdToken = token(3, thirdKey);
  await sdk.joinEpoch({ transport: recipient.transport, state: member.state, epoch: 3, entropy, credential: thirdToken });
  await sdk.joinEpoch({ transport: recipient.transport, state: member.state, epoch: 3, entropy: handoffEntropy, credential: thirdToken });
  await sdk.sealEpoch({ transport, state: session.state, epoch: 3, operatorSeed });
  member = await syncMember(thirdToken);
  session = await syncAdmin(thirdToken);
  const ep3Member = await sdk.claimPersona({
    personaSeed: secret(random(32)),
    transport: recipient.transport,
    state: member.state,
    epoch: 3,
    slot: 0,
    entropy,
    credential: thirdToken,
  });
  const ep3Peer = await sdk.claimPersona({
    personaSeed: secret(random(32)),
    transport: recipient.transport,
    state: member.state,
    epoch: 3,
    slot: 0,
    entropy: handoffEntropy,
    credential: thirdToken,
  });
  await published(transport, ep3Peer.claimSeq + 1n);
  member = await syncMember(thirdToken);
  session = await syncAdmin(thirdToken);
  const memberPkHex = bytesToHex(ep3Member.personaPk).toLowerCase();
  const peerPkHex = bytesToHex(ep3Peer.personaPk).toLowerCase();
  const [reqPkHex, respPkHex] = memberPkHex < peerPkHex ? [memberPkHex, peerPkHex] : [peerPkHex, memberPkHex];
  const introRole = memberPkHex === reqPkHex ? 'requester' : 'responder';
  const introHid = sdk.hashValue(['proxeny-intro-hid-v2', deploymentId, '3', reqPkHex, respPkHex]);
  const introCt = random(64);
  // Tampered proof bytes on depositIntro MUST be rejected by serve-v2 with HTTP 400 Invalid membership proof.
  await assert.rejects(
    sdk.depositIntro({
      transport: {
        ...recipient.transport,
        depositIntro(ep, body, cred) {
          const rawProof = sdk.decodeBase64(body.proof);
          rawProof[rawProof.length - 1] ^= 1;
          return recipient.transport.depositIntro(ep, { ...body, proof: sdk.encodeBase64(rawProof) }, cred);
        },
      },
      state: member.state,
      epoch: 3,
      hid: introHid,
      role: introRole,
      reqPkHex,
      respPkHex,
      ciphertext: introCt,
      claimSeq: ep3Member.claimSeq,
      personaSeed: ep3Member.personaSeed,
      entropy,
      credential: thirdToken,
    }),
    err => err instanceof sdk.V2HttpError && err.status === 400 && /Invalid membership proof/i.test(err.message),
  );
  const deposited = await sdk.depositIntro({
    transport: recipient.transport,
    state: member.state,
    epoch: 3,
    hid: introHid,
    role: introRole,
    reqPkHex,
    respPkHex,
    ciphertext: introCt,
    claimSeq: ep3Member.claimSeq,
    personaSeed: ep3Member.personaSeed,
    entropy,
    credential: thirdToken,
  });
  assert.equal(deposited.hid, introHid);
  assert.equal(deposited.exists, true);
  assert.equal(deposited.committed, false);
  const listedIntros = await sdk.listIntros({
    transport: recipient.transport,
    state: member.state,
    epoch: 3,
    personaSeed: ep3Member.personaSeed,
    credential: thirdToken,
  });
  assert.equal(listedIntros.intros.length, 1);
  assert.equal(listedIntros.intros[0].hid, introHid);

  const operator = { transport, state: session.state, operatorSeed };
  await sdk.freezeWitnessTransition(operator);
  await sdk.unfreezeWitnessTransition(operator);
  member = await syncMember(secondToken);
  const witnessSeed = secret(random(32));
  const witnesses = { threshold_k: '1', witnesses: [{ name: 'sdk-witness', pub_key: bytesToHex(ed25519.getPublicKey(witnessSeed)) }] };
  await sdk.freezeWitnessTransition({ ...operator, state: session.state });
  const transition = await sdk.submitGovernance({ transport, state: session.state, admins: [admin], payload: {
    kind: 'SetWitnesses', new_witnesses: witnesses, freeze_tree_size: String(session.state.treeSize),
    prev_checkpoint_root: bytesToHex(session.state.rootHash),
  } });
  evidence.set(BigInt(transition.log_seq), transition.authorization);
  anchor = { ...anchor, witnesses: witnesses.witnesses, thresholdK: 1 };
  await assert.rejects(() => syncMember(secondToken), /Insufficient witness/);
  const unsigned = await transport.checkpointHead();
  const note = sdk.parseSignedNote(unsigned.raw);
  const body = sdk.CheckpointBody.parseBody(note.body);
  const signature = sdk.signCosignatureV1('sdk-witness', witnessSeed, Math.floor(Date.now() / 1000), body);
  const line = sdk.formatSignedNote({ ...note, signatures: [signature] }).split('\n\n')[1];
  await transport.cosign({ tree_size: Number(body.treeSize), line });
  member = await syncMember(secondToken);
  assert.equal(member.pin.thresholdK, 1);
  assert.equal((await syncMember(secondToken)).controlSeq, null);
  console.log('10. Verified member upload, poll vote, quorum moderation, direct admission and witnessed checkpoint transition');
}

const dir = await mkdtemp(join(tmpdir(), 'proxeny-slice4a-'));
let child;
try {
  const verifyingKeys = {};
  const vkeysDir = process.env.PROXENY_V2_CIRCUITS ?? 'circuits/build';
  for (const name of ['join_gate', 'claim_gate', 'ban_chunk_gate', 'member_gate']) {
    verifyingKeys[name] = JSON.parse(await readFile(join(vkeysDir, name + '_vkey.json'), 'utf8'));
  }
  const file = join(dir, 'genesis.json');
  const seed = join(dir, 'seed.hex');
  await writeFile(file, JSON.stringify(genesis));
  await writeFile(seed, bytesToHex(operatorSeed), { mode: 0o600 });
  child = spawn(process.env.PROXENY_COORDINATOR_BIN ?? 'target/debug/proxeny-coordinator', [
    'serve-v2', '--origin', origin, '--client-origin', 'http://localhost', '--bind', '127.0.0.1:0',
    '--data-dir', join(dir, 'data'), '--vkeys-dir', vkeysDir, '--genesis-file', file, '--coord-seed-file', seed,
  ], { stdio: ['ignore', 'pipe', 'inherit'] });
  await exercise(await ready(child), verifyingKeys);
} finally {
  try {
    if (child?.pid && child.exitCode === null && child.signalCode === null) {
      const closed = once(child, 'close');
      child.kill('SIGKILL');
      await closed;
    }
  } finally {
    try { await rm(dir, { recursive: true, force: true }); }
    finally { await sdk.terminateProver(); }
  }
}
