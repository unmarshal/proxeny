// Live circuit-free serve-v2 bootstrap & Epoch 1 lifecycle test for `just check` and Nix.
// Uses committed vkeys from interop/v2/vectors.json; does not require circuits/build.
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
const vectors = JSON.parse(await readFile(new URL('../interop/v2/vectors.json', import.meta.url), 'utf8'));
const expectedDigests = ['join_gate', 'claim_gate', 'ban_chunk_gate', 'member_gate'].map(name => vectors.vkeyDigests[name]);

const deploymentId = 'sdk-bootstrap-test';
const origin = 'sdk-bootstrap-log';
const operatorSeed = random(32);
const adminEntropy = random(16);
const adminPqSeed = random(32);
const pq = ml_dsa65.keygen(adminPqSeed);
const admin = { index: 0, ed25519: random(32), mldsa65: pq.secretKey };

// Match real serve-v2 deployment: offline genesis omits verifying_key_digests.
const offlineGenesis = {
  deployment_id: deploymentId,
  origin,
  proof_system: sdk.ProofSystem.Bn254Groth16,
  coord_checkpoint_pk: bytesToHex(ed25519.getPublicKey(operatorSeed)),
  admin_set: {
    members: [{
      signing: {
        ed25519: bytesToHex(ed25519.getPublicKey(admin.ed25519)),
        mldsa65: bytesToHex(pq.publicKey),
      },
      admin_kem_pub: sdk.encodeBase64(sdk.deriveAdminKemKeypair(adminEntropy, deploymentId).publicKey),
    }],
    threshold_m: '1',
    admin_notes_key_version: '1',
    admin_notes_key_hash: '00'.repeat(32),
  },
  policy: {
    mod_ban_cap: '2',
    mod_hide_cap: '2',
    mod_mute_cap: '2',
    mod_badge_cap: '2',
    pow_bits_default: '18',
    recovery_lock_secs: '1209600',
    open_epoch_lead_secs_min: '0',
    open_epoch_lead_secs_max: '60',
  },
  witnesses: { witnesses: [], threshold_k: '0' },
  transport_mode: 'Direct',
  recovery_root_pk: null,
  initial_epoch: null,
  directory: [],
  bans: [],
};

async function ready(child) {
  const lines = createInterface({ input: child.stdout });
  const timer = AbortSignal.timeout(15_000);
  try {
    const [line] = await Promise.race([
      once(lines, 'line', { signal: timer }),
      once(child, 'exit', { signal: timer }).then(([code]) => {
        throw new Error('Coordinator exited ' + code);
      }),
    ]);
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

async function verifyMigration(prior) {
  const seed = random(32);
  const newOrigin = 'sdk-migrated-log';
  const { state } = prior;
  const payload = {
    kind: 'SetCheckpointKey',
    new_coord_checkpoint_pk: bytesToHex(ed25519.getPublicKey(seed)),
    audited_prefix_size: '0',
    audited_prefix_root: bytesToHex(state.rootHash),
    migration_reason: 'test migration',
  };
  let envelope;
  await sdk.submitGovernance({
    state,
    admins: [admin],
    payload,
    newOrigin,
    transport: {
      async submitGovernance(body) {
        envelope = body;
        return { log_seq: '0' };
      },
    },
  });
  const raw = sdk.canonical(envelope.record);
  const leaf = {
    class: sdk.StateLeafClass.AuthorityGov,
    header: new sdk.LeafHeader(0n, state.typeHeads),
    kind: sdk.AuthorityGovKind.SetCheckpointKey,
    authSeq: 1n,
    payloadDigest: sdk.wireHex(sdk.digest(raw)),
    nonce: sdk.wireHex(envelope.record.nonce),
  };
  const rawLeaf = sdk.encodeStateLeaf(leaf);
  const head = new sdk.CheckpointBody(newOrigin, 1n, sdk.rfc6962LeafHash(rawLeaf));
  const signed = sdk.formatSignedNote({
    body: head.formatBody(),
    signatures: [sdk.signCheckpointEd25519(newOrigin, seed, head)],
  });
  const transport = {
    checkpointHead: async () => ({ raw: signed, controlSeq: 0n }),
    tile: async path => {
      assert.equal(path, 'tile/data/000.p/1');
      return rawLeaf;
    },
    blob: async digest => {
      assert.equal(digest, sdk.digest(raw));
      return raw;
    },
  };
  const options = {
    ...prior,
    transport,
    anchor: { ...prior.anchor, origin: newOrigin, coordPk: ed25519.getPublicKey(seed) },
  };
  const update = await sdk.syncStateLog({ ...options, evidence: new Map([[0n, envelope.authorization]]) });
  assert.equal(update.pin.origin, newOrigin);
  assert.deepEqual(update.pin.coordPk, ed25519.getPublicKey(seed));

  const damaged = structuredClone(envelope.authorization);
  damaged[3] = damaged[1]; // Valid governance quorum, wrong signature domain for the new origin.
  await assert.rejects(
    () => sdk.syncStateLog({ ...options, evidence: new Map([[0n, damaged]]) }),
    /Invalid Ed25519 signature/i,
  );
  assert.equal(prior.pin.origin, origin);
  assert.equal(prior.state.treeSize, 0n);
}

async function exercise(baseUrl, verifyingKeys) {
  const needles = new Set();
  function secret(value) {
    const raw = typeof value === 'bigint' ? sdk.wireHex(value.toString(16).padStart(64, '0')) : value;
    const hex = bytesToHex(raw);
    for (const text of [hex, hex.toUpperCase(), sdk.encodeBase64(raw), BigInt('0x' + hex).toString(), raw.join(',')]) {
      needles.add(text);
    }
    return value;
  }

  const entropy = secret(random(16));
  const rootSecret = secret(sdk.deriveRootSecretS(entropy, deploymentId));
  secret(sdk.deriveEpochSecretScalar(sdk.deploymentHash(deploymentId), rootSecret, 1));
  secret(sdk.deriveEpochKemSeed(entropy, deploymentId, 1));
  secret(sdk.deriveEpochKemKeypair(entropy, deploymentId, 1).secretKey);
  secret(sdk.deriveWrapOwnerKeypair(entropy, deploymentId, 1).secretKey);
  for (const value of [
    operatorSeed,
    adminEntropy,
    admin.ed25519,
    adminPqSeed,
    admin.mldsa65,
    sdk.deriveAdminKemSeed(adminEntropy, deploymentId),
    sdk.deriveAdminKemKeypair(adminEntropy, deploymentId).secretKey,
  ]) {
    secret(value);
  }
  const code = bytesToHex(secret(random(16)));
  secret(sdk.deriveInviteWrapKey(deploymentId, 1, code));

  function actor() {
    const paths = new Set();
    const transport = sdk.createDirectTransport({
      baseUrl,
      deploymentId,
      async fetchImpl(url, init) {
        const body = new TextDecoder().decode(init.body);
        const headers = new Headers(init.headers);
        headers.set('Connection', 'close');
        const path = new URL(url).pathname;
        const inputs = [url, decodeURIComponent(url), ...Array.from(headers).flat(), body];
        for (const needle of needles) {
          assert.ok(inputs.every(input => !input.includes(needle)), 'Private material in ' + init.method + ' request');
        }
        paths.add(path);
        return fetch(url, { ...init, headers });
      },
    });
    return { transport, evidence: new Map(), paths };
  }

  const administrator = actor();
  const recipient = actor();
  const { transport, evidence } = administrator;
  let anchor = { origin, coordPk: offlineGenesis.coord_checkpoint_pk, witnesses: [], thresholdK: 0 };
  const boot = (act, options = {}) => sdk.bootstrapAndSync({
    ...act,
    genesis: offlineGenesis,
    verifyingKeys,
    anchor,
    ...options,
  });

  // 1. Offline genesis bootstrap (no verifying_key_digests) must match serve-v2 bundle.
  let session = await boot(administrator);
  let member = await boot(recipient);
  assert.equal(session.state.treeSize, 0n);
  assert.equal(session.controlSeq, 0n);
  assert.deepEqual(session.state.verifyingKeyDigests, expectedDigests);
  const bundle = await transport.bootstrap();
  assert.deepEqual(bundle.genesis.verifying_key_digests, expectedDigests);

  // Explicit matching verifying_key_digests in genesis must also boot cleanly.
  const explicitBoot = await sdk.bootstrapAndSync({
    ...actor(),
    genesis: { ...offlineGenesis, verifying_key_digests: expectedDigests },
    verifyingKeys,
    anchor,
  });
  assert.deepEqual(explicitBoot.state.verifyingKeyDigests, expectedDigests);

  // Tampered server bootstrap genesis digest must fail closed.
  const tamperedTransport = {
    ...transport,
    async bootstrap() {
      const b = await transport.bootstrap();
      const copy = structuredClone(b);
      copy.genesis.verifying_key_digests[0] = 'ff'.repeat(32);
      return copy;
    },
  };
  await assert.rejects(
    () => sdk.bootstrapAndSync({ transport: tamperedTransport, genesis: offlineGenesis, verifyingKeys, anchor }),
    /Bootstrap differs from trusted genesis/,
  );

  // Wrong local verifying_key_digests pin must fail closed against verifyingKeys.
  await assert.rejects(
    () => sdk.bootstrapAndSync({
      transport,
      genesis: { ...offlineGenesis, verifying_key_digests: Array(4).fill('ff'.repeat(32)) },
      verifyingKeys,
      anchor,
    }),
    /Verifying keys differ from genesis pins/i,
  );

  const emptyHead = await transport.checkpointHead();
  await verifyMigration(session);

  // 2. Open and activate Epoch 1, unwrap admin epoch key, and verify PoW bootstrap sync.
  const token = (ep, key) => ({ kind: 'read-token', token: sdk.deriveReadToken(key, deploymentId, ep) });
  const sync = (act, prior, credential) => sdk.syncStateLog({ ...prior, ...act, anchor, blobCredential: credential });
  const syncAdmin = credential => sync(administrator, session, credential);
  const syncMember = credential => sync(recipient, member, credential);

  const now = Math.floor(Date.now() / 1000);
  const opensAtSecs = now + 3;
  const opened = await sdk.openEpoch({
    transport,
    state: session.state,
    epoch: 1,
    admins: [admin],
    opensAtSecs,
    nextOpenDeadlineSecs: now + 3600,
    boardKey: secret(random(32)),
  });
  evidence.set(BigInt(opened.log_seq), opened.authorization);

  const activate = () => sdk.activateEpoch({ transport, state: session.state, epoch: 1, operatorSeed });
  await assert.rejects(activate, err => err instanceof sdk.V2HttpError && err.status === 425);
  await delay(Math.max(0, opensAtSecs * 1000 - Date.now()));
  try {
    await activate();
  } catch (err) {
    if (err.status === 403 && err.message === 'Invalid operator authorization') {
      await assert.rejects(activate, inner => inner.status === 409 && inner.message === 'Epoch unavailable for activation');
    } else if (err.status !== 409 || err.message !== 'Epoch unavailable for activation') {
      throw err;
    }
  }

  const firstKey = opened.boardKey;
  const firstToken = token(1, firstKey);
  session = await syncAdmin(firstToken);
  assert.equal(session.state.liveEpoch, 1n);
  assert.deepEqual(await sdk.unwrapAdminEpochKey({ state: session.state, epoch: 1, entropy: adminEntropy }), firstKey);

  member = await syncMember(() => sdk.solveRoutePow({
    transport: recipient.transport,
    deploymentId,
    epoch: 1,
    scope: sdk.PowScope.BlobFetch,
  }));
  assert.equal(member.state.liveEpoch, 1n);
  const beforeAdmit = member;

  // 3. Invite creation, claim/ack, reuse 410, directory update, cold boot & negative sync guards.
  const directoryId = sdk.deriveDirectoryId(sdk.deploymentHash(deploymentId), rootSecret);
  const invite = await sdk.createInvite({
    transport,
    deploymentId,
    epoch: 1,
    admin,
    boardKey: firstKey,
    directoryId,
    code,
  });
  const claimInvite = () => sdk.claimInviteAndAck({
    transport: recipient.transport,
    state: member.state,
    epoch: 1,
    entropy,
    ...invite,
  });
  const claimed = await claimInvite();
  assert.deepEqual(claimed.boardKey, firstKey);
  await assert.rejects(claimInvite, err => err instanceof sdk.V2HttpError && err.status === 410);

  const admittedSize = member.state.treeSize + 1n;
  await published(transport, admittedSize);
  member = await syncMember(firstToken);
  assert.deepEqual(member.state.directory, [directoryId]);

  const head = await transport.checkpointHead();
  const signed = sdk.parseSignedNote(head.raw);
  const badSignature = structuredClone(signed);
  badSignature.signatures[0].signature[0] ^= 1;
  const fork = new sdk.CheckpointBody(origin, member.state.treeSize, random(32));
  const badRoot = sdk.formatSignedNote({
    body: fork.formatBody(),
    signatures: [sdk.signCheckpointEd25519(origin, operatorSeed, fork)],
  });

  async function rejectSync(prior, overrides, error) {
    const pin = structuredClone(prior.pin);
    const root = prior.state.rootHash;
    const epoch = prior.state.liveEpoch;
    await assert.rejects(
      () => sdk.syncStateLog({
        ...prior,
        transport: { ...recipient.transport, ...overrides },
        evidence: recipient.evidence,
        blobCredential: firstToken,
      }),
      error,
    );
    assert.deepEqual(prior.pin, pin);
    assert.deepEqual(prior.state.rootHash, root);
    assert.equal(prior.state.treeSize, pin.treeSize);
    assert.equal(prior.state.liveEpoch, epoch);
  }
  const replace = raw => ({ checkpointHead: async () => ({ ...head, raw }) });
  await rejectSync(member, replace(sdk.formatSignedNote(badSignature)), /signature/i);
  await rejectSync(member, replace(emptyHead.raw), /rollback/i);
  await rejectSync(member, replace(badRoot), /root conflicts/i);
  await rejectSync(beforeAdmit, replace(badRoot), /root conflicts/i);

  const admitLeaf = member.newLeaves.find(leaf => leaf.class === sdk.StateLeafClass.Admission);
  assert.ok(admitLeaf, 'Expected Admission leaf after invite claim');
  const corruptDigest = bytesToHex(admitLeaf.certDigest);
  await rejectSync(
    beforeAdmit,
    {
      async blob(...args) {
        const raw = await recipient.transport.blob(...args);
        if (args[0] === corruptDigest) raw[0] ^= 1;
        return raw;
      },
    },
    /blob digest mismatch/i,
  );

  // Pin reopen + fresh PoW cold boot match directory and rootHash.
  const reopened = await boot(recipient, {
    pin: sdk.parsePin(sdk.serializePin(member.pin)),
    blobCredential: firstToken,
  });
  assert.deepEqual(reopened.state.rootHash, member.state.rootHash);
  assert.deepEqual(reopened.state.directory, [directoryId]);

  const cold = actor();
  const reboot = await boot(cold, {
    blobCredential: () => sdk.solveRoutePow({
      transport: cold.transport,
      deploymentId,
      epoch: 1,
      scope: sdk.PowScope.BlobFetch,
    }),
  });
  assert.equal(reboot.state.liveEpoch, 1n);
  assert.deepEqual(reboot.state.rootHash, member.state.rootHash);
  assert.deepEqual(reboot.state.directory, [directoryId]);
  // OpenEpoch (leaf 0) is now pre-carried in /v2/bootstrap so checkpoint-authority replay
  // never hits an auth_seq gap; verify /v2/bootstrap was fetched and /state-log/evidence/0 still serves it.
  assert.ok(cold.paths.has('/v2/bootstrap'));
  assert.ok(await cold.transport.leafEvidence(0n));
  assert.ok(cold.paths.has('/v2/state-log/evidence/0'));
  assert.equal(cold.evidence.size, 0);

  // 4. Witness transition & cosignature verification.
  const operator = { transport, state: session.state, operatorSeed };
  await sdk.freezeWitnessTransition(operator);
  await sdk.unfreezeWitnessTransition(operator);
  session = await syncAdmin(firstToken);
  const witnessSeed = secret(random(32));
  const witnesses = {
    threshold_k: '1',
    witnesses: [{ name: 'sdk-witness', pub_key: bytesToHex(ed25519.getPublicKey(witnessSeed)) }],
  };
  await sdk.freezeWitnessTransition({ ...operator, state: session.state });
  const transition = await sdk.submitGovernance({
    transport,
    state: session.state,
    admins: [admin],
    payload: {
      kind: 'SetWitnesses',
      new_witnesses: witnesses,
      freeze_tree_size: String(session.state.treeSize),
      prev_checkpoint_root: bytesToHex(session.state.rootHash),
    },
  });
  evidence.set(BigInt(transition.log_seq), transition.authorization);
  anchor = { ...anchor, witnesses: witnesses.witnesses, thresholdK: 1 };
  await assert.rejects(() => syncMember(firstToken), /Insufficient witness/);
  const unsigned = await transport.checkpointHead();
  const note = sdk.parseSignedNote(unsigned.raw);
  const body = sdk.CheckpointBody.parseBody(note.body);
  const signature = sdk.signCosignatureV1('sdk-witness', witnessSeed, Math.floor(Date.now() / 1000), body);
  const line = sdk.formatSignedNote({ ...note, signatures: [signature] }).split('\n\n')[1];
  await transport.cosign({ tree_size: Number(body.treeSize), line });
  member = await syncMember(firstToken);
  assert.equal(member.pin.thresholdK, 1);
  assert.equal((await syncMember(firstToken)).controlSeq, null);
  console.log('Verified circuit-free serve-v2 bootstrap, Epoch 1 admission, PoW cold boot, and witness transition');
}

const dir = await mkdtemp(join(tmpdir(), 'proxeny-v2-serve-bootstrap-'));
let child;
try {
  const vkeysDir = join(dir, 'vkeys');
  await rm(vkeysDir, { recursive: true, force: true });
  const { mkdir } = await import('node:fs/promises');
  await mkdir(vkeysDir, { recursive: true });
  for (const name of ['join_gate', 'claim_gate', 'ban_chunk_gate', 'member_gate']) {
    await writeFile(join(vkeysDir, `${name}_vkey.json`), JSON.stringify(vectors.vkeys[name]));
  }
  const genesisFile = join(dir, 'genesis.json');
  const seedFile = join(dir, 'seed.hex');
  await writeFile(genesisFile, JSON.stringify(offlineGenesis));
  await writeFile(seedFile, bytesToHex(operatorSeed), { mode: 0o600 });
  child = spawn(
    process.env.PROXENY_COORDINATOR_BIN ?? 'target/debug/proxeny-coordinator',
    [
      'serve-v2',
      '--origin',
      origin,
      '--client-origin',
      'http://localhost',
      '--bind',
      '127.0.0.1:0',
      '--data-dir',
      join(dir, 'data'),
      '--vkeys-dir',
      vkeysDir,
      '--genesis-file',
      genesisFile,
      '--coord-seed-file',
      seedFile,
    ],
    { stdio: ['ignore', 'pipe', 'inherit'] },
  );
  await exercise(await ready(child), vectors.vkeys);
} finally {
  try {
    if (child?.pid && child.exitCode === null && child.signalCode === null) {
      const closed = once(child, 'close');
      child.kill('SIGKILL');
      await closed;
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}
