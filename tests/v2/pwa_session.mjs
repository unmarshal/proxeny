import assert from 'node:assert/strict';
import test from 'node:test';
import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex as hex } from '@noble/hashes/utils.js';
import * as v from '../../sdk/v2/index.mjs';
import { BannerSeverity, evaluateSessionPosture, SessionGate, UiBannerKind } from '../../pwa/v2/alarm.mjs';
import {
  AdmissionStatus,
  assertRolloverActionAllowed,
  BoardKeyStatus,
  computePublicWrapTick,
  emptyRolloverProgress,
  EnrollmentStatus,
  MAX_WRAPS_PER_OPEN,
  mergeProgressMonotonic,
  planRolloverStep,
  RolloverAction,
  RolloverMode,
  RolloverStep,
  WrapTickKind,
} from '../../pwa/v2/rollover.mjs';
import { createIndexedDbV2Store, createMemoryV2Store, PinPersistenceStatus, StoragePersistenceState } from '../../pwa/v2/storage.mjs';
import { bootV2Session, toProverArtifacts } from '../../pwa/v2/session.mjs';
import { activate, apply, checkpoint, coord, d, e, fill, genesis as fixtureGenesis, governance, inputs, keys, open, padded, policy, vectors } from './fixtures.mjs';

function makeRawV2Config({ k = 0, trustMode = v.WitnessTrustMode.UnwitnessedStatic, witnesses = [], ...overrides } = {}) {
  const g = structuredClone(fixtureGenesis);
  g.witnesses = { threshold_k: String(k), witnesses };
  return {
    protocolVersion: 2,
    deploymentId: d,
    communityName: 'Session Test',
    coordinatorUrl: 'https://coord.example',
    bootstrapUrl: './bootstrap.json',
    genesis: g,
    anchor: {
      origin: g.origin,
      coord_checkpoint_pk: g.coord_checkpoint_pk,
      witnesses,
      threshold_k: String(k),
      trust_mode: trustMode,
      relation: v.AnchorGenesisRelation.Initial,
    },
    categories: ['General'],
    ...overrides,
  };
}

function makeV2Config(opts = {}) {
  return v.parseV2CommunityConfig(makeRawV2Config(opts));
}

function makeMockTransport({ logEntries = [], checkpointNote, stateGenesis, checkpointOrigin, checkpointSeed } = {}) {
  const state0 = v.V2ClientState.fromGenesis(stateGenesis);
  const rawLeaves = [];
  const blobs = new Map();
  const evidenceMap = new Map();
  let state = state0;
  for (const item of logEntries) {
    const raw = v.encodeStateLeaf(item.leaf);
    rawLeaves.push(raw);
    for (const [k, bytes] of item.companions?.blobs ?? []) blobs.set(k, bytes);
    if (item.companions?.aux_json !== undefined) evidenceMap.set(item.leaf.header.logSeq, item.companions.aux_json);
    state = state.applyLeaf(item.leaf, raw, item.companions);
  }
  const signedCheckpoint = checkpointNote ?? checkpoint(state, {
    ...(checkpointOrigin ? { origin: checkpointOrigin } : {}),
    ...(checkpointSeed ? { seed: checkpointSeed } : {}),
  });
  const govRecords = logEntries
    .filter(item => item.leaf.class === v.StateLeafClass.AuthorityGov)
    .map(item => {
      const payloadHex = hex(item.leaf.payloadDigest);
      return {
        leaf: {
          raw_leaf: hex(v.encodeStateLeaf(item.leaf)),
          aux_json: item.companions.aux_json,
        },
        payload: hex(blobs.get(payloadHex)),
      };
    });

  return {
    state,
    signedCheckpoint,
    transport: {
      async bootstrap() {
        return {
          genesis: state0.foundingState ? { ...stateGenesis, verifying_key_digests: state.verifyingKeyDigests } : stateGenesis,
          signed_checkpoint: signedCheckpoint,
          governance: govRecords,
        };
      },
      async checkpoint() {
        return signedCheckpoint;
      },
      async checkpointHead() {
        return { raw: signedCheckpoint, controlSeq: '0' };
      },
      async tile(path) {
        const match = /^tile\/data\/(\d+)(?:\.p\/(\d+))?$/u.exec(path);
        assert.ok(match, 'Unexpected tile path ' + path);
        const start = Number(match[1]) * 256;
        const width = match[2] ? Number(match[2]) : 256;
        const chunk = rawLeaves.slice(start, start + width);
        const out = new Uint8Array(chunk.reduce((sum, x) => sum + x.length, 0));
        let off = 0;
        for (const c of chunk) {
          out.set(c, off);
          off += c.length;
        }
        return out;
      },
      async leafEvidence(seq) {
        return evidenceMap.get(seq) ?? null;
      },
      async blob(digestHex) {
        const b = blobs.get(digestHex);
        if (!b) throw new Error('Missing blob ' + digestHex);
        return b;
      },
    },
  };
}

test('evaluateSessionPosture covers k=0 disclosure, trust/transport/pin halts, alarm evidence, and network states', () => {
  const k0Config = makeV2Config();
  const k1Seed = fill(32, 9);
  const k1Config = makeV2Config({
    k: 1,
    trustMode: v.WitnessTrustMode.Witnessed,
    witnesses: [{ name: 'w1.example', pub_key: hex(ed25519.getPublicKey(k1Seed)) }],
  });

  const okK0 = evaluateSessionPosture({
    config: k0Config,
    hasSyncedState: true,
    speccheckResult: { passed: true },
    pinStatus: PinPersistenceStatus.Saved,
    storagePersistence: StoragePersistenceState.Denied,
  });
  assert.equal(okK0.gate, SessionGate.Ready);
  assert.equal(okK0.banners[0].kind, UiBannerKind.WitnessUnwitnessedDisclosure);
  assert.equal(okK0.banners[0].severity, BannerSeverity.Warning);
  assert.equal(okK0.banners[1].kind, UiBannerKind.StorageNotPersistent);

  const okK1 = evaluateSessionPosture({
    config: k1Config,
    hasSyncedState: true,
    speccheckResult: { passed: false },
    pinStatus: PinPersistenceStatus.Saved,
  });
  assert.equal(okK1.gate, SessionGate.Ready);
  assert.deepEqual(okK1.banners.map(b => b.kind), [UiBannerKind.SpecCheckFallback]);

  const stale = evaluateSessionPosture({
    config: k0Config,
    syncError: new v.V2AuditAlarm(v.AuditAlarmKind.StaleOpenEpochDeadline, {}, 'Stale OpenEpoch deadline'),
  });
  assert.equal(stale.gate, SessionGate.HaltedCompromise);
  assert.equal(stale.banners[0].kind, UiBannerKind.StaleLog);

  const conflict = evaluateSessionPosture({
    config: k1Config,
    syncError: new v.V2AuditAlarm(v.AuditAlarmKind.ConsistencyProofFailed, { rawCheckpoint: 'note', localSize: 2n }, 'Rollback'),
  });
  assert.equal(conflict.gate, SessionGate.HaltedCompromise);
  assert.equal(conflict.banners[0].kind, UiBannerKind.CompromiseAlarm);
  assert.equal(conflict.banners[0].alarmKind, v.AuditAlarmKind.ConsistencyProofFailed);
  assert.equal(conflict.alarmEvidence.rawCheckpoint, 'note');
  assert.equal(conflict.alarmEvidence.localSize, '2');

  for (const status of [PinPersistenceStatus.Unavailable, PinPersistenceStatus.Retry]) {
    const halted = evaluateSessionPosture({ config: k1Config, hasSyncedState: true, pinStatus: status });
    assert.equal(halted.gate, SessionGate.HaltedPinUnavailable);
    assert.equal(halted.banners[0].kind, UiBannerKind.PinStorageUnavailable);
  }

  const transportHalt = evaluateSessionPosture({
    config: k1Config,
    hasSyncedState: true,
    transportMismatch: { required: 'Ohttp', actual: 'Direct' },
  });
  assert.equal(transportHalt.gate, SessionGate.HaltedTransportPolicy);
  assert.equal(transportHalt.banners[0].kind, UiBannerKind.TransportPolicyBlocked);

  const trustHalt = evaluateSessionPosture({
    config: k1Config,
    hasSyncedState: true,
    syncError: new Error('Missing valid Coordinator checkpoint signature'),
  });
  assert.equal(trustHalt.gate, SessionGate.HaltedTrustFailure);
  assert.equal(trustHalt.banners[0].kind, UiBannerKind.TrustFailure);

  const notSynced = evaluateSessionPosture({
    config: k1Config,
    hasSyncedState: false,
    syncError: new TypeError('offline'),
  });
  assert.equal(notSynced.gate, SessionGate.NotSynced);
  assert.equal(notSynced.banners[0].kind, UiBannerKind.NetworkOffline);
});

test('rollover planning & enforcement enforce Rollover Separation, Multi-Handle Separation, modes, public ticks, and monotonic CAS merge', () => {
  const openRecord = { epoch: 2n, opens: 1000 };
  const leadSecs = 1000; // mid-lead = 500
  assert.equal(computePublicWrapTick({ epoch: 2n, opensAtSecs: openRecord.opens, leadSecs, nowSec: 499 }), null);
  assert.equal(computePublicWrapTick({ epoch: 2n, opensAtSecs: openRecord.opens, leadSecs, nowSec: 500 }).tickKind, WrapTickKind.MidLead);
  assert.equal(computePublicWrapTick({ epoch: 2n, opensAtSecs: openRecord.opens, leadSecs, nowSec: 1000 }).tickKind, WrapTickKind.EpochOpens);
  assert.equal(computePublicWrapTick({ epoch: 2n, opensAtSecs: openRecord.opens, leadSecs, nowSec: 1000 + 86400 }).tickKind, WrapTickKind.DailyCadence);

  // Invalid boolean/non-enum statuses MUST reject.
  assert.throws(() => planRolloverStep({
    targetEpoch: 2n,
    openEpochRecord: openRecord,
    leadSecs,
    admissionStatus: true,
    enrollmentStatus: EnrollmentStatus.NotEnrolled,
    boardKeyStatus: BoardKeyStatus.Missing,
    sessionId: 'open-1',
    nowSec: 100,
  }), /Invalid admissionStatus/);

  // Step 1: Session 1 joins.
  let progress = emptyRolloverProgress();
  assert.equal(planRolloverStep({
    targetEpoch: 2n, openEpochRecord: openRecord, leadSecs,
    admissionStatus: AdmissionStatus.Admitted,
    enrollmentStatus: EnrollmentStatus.NotEnrolled,
    boardKeyStatus: BoardKeyStatus.Missing,
    progress, sessionId: 'open-1', nowSec: 100,
  }).step, RolloverStep.JoinNextEpoch);

  // Even after EnrollmentSeal lands, Session 1 MUST NOT claim in the same open.
  progress = { ...progress, joinedEpoch: '2', joinSessionId: 'open-1' };
  assert.equal(planRolloverStep({
    targetEpoch: 2n, openEpochRecord: openRecord, leadSecs,
    admissionStatus: AdmissionStatus.Admitted,
    enrollmentStatus: EnrollmentStatus.Sealed,
    boardKeyStatus: BoardKeyStatus.Missing,
    progress, sessionId: 'open-1', nowSec: 200,
  }).step, RolloverStep.AwaitEnrollmentSeal);
  assert.throws(
    () => assertRolloverActionAllowed({ action: RolloverAction.Claim, epoch: 2n, slot: 0, progress, sessionId: 'open-1' }),
    /Rollover Separation: join_gate and claim_gate require separate app-opens/,
  );

  // Same open where EnrollmentSeal was first observed ALSO cannot claim in Standard mode.
  assert.throws(
    () => assertRolloverActionAllowed({
      action: RolloverAction.Claim,
      epoch: 2n,
      slot: 0,
      progress: { ...progress, sealObservedEpoch: '2', sealObservedSessionId: 'open-2' },
      sessionId: 'open-2',
    }),
    /must run in a later app-open after EnrollmentSeal/,
  );

  // Day1Onboarding and EmergencyZeroLead (only when lead == 0) allow same-open claim; zero-lead flag FALSE rejects override!
  assert.doesNotThrow(() => assertRolloverActionAllowed({
    action: RolloverAction.Claim, epoch: 2n, slot: 0, mode: RolloverMode.Day1Onboarding, progress, sessionId: 'open-1',
  }));
  assert.doesNotThrow(() => assertRolloverActionAllowed({
    action: RolloverAction.Claim, epoch: 2n, slot: 0, mode: RolloverMode.EmergencyZeroLead, isZeroLeadEpoch: true, progress, sessionId: 'open-1',
  }));
  assert.throws(() => assertRolloverActionAllowed({
    action: RolloverAction.Claim, epoch: 2n, slot: 0, mode: RolloverMode.EmergencyZeroLead, isZeroLeadEpoch: false, progress, sessionId: 'open-1',
  }), /Rollover Separation/);

  // Session 2 CAN claim slot 0 in Standard mode, and Multi-Handle Separation blocks slot 1 in the SAME sessionId!
  assert.equal(planRolloverStep({
    targetEpoch: 2n, openEpochRecord: openRecord, leadSecs,
    admissionStatus: AdmissionStatus.Admitted,
    enrollmentStatus: EnrollmentStatus.Sealed,
    boardKeyStatus: BoardKeyStatus.Missing,
    slot: 0, progress, sessionId: 'open-2', nowSec: 200,
  }).step, RolloverStep.ClaimNextEpoch);

  progress = { ...progress, claimedSlots: { '2:0': 'open-2' } };
  assert.throws(
    () => assertRolloverActionAllowed({ action: RolloverAction.Claim, epoch: 2n, slot: 1, progress, sessionId: 'open-2' }),
    /Multi-Handle Separation/,
  );
  assert.doesNotThrow(
    () => assertRolloverActionAllowed({ action: RolloverAction.Claim, epoch: 2n, slot: 1, progress, sessionId: 'open-3' }),
  );

  // Before mid-lead: Idle (never wrap-bitmap triggered).
  assert.equal(planRolloverStep({
    targetEpoch: 2n, openEpochRecord: openRecord, leadSecs,
    admissionStatus: AdmissionStatus.Admitted,
    enrollmentStatus: EnrollmentStatus.Sealed,
    boardKeyStatus: BoardKeyStatus.Missing,
    progress, sessionId: 'open-3', nowSec: 499,
  }).step, RolloverStep.Idle);

  // At mid-lead: schedule FetchWraps with resumable completed pages matching tickId, and ignore old tick pages.
  progress = {
    ...progress,
    wrapProgress: { tickId: 'e2:mid', totalPages: 4, fetchedPages: [0, 2], records: [] },
  };
  const fetchPlan = planRolloverStep({
    targetEpoch: 2n, openEpochRecord: openRecord, leadSecs,
    admissionStatus: AdmissionStatus.Admitted,
    enrollmentStatus: EnrollmentStatus.Sealed,
    boardKeyStatus: BoardKeyStatus.Missing,
    progress, sessionId: 'open-3', nowSec: 500,
  });
  assert.equal(fetchPlan.step, RolloverStep.FetchWraps);
  assert.deepEqual(fetchPlan.wrapProgress.fetchedPages, [0, 2]);

  // New tick resets wrapProgress cleanly.
  const opensPlan = planRolloverStep({
    targetEpoch: 2n, openEpochRecord: openRecord, leadSecs,
    admissionStatus: AdmissionStatus.Admitted,
    enrollmentStatus: EnrollmentStatus.Sealed,
    boardKeyStatus: BoardKeyStatus.Missing,
    progress, sessionId: 'open-4', nowSec: 1000,
  });
  assert.equal(opensPlan.step, RolloverStep.FetchWraps);
  assert.deepEqual(opensPlan.wrapProgress.fetchedPages, []);

  // Once mid-lead tick finished, stay Idle until opens.
  progress = { ...progress, completedTicks: ['e2:mid'] };
  assert.equal(planRolloverStep({
    targetEpoch: 2n, openEpochRecord: openRecord, leadSecs,
    admissionStatus: AdmissionStatus.Admitted,
    enrollmentStatus: EnrollmentStatus.Sealed,
    boardKeyStatus: BoardKeyStatus.Missing,
    progress, sessionId: 'open-4', nowSec: 999,
  }).step, RolloverStep.Idle);

  // Monotonic CAS merge preserves BOTH concurrent join and concurrent wrap pages/peer wraps.
  const merged = mergeProgressMonotonic(
    { ...emptyRolloverProgress(), joinedEpoch: '2', joinSessionId: 'open-1', completedTicks: ['e2:mid'], peerWrapEpoch: '2', peerWrapSessionId: 'open-5', peerWrapsInSession: 1 },
    { ...emptyRolloverProgress(), claimedSlots: { '2:0': 'open-2' }, completedTicks: ['e2:opens'], peerWrapEpoch: '2', peerWrapSessionId: 'open-5', peerWrapsInSession: 2 },
  );
  assert.equal(merged.joinedEpoch, '2');
  assert.equal(merged.claimedSlots['2:0'], 'open-2');
  assert.deepEqual(merged.completedTicks, ['e2:mid', 'e2:opens']);
  assert.equal(merged.peerWrapsInSession, 2);

  // With board key held, peer wraps capped at MAX_WRAPS_PER_OPEN (3).
  assert.deepEqual(planRolloverStep({
    targetEpoch: 2n, openEpochRecord: openRecord, leadSecs,
    admissionStatus: AdmissionStatus.Admitted,
    enrollmentStatus: EnrollmentStatus.Sealed,
    boardKeyStatus: BoardKeyStatus.Held,
    progress: { ...progress, peerWrapEpoch: '2', peerWrapSessionId: 'open-5', peerWrapsInSession: MAX_WRAPS_PER_OPEN - 1 },
    sessionId: 'open-5', nowSec: 1100,
  }), { step: RolloverStep.PeerWrap, epoch: 2n, maxWraps: 1 });
  assert.equal(planRolloverStep({
    targetEpoch: 2n, openEpochRecord: openRecord, leadSecs,
    admissionStatus: AdmissionStatus.Admitted,
    enrollmentStatus: EnrollmentStatus.Sealed,
    boardKeyStatus: BoardKeyStatus.Held,
    progress: { ...progress, peerWrapEpoch: '2', peerWrapSessionId: 'open-5', peerWrapsInSession: MAX_WRAPS_PER_OPEN },
    sessionId: 'open-5', nowSec: 1100,
  }).step, RolloverStep.Idle);

  // Re-joining the same epoch is rejected, and planner awaits EnrollmentSeal when NotEnrolled after join (O-PW02a/b).
  assert.throws(
    () => assertRolloverActionAllowed({
      action: RolloverAction.Join,
      epoch: 2n,
      progress: { ...emptyRolloverProgress(), joinedEpoch: '2' },
      sessionId: 'open-1',
    }),
    /Rollover join already recorded/,
  );
  assert.equal(planRolloverStep({
    targetEpoch: 2n, openEpochRecord: openRecord, leadSecs,
    admissionStatus: AdmissionStatus.Admitted,
    enrollmentStatus: EnrollmentStatus.NotEnrolled,
    boardKeyStatus: BoardKeyStatus.Missing,
    progress: { ...emptyRolloverProgress(), joinedEpoch: '2' },
    sessionId: 'open-1', nowSec: 150,
  }).step, RolloverStep.AwaitEnrollmentSeal);
});

test('bootV2Session rejects unparsed duck-typed configs and invalid clocks, enforces static bootstrap.json, and persists alarms', async () => {
  const s0 = v.V2ClientState.fromGenesis(fixtureGenesis);
  const item1 = policy(s0);
  const s1 = apply(s0, item1);
  const item2 = open(s1);
  const s2 = apply(s1, item2);
  const item3 = activate(s2);
  const mock = makeMockTransport({ logEntries: [item1, item2, item3], stateGenesis: fixtureGenesis });

  // Unparsed duck-typed config with camelCase anchor.coordCheckpointPk + unknown field MUST still be rejected.
  const store = createMemoryV2Store();
  await assert.rejects(() => bootV2Session({
    config: {
      ...makeRawV2Config(),
      anchor: { coordCheckpointPk: fixtureGenesis.coord_checkpoint_pk, ...makeRawV2Config().anchor },
      totallyUnknownKey: true,
    },
    store,
    transport: mock.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: mock.signedCheckpoint }),
    nowSec: 50,
    sessionId: 'duck-check',
  }), /Unknown v2/);

  // Non-integer or negative clock rejected.
  const config = makeV2Config();
  await assert.rejects(
    () => bootV2Session({ config, store, transport: mock.transport, nowSec: -1, sessionId: 'bad-clock' }),
    /Explicit non-negative integer nowSec/,
  );

  // Missing static bootstrap.json in k=0 halts instead of falling back to Coordinator STH.
  const bootstrapUrls = [];
  const sessMissingBoot = await bootV2Session({
    config,
    store,
    transport: mock.transport,
    fetchBootstrap: async url => {
      bootstrapUrls.push(url);
      throw new Error('Static bootstrap fetch failed (404)');
    },
    nowSec: 50,
    sessionId: 'no-static-boot',
  });
  assert.deepEqual(bootstrapUrls, ['./bootstrap.json']);
  assert.equal(sessMissingBoot.getPosture().gate, SessionGate.HaltedTrustFailure);

  // Open 1 succeeds with static bootstrap.json -> persists strict pin.
  const staticBoot = async url => {
    bootstrapUrls.push(url);
    return { signed_checkpoint: mock.signedCheckpoint };
  };
  const sess1 = await bootV2Session({
    config,
    store,
    transport: mock.transport,
    fetchBootstrap: staticBoot,
    nowSec: 50,
    sessionId: 's1',
  });
  assert.equal(sess1.getPosture().gate, SessionGate.Ready);
  assert.equal(sess1.getPosture().banners[0].kind, UiBannerKind.WitnessUnwitnessedDisclosure);
  assert.equal(sess1.getState().treeSize, 3n);
  assert.ok(await store.readPin(d));

  // Clock cannot step backwards on sync().
  await assert.rejects(() => sess1.sync(49), /Clock cannot step backwards/);

  // No-op sync reuses existing WASM state handle; advancing sync frees superseded handle.
  const handleBeforeNoop = sess1.getState();
  await sess1.sync(50);
  assert.equal(sess1.getState(), handleBeforeNoop);
  const advStore = createMemoryV2Store();
  let activeMock = makeMockTransport({ logEntries: [item1, item2], stateGenesis: config.genesis });
  const dynamicTransport = {
    bootstrap: () => activeMock.transport.bootstrap(),
    checkpoint: () => activeMock.transport.checkpoint(),
    checkpointHead: () => activeMock.transport.checkpointHead(),
    tile: p => activeMock.transport.tile(p),
    leafEvidence: s => activeMock.transport.leafEvidence(s),
    blob: k => activeMock.transport.blob(k),
  };
  const sessAdv = await bootV2Session({
    config,
    store: advStore,
    transport: dynamicTransport,
    fetchBootstrap: async () => ({ signed_checkpoint: activeMock.signedCheckpoint }),
    nowSec: 50,
    sessionId: 'adv-mem',
  });
  const handleAt2 = sessAdv.getState();
  assert.equal(handleAt2.treeSize, 2n);
  activeMock = mock;
  const advPosture = await sessAdv.sync(51);
  assert.equal(advPosture.gate, SessionGate.Ready);
  assert.equal(sessAdv.getState().treeSize, 3n);
  assert.throws(() => handleAt2.treeSize, /Protocol state handle was freed/);
  const handleAt3 = sessAdv.getState();
  sessAdv.dispose();
  assert.equal(sessAdv.getState(), null);
  assert.throws(() => handleAt3.treeSize, /Protocol state handle was freed/);

  // Origin binding: switching deploymentId + genesis + anchor.origin on an isolated origin store halts with zero network calls and stays halted even on allowReonboard.
  const switchStore = createMemoryV2Store();
  await bootV2Session({
    config,
    store: switchStore,
    transport: mock.transport,
    fetchBootstrap: staticBoot,
    nowSec: 50,
    sessionId: 'switch-base',
  });
  const altGenesis = structuredClone(fixtureGenesis);
  altGenesis.deployment_id = d + '-evil';
  altGenesis.origin = 'evil-origin';
  const altConfig = makeV2Config({
    deploymentId: altGenesis.deployment_id,
    genesis: altGenesis,
    anchor: { ...makeRawV2Config().anchor, origin: 'evil-origin' },
  });
  let switchCalls = 0;
  const zeroCallSwitchTransport = {
    async bootstrap() { switchCalls += 1; throw new Error('must not call bootstrap on binding mismatch'); },
    async checkpointHead() { switchCalls += 1; throw new Error('must not call checkpointHead'); },
    async tile() { switchCalls += 1; throw new Error('must not call tile'); },
    async leafEvidence() { switchCalls += 1; throw new Error('must not call leafEvidence'); },
    async blob() { switchCalls += 1; throw new Error('must not call blob'); },
  };
  const sessSwitchId = await bootV2Session({
    config: altConfig,
    store: switchStore,
    transport: zeroCallSwitchTransport,
    fetchBootstrap: async () => ({ signed_checkpoint: mock.signedCheckpoint }),
    nowSec: 55,
    sessionId: 'switch-id',
  });
  assert.equal(sessSwitchId.getPosture().gate, SessionGate.HaltedCompromise);
  assert.equal(switchCalls, 0);
  const sessSwitchReonboard = await bootV2Session({
    config: altConfig,
    store: switchStore,
    transport: zeroCallSwitchTransport,
    fetchBootstrap: async () => ({ signed_checkpoint: mock.signedCheckpoint }),
    nowSec: 56,
    sessionId: 'switch-id-reonboard',
    allowReonboard: true,
  });
  assert.equal(sessSwitchReonboard.getPosture().gate, SessionGate.HaltedCompromise);
  assert.equal(switchCalls, 0);
  await sessSwitchId.acknowledgeAndResetAlarm();
  const syncAfterAck = await sessSwitchId.sync(57);
  assert.equal(syncAfterAck.gate, SessionGate.HaltedCompromise);
  assert.equal(switchCalls, 0);

  // Open 2 against a rolled-back server (treeSize 1) persists compromise alarm + triggers bootstrap refetch.
  const tRollback = makeMockTransport({ logEntries: [item1], stateGenesis: fixtureGenesis });
  let alarmBootstrapRefetches = 0;
  const sessRollback = await bootV2Session({
    config,
    store,
    transport: tRollback.transport,
    fetchBootstrap: async () => {
      alarmBootstrapRefetches += 1;
      return { signed_checkpoint: tRollback.signedCheckpoint };
    },
    nowSec: 60,
    sessionId: 's2',
  });
  assert.equal(sessRollback.getPosture().gate, SessionGate.HaltedCompromise);
  assert.equal(sessRollback.getPosture().alarmEvidence.kind, v.AuditAlarmKind.ConsistencyProofFailed);
  assert.ok(alarmBootstrapRefetches >= 1);
  await assert.rejects(() => sessRollback.sync(61), /Session halted \(halted_compromise\)/);

  // Reloading against an HONEST transport STILL stays HaltedCompromise and MUST NOT sync or touch Coordinator until acknowledged!
  let reloadedTransportCalls = 0;
  const sessReloaded = await bootV2Session({
    config,
    store,
    transport: {
      async bootstrap() { reloadedTransportCalls++; return mock.transport.bootstrap(); },
      async checkpointHead() { reloadedTransportCalls++; return mock.transport.checkpointHead(); },
      async tile(p) { reloadedTransportCalls++; return mock.transport.tile(p); },
      async leafEvidence(s) { reloadedTransportCalls++; return mock.transport.leafEvidence(s); },
      async blob(dHex) { reloadedTransportCalls++; return mock.transport.blob(dHex); },
    },
    fetchBootstrap: staticBoot,
    nowSec: 65,
    sessionId: 's3',
  });
  assert.equal(sessReloaded.getPosture().gate, SessionGate.HaltedCompromise);
  assert.equal(sessReloaded.getPosture().alarmEvidence.kind, v.AuditAlarmKind.ConsistencyProofFailed);
  assert.equal(sessReloaded.getState(), null);
  assert.equal(reloadedTransportCalls, 0);

  // Explicit acknowledgeAndResetAlarm clears alarm, returns evidence, and sync recovers cleanly.
  const reset = await sessReloaded.acknowledgeAndResetAlarm();
  assert.equal(reset.evidence.kind, v.AuditAlarmKind.ConsistencyProofFailed);
  const afterSync = await sessReloaded.sync(66);
  assert.equal(afterSync.gate, SessionGate.Ready);

  // Open 3 after stale deadline (deadline is 100 in open() fixture) with k=0 halts with StaleLog and persists alarm.
  const staleStore = createMemoryV2Store();
  const sessFresh = await bootV2Session({
    config,
    store: staleStore,
    transport: mock.transport,
    fetchBootstrap: staticBoot,
    nowSec: 50,
    sessionId: 'fresh',
  });
  assert.equal(sessFresh.getPosture().gate, SessionGate.Ready);
  const sessStale = await bootV2Session({
    config,
    store: staleStore,
    transport: mock.transport,
    fetchBootstrap: staticBoot,
    nowSec: 200,
    sessionId: 'stale',
  });
  assert.equal(sessStale.getPosture().gate, SessionGate.HaltedCompromise);
  assert.equal(sessStale.getPosture().banners[0].kind, UiBannerKind.StaleLog);

  // Missing strict durability halts with HaltedPinUnavailable.
  const noDurStore = createMemoryV2Store({ durabilityAvailable: false });
  const sessNoDur = await bootV2Session({
    config,
    store: noDurStore,
    transport: mock.transport,
    fetchBootstrap: staticBoot,
    nowSec: 50,
    sessionId: 's4',
  });
  assert.equal(sessNoDur.getPosture().gate, SessionGate.HaltedPinUnavailable);
  await assert.rejects(() => sessNoDur.recordJoin(e), /Session not ready \(halted_pin_unavailable\)/);

  // Corrupted stored pin fails closed.
  const corruptStore = createMemoryV2Store();
  await corruptStore.savePin(d, null, '{corrupted');
  await assert.rejects(
    () => bootV2Session({ config, store: corruptStore, transport: mock.transport, fetchBootstrap: staticBoot, nowSec: 50, sessionId: 's5' }),
    SyntaxError,
  );
});

test('bootV2Session halts cleanly on Ohttp policy, forged heads, persistent CAS Retry, and handles benign pin/progress races and NotSynced recovery', async () => {
  // 1. Ohttp transport policy MUST halt with HaltedTransportPolicy.
  const ohttpGenesis = { ...structuredClone(fixtureGenesis), transport_mode: v.V2TransportMode.Ohttp };
  const ohttpConfig = makeV2Config({ genesis: ohttpGenesis, transport: v.V2TransportMode.Ohttp });
  const ohttpMock = makeMockTransport({ logEntries: [], stateGenesis: ohttpGenesis });
  const ohttpStore = createMemoryV2Store();
  const sessOhttp = await bootV2Session({
    config: ohttpConfig,
    store: ohttpStore,
    transport: ohttpMock.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: ohttpMock.signedCheckpoint }),
    nowSec: 10,
    sessionId: 'ohttp',
  });
  assert.equal(sessOhttp.getPosture().gate, SessionGate.HaltedTransportPolicy);
  assert.equal(sessOhttp.getPosture().banners[0].kind, UiBannerKind.TransportPolicyBlocked);
  await assert.rejects(() => sessOhttp.recordJoin(e), /halted_transport_policy/);

  // 2. Trust failure (forged F signature mid-session) MUST halt as HaltedTrustFailure and block actions.
  const config = makeV2Config();
  const s0 = v.V2ClientState.fromGenesis(fixtureGenesis);
  const item1 = policy(s0);
  const s1 = apply(s0, item1);
  const item2 = open(s1);
  const s2 = apply(s1, item2);
  const item3 = activate(s2);
  const goodMock = makeMockTransport({ logEntries: [item1, item2], stateGenesis: fixtureGenesis });
  const forgedSeed = fill(32, 0x55);
  const forgedMock = makeMockTransport({ logEntries: [item1, item2, item3], stateGenesis: fixtureGenesis, checkpointSeed: forgedSeed });

  const trustStore = createMemoryV2Store();
  const sessTrust = await bootV2Session({
    config,
    store: trustStore,
    transport: {
      ...goodMock.transport,
      checkpointHead: (() => {
        let count = 0;
        return () => (count++ === 0 ? goodMock.transport.checkpointHead() : forgedMock.transport.checkpointHead());
      })(),
    },
    fetchBootstrap: async () => ({ signed_checkpoint: goodMock.signedCheckpoint }),
    nowSec: 50,
    sessionId: 'trust-test',
  });
  assert.equal(sessTrust.getPosture().gate, SessionGate.Ready);
  const midPosture = await sessTrust.sync(55);
  assert.equal(midPosture.gate, SessionGate.HaltedTrustFailure);
  assert.equal(midPosture.banners[0].kind, UiBannerKind.TrustFailure);
  await assert.rejects(() => sessTrust.recordJoin(e), /halted_trust_failure/);

  // 3. Offline cold boot enters NotSynced and recovers cleanly on sync().
  let online = false;
  const offlineStore = createMemoryV2Store();
  const sessOffline = await bootV2Session({
    config,
    store: offlineStore,
    transport: {
      ...goodMock.transport,
      bootstrap: async () => {
        if (!online) throw new TypeError('network down');
        return goodMock.transport.bootstrap();
      },
    },
    fetchBootstrap: async () => ({ signed_checkpoint: goodMock.signedCheckpoint }),
    nowSec: 50,
    sessionId: 'offline-recovery',
  });
  assert.equal(sessOffline.getPosture().gate, SessionGate.NotSynced);
  online = true;
  const recoveredPosture = await sessOffline.sync(55);
  assert.equal(recoveredPosture.gate, SessionGate.Ready);
  assert.equal(sessOffline.getState().treeSize, 2n);

  // 4. Benign multi-tab pin race catches up cleanly WITHOUT compromise alarm.
  const fullMock = makeMockTransport({ logEntries: [item1, item2, item3], stateGenesis: fixtureGenesis });
  const raceStore = createMemoryV2Store();
  const newerPin = v.pinFromState(fullMock.state);
  let injectedConcurrentPin = false;
  const racingPinStore = {
    ...raceStore,
    async savePin(depId, prev, val) {
      if (!injectedConcurrentPin && prev === null) {
        injectedConcurrentPin = true;
        await raceStore.savePin(depId, null, v.serializePin(newerPin));
      }
      return raceStore.savePin(depId, prev, val);
    },
  };
  const sessPinRace = await bootV2Session({
    config,
    store: racingPinStore,
    transport: {
      ...fullMock.transport,
      checkpointHead: (() => {
        let n = 0;
        return () => (n++ === 0 ? goodMock.transport.checkpointHead() : fullMock.transport.checkpointHead());
      })(),
      bootstrap: async () => ({
        genesis: { ...fixtureGenesis, verifying_key_digests: goodMock.state.verifyingKeyDigests },
        signed_checkpoint: goodMock.signedCheckpoint,
        governance: (await goodMock.transport.bootstrap()).governance,
      }),
    },
    fetchBootstrap: async () => ({ signed_checkpoint: goodMock.signedCheckpoint }),
    nowSec: 50,
    sessionId: 'pin-race',
  });
  assert.equal(sessPinRace.getPosture().gate, SessionGate.Ready);
  assert.equal(sessPinRace.getState().treeSize, 3n);

  // 5. Persistent Retry on savePin halts as HaltedPinUnavailable (never marks Ready or sets lastVerifiedAt).
  const alwaysRetryStore = {
    ...createMemoryV2Store(),
    async savePin() {
      return PinPersistenceStatus.Retry;
    },
  };
  const sessRetryHalt = await bootV2Session({
    config,
    store: alwaysRetryStore,
    transport: fullMock.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: fullMock.signedCheckpoint }),
    nowSec: 50,
    sessionId: 'retry-halt',
  });
  assert.equal(sessRetryHalt.getPosture().gate, SessionGate.HaltedPinUnavailable);
  assert.equal(sessRetryHalt.getPosture().lastVerifiedAt, null);

  // 6. Progress CAS conflict merges monotonically and session wrappers enforce Rollover Separation + MAX_WRAPS_PER_OPEN.
  const progRaceBase = createMemoryV2Store();
  let injectedProgressConflict = false;
  const progRaceStore = {
    ...progRaceBase,
    async saveProgress(depId, prev, val) {
      if (!injectedProgressConflict && prev === null) {
        injectedProgressConflict = true;
        const otherTab = { ...emptyRolloverProgress(), joinedEpoch: String(e), joinSessionId: 'tab-A' };
        await progRaceBase.saveProgress(depId, null, JSON.stringify(otherTab));
      }
      return progRaceBase.saveProgress(depId, prev, val);
    },
  };
  const sessProg = await bootV2Session({
    config,
    store: progRaceStore,
    transport: fullMock.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: fullMock.signedCheckpoint }),
    nowSec: 50,
    sessionId: 'tab-B',
  });
  const afterPeerWrap = await sessProg.recordPeerWraps(e, 2);
  assert.equal(afterPeerWrap.joinedEpoch, String(e));
  assert.equal(afterPeerWrap.peerWrapsInSession, 2);
  await assert.rejects(() => sessProg.recordPeerWraps(e, 2), /Cannot exceed 3 peer wraps per open/);

  // Enforced action gates: join in same session blocks claimPersona before proving; recordSealObserved blocks same-open claim too.
  const gateStore = createMemoryV2Store();
  const sessGateJoin = await bootV2Session({
    config,
    store: gateStore,
    transport: fullMock.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: fullMock.signedCheckpoint }),
    nowSec: 50,
    openLeaseTtlSecs: 5,
    sessionId: 'open-join',
  });
  await sessGateJoin.recordJoin(e);
  await assert.rejects(() => sessGateJoin.recordJoin(e), /Rollover join already recorded/);
  await assert.rejects(
    () => sessGateJoin.claimPersona({ epoch: e, slot: 0 }),
    /Rollover Separation: join_gate and claim_gate require separate app-opens/,
  );

  const sessGateSeal = await bootV2Session({
    config,
    store: gateStore,
    transport: fullMock.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: fullMock.signedCheckpoint }),
    nowSec: 60,
    openLeaseTtlSecs: 5,
    sessionId: 'open-seal',
  });
  await sessGateSeal.recordSealObserved(e);
  await assert.rejects(
    () => sessGateSeal.claimPersona({ epoch: e, slot: 0 }),
    /must run in a later app-open after EnrollmentSeal/,
  );
  await assert.rejects(() => sessGateSeal.recordClaim(e, 0), /must run in a later app-open after EnrollmentSeal/);

  // Session 3 can claim slot 0, and is blocked from claiming slot 1 or re-claiming slot 0 in the SAME open.
  const sessGateClaim = await bootV2Session({
    config,
    store: gateStore,
    transport: fullMock.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: fullMock.signedCheckpoint }),
    nowSec: 70,
    openLeaseTtlSecs: 5,
    sessionId: 'open-claim-0',
  });
  await sessGateClaim.recordClaim(e, 0);
  await assert.rejects(() => sessGateClaim.recordClaim(e, 0, { modeOverride: RolloverMode.Day1Onboarding }), /Slot 0 already claimed/);
  await assert.rejects(
    () => sessGateClaim.claimPersona({ epoch: e, slot: 1 }),
    /Multi-Handle Separation/,
  );

  // 7. createIndexedDbV2Store rejects relaxed durability transactions when strict durability is unavailable.
  const prevIdb = globalThis.indexedDB;
  globalThis.indexedDB = {
    open() {
      const req = { result: {
        objectStoreNames: { contains: () => true },
        transaction(_name, _mode, opts) {
          return {
            durability: opts?.durability === 'strict' ? 'relaxed' : 'default',
            abort() {},
            objectStore() { throw new Error('Should abort before touching store when durability is not strict'); },
          };
        },
      } };
      queueMicrotask(() => req.onsuccess?.());
      return req;
    },
  };
  try {
    const relaxedIdb = await createIndexedDbV2Store({ dbName: 'mock-relaxed-idb' });
    assert.equal(await relaxedIdb.savePin(d, null, 'pin-data'), PinPersistenceStatus.Unavailable);
  } finally {
    globalThis.indexedDB = prevIdb;
  }
});

test('bootV2Session enforces pre-flight transport check, shared open lease, lock-free network I/O, and all guard edge cases', async () => {
  const s0 = v.V2ClientState.fromGenesis(fixtureGenesis);
  const item1 = policy(s0);
  const s1 = apply(s0, item1);
  const item2 = open(s1);
  const s2 = apply(s1, item2);
  const item3 = activate(s2);
  const baseMock = makeMockTransport({ logEntries: [item1, item2], stateGenesis: fixtureGenesis });
  const fullMock = makeMockTransport({ logEntries: [item1, item2, item3], stateGenesis: fixtureGenesis });
  const config = makeV2Config();

  // 1. Pre-flight Ohttp and Tor check happens BEFORE any bootstrap/coordinator/fetchBootstrap network calls.
  for (const mode of [v.V2TransportMode.Ohttp, v.V2TransportMode.Tor]) {
    const g = { ...structuredClone(fixtureGenesis), transport_mode: mode };
    const cfg = makeV2Config({ genesis: g, transport: mode });
    let netCalls = 0;
    const sessBlocked = await bootV2Session({
      config: cfg,
      store: createMemoryV2Store(),
      transport: {
        async bootstrap() { netCalls += 1; throw new Error('pre-flight violation'); },
        async checkpointHead() { netCalls += 1; throw new Error('pre-flight violation'); },
        async tile() { netCalls += 1; throw new Error('pre-flight violation'); },
        async leafEvidence() { netCalls += 1; throw new Error('pre-flight violation'); },
        async blob() { netCalls += 1; throw new Error('pre-flight violation'); },
      },
      fetchBootstrap: async () => { netCalls += 1; throw new Error('pre-flight violation'); },
      nowSec: 10,
      sessionId: 'preflight-' + mode,
    });
    assert.equal(sessBlocked.getPosture().gate, SessionGate.HaltedTransportPolicy);
    assert.equal(netCalls, 0);
  }

  // 1b. Direct config transitioning to Ohttp via SetTransport governance leaf halts after boot sync (SE06).
  const govOhttp = governance(s0, {
    kind: 'SetTransport',
    mode: 'Ohttp',
    ohttp_relay_url: 'https://relay.example/ohttp',
    ohttp_gateway_key_digest: '00'.repeat(32),
  });
  const govOhttpMock = makeMockTransport({ logEntries: [govOhttp], stateGenesis: fixtureGenesis });
  const sessGovOhttp = await bootV2Session({
    config,
    store: createMemoryV2Store(),
    transport: govOhttpMock.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: govOhttpMock.signedCheckpoint }),
    nowSec: 10,
    sessionId: 'gov-ohttp',
  });
  assert.equal(sessGovOhttp.getPosture().gate, SessionGate.HaltedTransportPolicy);

  // 2. Two concurrent tabs within openLeaseTtlSecs share one effective openId across join, claim, and wrap counts.
  const leaseStore = createMemoryV2Store();
  const sessTabA = await bootV2Session({
    config,
    store: leaseStore,
    transport: fullMock.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: fullMock.signedCheckpoint }),
    nowSec: 50,
    openLeaseTtlSecs: 300,
    sessionId: 'tab-alpha',
  });
  const sessTabB = await bootV2Session({
    config,
    store: leaseStore,
    transport: fullMock.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: fullMock.signedCheckpoint }),
    nowSec: 52,
    openLeaseTtlSecs: 300,
    sessionId: 'tab-beta',
  });
  assert.equal(sessTabA.getEffectiveOpenId(), 'tab-alpha');
  assert.equal(sessTabB.getEffectiveOpenId(), 'tab-alpha');
  await sessTabA.recordJoin(e);
  await assert.rejects(
    () => sessTabB.claimPersona({ epoch: e, slot: 0 }),
    /Rollover Separation: join_gate and claim_gate require separate app-opens/,
  );

  // Concurrent claims across tabs on slot 0 and slot 1 inside the same open MUST serialize cleanly,
  // and transient proving/network failure rolls back the reservation so retrying slot 0 succeeds in reaching fetch().
  const concurrentLeaseStore = createMemoryV2Store();
  let signalClaimEntered;
  const claimEnteredPromise = new Promise(resolve => { signalClaimEntered = resolve; });
  let releaseTabAClaim;
  let claimPhase = 'hold';
  let retryClaimFetched = false;
  const raceTabA = await bootV2Session({
    config,
    store: concurrentLeaseStore,
    transport: fullMock.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: fullMock.signedCheckpoint }),
    artifacts: {
      ...toProverArtifacts(config),
      fetch: () => {
        if (claimPhase === 'hold') {
          signalClaimEntered();
          return new Promise((_resolve, reject) => { releaseTabAClaim = reject; });
        }
        retryClaimFetched = true;
        return Promise.reject(new Error('RETRY_REACHED_FETCH'));
      },
    },
    nowSec: 50,
    openLeaseTtlSecs: 300,
    sessionId: 'race-tab-a',
  });
  const raceTabB = await bootV2Session({
    config,
    store: concurrentLeaseStore,
    transport: fullMock.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: fullMock.signedCheckpoint }),
    nowSec: 51,
    openLeaseTtlSecs: 300,
    sessionId: 'race-tab-b',
  });
  const claimEntropy = v.wireHex(inputs.entropy);
  const { commitment: tabACommitment } = v.semaphoreScalarAdapter(
    v.deploymentHash(d),
    v.deriveRootSecretS(claimEntropy, d),
    e,
  );
  const origRaceEpochRecord = raceTabA.getState().epochRecord.bind(raceTabA.getState());
  Object.defineProperty(raceTabA.getState(), 'epochRecord', {
    configurable: true,
    value: ep => ({ ...origRaceEpochRecord(ep), enrollmentMembers: [tabACommitment] }),
  });
  const pendingClaimA = raceTabA.claimPersona({ epoch: e, slot: 0, entropy: claimEntropy });
  await claimEnteredPromise;
  await assert.rejects(
    () => raceTabB.claimPersona({ epoch: e, slot: 1, entropy: claimEntropy }),
    /Multi-Handle Separation/,
  );
  releaseTabAClaim(new TypeError('transient network failure'));
  await assert.rejects(() => pendingClaimA, /transient network failure/);
  assert.equal(raceTabA.getProgress().claimedSlots[`${String(e)}:0`], undefined);
  claimPhase = 'retry';
  await assert.rejects(
    () => raceTabA.claimPersona({ epoch: e, slot: 0, entropy: claimEntropy }),
    /RETRY_REACHED_FETCH/,
  );
  assert.equal(retryClaimFetched, true);

  // 2b. Cross-tab lease heartbeat extends TTL beyond initial boot, backward clock skew <=60s stays active without rewinding, and large skew/expiry opens fresh.
  const hbStore = createMemoryV2Store();
  const sessHbA = await bootV2Session({
    config,
    store: hbStore,
    transport: fullMock.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: fullMock.signedCheckpoint }),
    nowSec: 50,
    openLeaseTtlSecs: 10,
    sessionId: 'hb-tab-a',
  });
  const sessHbSkew = await bootV2Session({
    config,
    store: hbStore,
    transport: fullMock.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: fullMock.signedCheckpoint }),
    nowSec: 49,
    openLeaseTtlSecs: 10,
    sessionId: 'hb-tab-skew',
  });
  assert.equal(sessHbSkew.getEffectiveOpenId(), 'hb-tab-a');
  assert.equal(JSON.parse(await hbStore.readAppOpenLease('__proxeny_origin_app_open_lease__')).lastActiveAtSec, 50);

  await sessHbA.heartbeatOpenLease(57);
  await sessHbA.recordJoin(e, { nowSec: 58 });
  const sessHbB = await bootV2Session({
    config,
    store: hbStore,
    transport: fullMock.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: fullMock.signedCheckpoint }),
    nowSec: 65,
    openLeaseTtlSecs: 10,
    sessionId: 'hb-tab-b',
  });
  assert.equal(sessHbB.getEffectiveOpenId(), 'hb-tab-a');
  await assert.rejects(
    () => sessHbB.claimPersona({ epoch: e, slot: 0 }),
    /Rollover Separation: join_gate and claim_gate require separate app-opens/,
  );
  await sessHbB.recordPeerWraps(e, 3, { nowSec: 66 });
  await assert.rejects(() => sessHbA.recordPeerWraps(e, 1, { nowSec: 67 }), /Cannot exceed 3 peer wraps per open/);

  // Expired lease (>10s idle) AND huge backward skew (>60s) start fresh app-opens.
  const sessHbFresh = await bootV2Session({
    config,
    store: hbStore,
    transport: fullMock.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: fullMock.signedCheckpoint }),
    nowSec: 80,
    openLeaseTtlSecs: 10,
    sessionId: 'hb-tab-fresh',
  });
  assert.equal(sessHbFresh.getEffectiveOpenId(), 'hb-tab-fresh');
  const sessHbHugeBackward = await bootV2Session({
    config,
    store: hbStore,
    transport: fullMock.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: fullMock.signedCheckpoint }),
    nowSec: 10,
    openLeaseTtlSecs: 10,
    sessionId: 'hb-tab-backward',
  });
  assert.equal(sessHbHugeBackward.getEffectiveOpenId(), 'hb-tab-backward');

  // 2c. joinEpoch records join progress atomically while in-flight and rolls back on failure so retries succeed (SE29/SE30).
  let joinPhase = 'hold';
  let holdFetchCount = 0;
  let retryJoinFetched = false;
  let signalJoinEntered;
  const joinEnteredPromise = new Promise(resolve => { signalJoinEntered = resolve; });
  const holdRejects = [];
  const sessJoinRollback = await bootV2Session({
    config,
    store: createMemoryV2Store(),
    transport: fullMock.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: fullMock.signedCheckpoint }),
    artifacts: {
      ...toProverArtifacts(config),
      fetch: () => {
        if (joinPhase === 'hold') {
          // One joinEpoch call fetches both wasm and zkey via Promise.all.
          if (holdFetchCount >= 2) {
            return Promise.reject(new Error('UNEXPECTED_CONCURRENT_JOIN_FETCH'));
          }
          holdFetchCount += 1;
          signalJoinEntered();
          return new Promise((_resolve, reject) => { holdRejects.push(reject); });
        }
        retryJoinFetched = true;
        return Promise.reject(new Error('JOIN_RETRY_REACHED_FETCH'));
      },
    },
    nowSec: 50,
    sessionId: 'join-rollback',
  });
  const pendingJoin = sessJoinRollback.joinEpoch({ epoch: e, entropy: v.wireHex(inputs.entropy) });
  pendingJoin.catch(() => {});
  await joinEnteredPromise;
  try {
    assert.equal(sessJoinRollback.getProgress().joinedEpoch, String(e));
    const secondJoin = sessJoinRollback.joinEpoch({ epoch: e, entropy: v.wireHex(inputs.entropy) });
    secondJoin.catch(() => {});
    let guardTimer;
    try {
      await assert.rejects(
        () => Promise.race([
          secondJoin,
          new Promise((_, reject) => {
            guardTimer = setTimeout(
              () => reject(new Error('UNEXPECTED_CONCURRENT_JOIN_BLOCKED_ON_PROVER')),
              200,
            );
          }),
        ]),
        /Rollover join already recorded/,
      );
    } finally {
      clearTimeout(guardTimer);
    }
  } finally {
    for (const rejectHold of holdRejects) {
      rejectHold(new TypeError('join prover network down'));
    }
  }
  await assert.rejects(() => pendingJoin, /join prover network down/);
  assert.equal(sessJoinRollback.getProgress().joinedEpoch, null);
  joinPhase = 'retry';
  await assert.rejects(
    () => sessJoinRollback.joinEpoch({ epoch: e, entropy: v.wireHex(inputs.entropy) }),
    /JOIN_RETRY_REACHED_FETCH/,
  );
  assert.equal(retryJoinFetched, true);

  // 3. uploadMemberWrapBatch counts claimSeqs.length before submitting; peer wraps accumulate across calls.
  await sessTabA.recordPeerWraps(e, 1);
  await sessTabA.recordPeerWraps(e, 1);
  assert.equal(sessTabA.getProgress().peerWrapsInSession, 2);
  await assert.rejects(() => sessTabA.recordPeerWraps(e, 2), /Cannot exceed 3 peer wraps per open/);

  const batchStore = createMemoryV2Store();
  const sessBatch = await bootV2Session({
    config,
    store: batchStore,
    transport: fullMock.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: fullMock.signedCheckpoint }),
    nowSec: 50,
    sessionId: 'batch-len',
  });
  await assert.rejects(
    () => sessBatch.uploadMemberWrapBatch({ epoch: e, batchSlot: 0n, claimSeqs: [1n, 2n, 3n], boardKey: fill(32, 0xff) }),
    /Wrong epoch key commitment/,
  );
  assert.equal(sessBatch.getProgress().peerWrapsInSession, 3);
  await assert.rejects(() => sessBatch.recordPeerWraps(e, 1), /Cannot exceed 3 peer wraps per open/);

  // 4. Pin CAS lock is strictly local and never held across network I/O.
  const lockCheckStore = createMemoryV2Store();
  let inPinLock = false;
  const wrappedLockStore = {
    ...lockCheckStore,
    async withExclusiveLock(name, fn) {
      const isPinLock = String(name).startsWith('pin:');
      if (isPinLock) inPinLock = true;
      try {
        return await lockCheckStore.withExclusiveLock(name, fn);
      } finally {
        if (isPinLock) inPinLock = false;
      }
    },
  };
  await bootV2Session({
    config,
    store: wrappedLockStore,
    transport: {
      ...fullMock.transport,
      async bootstrap() { assert.equal(inPinLock, false); return fullMock.transport.bootstrap(); },
      async checkpointHead() { assert.equal(inPinLock, false); return fullMock.transport.checkpointHead(); },
      async tile(p) { assert.equal(inPinLock, false); return fullMock.transport.tile(p); },
    },
    fetchBootstrap: async () => { assert.equal(inPinLock, false); return { signed_checkpoint: fullMock.signedCheckpoint }; },
    nowSec: 50,
    sessionId: 'lock-free-net',
  });

  // 5. Wrap progress ticks isolate cleanly in both recordWrapPageProgress and fetchWrapForClaim (O-PW03a/b + O-S-wrapready/claimready/postready/http5xx).
  let fetchedPagesSeen = [];
  const wrapMockTransport = {
    ...fullMock.transport,
    fetchWrapBitmap: () => ({ bytes: v.packPaddedBitmapBucket(e, fill(1, 0), 1), totalPages: 4 }),
    fetchWrapPage: (_ep, idx) => {
      fetchedPagesSeen.push(idx);
      return padded({
        epoch: String(e),
        page_index: String(idx),
        total_pages: '4',
        records: [],
      });
    },
  };
  const wrapStore = createMemoryV2Store();
  const sessWrap = await bootV2Session({
    config,
    store: wrapStore,
    transport: wrapMockTransport,
    fetchBootstrap: async () => ({ signed_checkpoint: fullMock.signedCheckpoint }),
    nowSec: 50,
    sessionId: 'wrap-resume',
  });
  await sessWrap.recordWrapPageProgress({ tickId: 'tick-old', pageIndex: 0, totalPages: 4, records: [] });
  await sessWrap.recordWrapPageProgress({ tickId: 'tick-old', pageIndex: 2, totalPages: 4, records: [] });
  assert.deepEqual(sessWrap.getProgress().wrapProgress.fetchedPages, [0, 2]);
  Object.defineProperty(sessWrap.getState(), 'claims', {
    configurable: true,
    value: new Map([[4n, {
      epoch: e,
      slot: v.PersonaSlot.Primary,
      kemPubE: keys.kemPub,
      kemPubField: BigInt(keys.kemPubField),
      wrapOwnerPkE: keys.ownerPk,
    }]]),
  });
  // Different tickId MUST NOT resume [0, 2] from tick-old -> must fetch all 4 pages (0,1,2,3).
  const fetchNewRes = await sessWrap.fetchWrapForClaim({
    tickId: 'tick-new',
    epoch: e,
    claimSeq: 4n,
    entropy: v.wireHex(inputs.entropy),
    credential: { kind: 'read-token', token: v.wireHex(keys.readToken) },
  });
  assert.equal(fetchNewRes.status, 'pending');
  assert.deepEqual([...fetchedPagesSeen].sort((a, b) => a - b), [0, 1, 2, 3]);

  // Concurrent advancing session.sync() MUST NOT free a WASM state handle still leased by an in-flight action (SE35).
  {
    const concStore = createMemoryV2Store();
    let concMock = makeMockTransport({ logEntries: [item1, item2], stateGenesis: config.genesis });
    let releasePage;
    let pageEntered;
    const pageBlocked = new Promise(resolve => { releasePage = resolve; });
    const waitPageEntered = new Promise(resolve => { pageEntered = resolve; });
    const concTransport = {
      bootstrap: () => concMock.transport.bootstrap(),
      checkpoint: () => concMock.transport.checkpoint(),
      checkpointHead: () => concMock.transport.checkpointHead(),
      tile: p => concMock.transport.tile(p),
      leafEvidence: s => concMock.transport.leafEvidence(s),
      blob: k => concMock.transport.blob(k),
      fetchWrapBitmap: () => ({ bytes: v.packPaddedBitmapBucket(e, fill(1, 0), 1), totalPages: 1 }),
      fetchWrapPage: async (_ep, idx) => {
        pageEntered();
        await pageBlocked;
        return padded({
          epoch: String(e),
          page_index: String(idx),
          total_pages: '1',
          records: [{
            epoch: String(e),
            claim_seq: '4',
            kem_pub_field: String(keys.kemPubField),
            wrapper_role: 'admin',
            xwing_ct: v.encodeBase64(fill(1120, 0)),
            aead_nonce: '00'.repeat(12),
            wrapped_board_key: '00'.repeat(48),
          }],
        });
      },
    };
    const sessConc = await bootV2Session({
      config,
      store: concStore,
      transport: concTransport,
      fetchBootstrap: async () => ({ signed_checkpoint: concMock.signedCheckpoint }),
      nowSec: 50,
      sessionId: 'conc-wrap-sync',
    });
    const leasedHandle = sessConc.getState();
    assert.equal(leasedHandle.treeSize, 2n);
    Object.defineProperty(leasedHandle, 'claims', {
      configurable: true,
      value: new Map([[4n, {
        epoch: e,
        slot: v.PersonaSlot.Primary,
        kemPubE: keys.kemPub,
        kemPubField: BigInt(keys.kemPubField),
        wrapOwnerPkE: keys.ownerPk,
      }]]),
    });
    const inFlightWrap = sessConc.fetchWrapForClaim({
      tickId: 'tick-conc',
      epoch: e,
      claimSeq: 4n,
      entropy: v.wireHex(inputs.entropy),
      credential: { kind: 'read-token', token: v.wireHex(keys.readToken) },
    });
    await waitPageEntered;
    // Advance the server while fetchWrapForClaim is blocked mid-flight on fetchWrapPage.
    concMock = fullMock;
    const syncedPosture = await sessConc.sync(51);
    assert.equal(syncedPosture.gate, SessionGate.Ready);
    assert.equal(sessConc.getState().treeSize, 3n);
    // Superseded handle MUST remain alive while fetchWrapForClaim holds its lease.
    assert.equal(leasedHandle.treeSize, 2n);
    releasePage();
    const wrapOutcome = await inFlightWrap;
    assert.equal(wrapOutcome.status, 'malformed');
    // Once the in-flight action settles, the retired handle MUST be freed promptly.
    assert.throws(() => leasedHandle.treeSize, /Protocol state handle was freed/);
    sessConc.dispose();
  }

  // Recording progress for tick-new resets old fetchedPages instead of merging across tickIds (O-PW03a).
  const storeOldTick = createMemoryV2Store();
  const sessOldTick = await bootV2Session({
    config,
    store: storeOldTick,
    transport: fullMock.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: fullMock.signedCheckpoint }),
    nowSec: 50,
    sessionId: 'wrap-reset',
  });
  await sessOldTick.recordWrapPageProgress({ tickId: 'tick-1', pageIndex: 1, totalPages: 3, records: [] });
  await sessOldTick.recordWrapPageProgress({ tickId: 'tick-2', pageIndex: 0, totalPages: 3, records: [] });
  assert.deepEqual(sessOldTick.getProgress().wrapProgress.fetchedPages, [0]);

  // 4xx HTTP error classifies as ServerRefused (Ready when hasSyncedState), NOT NetworkOffline (O-S-http5xx).
  let return400 = false;
  const httpErrSess = await bootV2Session({
    config,
    store: createMemoryV2Store(),
    transport: {
      ...fullMock.transport,
      checkpointHead: async () => {
        if (return400) throw new v.V2HttpError(400, 'Bad request');
        return fullMock.transport.checkpointHead();
      },
    },
    fetchBootstrap: async () => ({ signed_checkpoint: fullMock.signedCheckpoint }),
    nowSec: 50,
    sessionId: 'http-400',
  });
  return400 = true;
  const after400 = await httpErrSess.sync(51);
  assert.equal(after400.gate, SessionGate.Ready);
  assert.equal(after400.banners.find(b => b.kind === UiBannerKind.ServerRefused)?.kind, UiBannerKind.ServerRefused);

  // Halted sessions reject recordWrapPageProgress, claimPersona, postContent, uploadMemberWrapBatch (O-S-wrapready/claimready/postready).
  const haltedStore = createMemoryV2Store({ durabilityAvailable: false });
  const haltedSess = await bootV2Session({
    config,
    store: haltedStore,
    transport: fullMock.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: fullMock.signedCheckpoint }),
    nowSec: 50,
    sessionId: 'halted-ops',
  });
  await assert.rejects(
    () => haltedSess.recordWrapPageProgress({ tickId: 't', pageIndex: 0, totalPages: 1 }),
    /Session not ready/,
  );
  await assert.rejects(() => haltedSess.claimPersona({ epoch: e, slot: 0 }), /Session not ready/);
  assert.throws(() => haltedSess.postContent('board', {}), /Session not ready/);
  assert.throws(() => haltedSess.publishPersonaName({}), /Session not ready/);
  assert.throws(() => haltedSess.votePoll({}), /Session not ready/);
  await assert.rejects(() => haltedSess.uploadMemberWrapBatch({ epoch: e, batchSlot: 0n, claimSeqs: [1n] }), /Session not ready/);

  // 6. Mid-session sync() alarm persists AND acknowledgeAndResetAlarm refuses when clearAlarm fails (O-PW07 + F-SE-ackclear).
  const midRollbackMock = makeMockTransport({ logEntries: [item1], stateGenesis: fixtureGenesis });
  const midStore = createMemoryV2Store();
  let sendMidRollback = false;
  const sessMidAlarm = await bootV2Session({
    config,
    store: midStore,
    transport: {
      ...fullMock.transport,
      checkpointHead: () => (sendMidRollback ? midRollbackMock.transport.checkpointHead() : fullMock.transport.checkpointHead()),
    },
    fetchBootstrap: async () => ({ signed_checkpoint: fullMock.signedCheckpoint }),
    nowSec: 50,
    sessionId: 'mid-alarm',
  });
  sendMidRollback = true;
  const haltedMid = await sessMidAlarm.sync(55);
  assert.equal(haltedMid.gate, SessionGate.HaltedCompromise);
  assert.ok(await midStore.readAlarm('__proxeny_origin_alarm__'));

  const cantClearStore = {
    ...midStore,
    async clearAlarm() { return PinPersistenceStatus.Retry; },
  };
  const sessCantClear = await bootV2Session({
    config,
    store: cantClearStore,
    transport: fullMock.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: fullMock.signedCheckpoint }),
    nowSec: 56,
    sessionId: 'cant-clear',
  });
  await assert.rejects(() => sessCantClear.acknowledgeAndResetAlarm(), /Could not clear persisted alarm/);

  // 7. Concurrent pin CAS: older divergent pin triggers V2AuditAlarm (O-PW09), same-size divergent pin triggers AuditCheckpointMismatch (F-SE-samesize), and progress Unavailable halts gate (O-PW10).
  const olderDivergentPin = v.pinFromState(baseMock.state);
  const olderDivMock = makeMockTransport({ logEntries: [item1, item2], stateGenesis: fixtureGenesis, checkpointSeed: fill(32, 0x44) });
  const badOlderPin = v.parsePin(v.serializePin(olderDivergentPin));
  badOlderPin.rootHash.fill(0xab);
  const olderDivStore = createMemoryV2Store();
  let injectedOlderDiv = false;
  const olderRaceStore = {
    ...olderDivStore,
    async savePin(depId, prev, val) {
      if (!injectedOlderDiv && prev === null) {
        injectedOlderDiv = true;
        await olderDivStore.savePin(depId, null, v.serializePin(badOlderPin));
      }
      return olderDivStore.savePin(depId, prev, val);
    },
  };
  const sessOlderDiv = await bootV2Session({
    config,
    store: olderRaceStore,
    transport: olderDivMock.transport.checkpoint ? fullMock.transport : fullMock.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: fullMock.signedCheckpoint }),
    nowSec: 50,
    sessionId: 'older-div',
  });
  assert.equal(sessOlderDiv.getPosture().gate, SessionGate.HaltedCompromise);

  const sameSizeDivStore = createMemoryV2Store();
  const sameSizeBadPin = v.parsePin(v.serializePin(v.pinFromState(fullMock.state)));
  sameSizeBadPin.rootHash.fill(0xcd);
  let injectedSameSizeDiv = false;
  const sameSizeRaceStore = {
    ...sameSizeDivStore,
    async savePin(depId, prev, val) {
      if (!injectedSameSizeDiv && prev === null) {
        injectedSameSizeDiv = true;
        await sameSizeDivStore.savePin(depId, null, v.serializePin(sameSizeBadPin));
      }
      return sameSizeDivStore.savePin(depId, prev, val);
    },
  };
  const sessSameSizeDiv = await bootV2Session({
    config,
    store: sameSizeRaceStore,
    transport: fullMock.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: fullMock.signedCheckpoint }),
    nowSec: 50,
    sessionId: 'same-size-div',
  });
  assert.equal(sessSameSizeDiv.getPosture().gate, SessionGate.HaltedCompromise);
  assert.equal(sessSameSizeDiv.getPosture().alarmEvidence.kind, v.AuditAlarmKind.AuditCheckpointMismatch);

  const unavailProgBase = createMemoryV2Store();
  const sessUnavailProg = await bootV2Session({
    config,
    store: { ...unavailProgBase, saveProgress: async () => PinPersistenceStatus.Unavailable },
    transport: fullMock.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: fullMock.signedCheckpoint }),
    nowSec: 50,
    sessionId: 'unavail-prog',
  });
  await assert.rejects(() => sessUnavailProg.recordJoin(e), /Strict storage unavailable/);
  assert.equal(sessUnavailProg.getPosture().gate, SessionGate.HaltedPinUnavailable);

  // 8. Malformed static bootstrap.json rejected (F-SE-bundle), and k=1 coordPk rotation still forces fetchBootstrap (F-SE-fchange).
  const sessBadBoot = await bootV2Session({
    config,
    store: createMemoryV2Store(),
    transport: fullMock.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: 123 }),
    nowSec: 50,
    sessionId: 'bad-boot-json',
  });
  assert.equal(sessBadBoot.getPosture().gate, SessionGate.HaltedTrustFailure);
  assert.match(sessBadBoot.getPosture().banners[0].message, /Static bootstrap\.json missing signed_checkpoint/);

  const w1Seed = fill(32, 9);
  const w1Entry = { name: 'w1.example', pub_key: hex(ed25519.getPublicKey(w1Seed)) };
  const k1Genesis = { ...structuredClone(fixtureGenesis), witnesses: { threshold_k: '1', witnesses: [w1Entry] } };
  const k1Config = makeV2Config({ k: 1, trustMode: v.WitnessTrustMode.Witnessed, witnesses: [w1Entry], genesis: k1Genesis });
  const k1S0 = v.V2ClientState.fromGenesis(k1Genesis);
  const k1S1 = apply(k1S0, item1);
  const k1Checkpoint = checkpoint(k1S1, { witnesses: [{ name: 'w1.example', seed: w1Seed }] });
  const k1Mock = makeMockTransport({ logEntries: [item1], checkpointNote: k1Checkpoint, stateGenesis: k1Genesis });
  const k1Store = createMemoryV2Store();
  const oldCoordPin = v.pinFromState(k1S0);
  oldCoordPin.coordPk.fill(0x22);
  await k1Store.savePin(d, null, v.serializePin(oldCoordPin));
  let k1BootFetches = 0;
  const sessK1Rot = await bootV2Session({
    config: k1Config,
    store: k1Store,
    transport: k1Mock.transport,
    fetchBootstrap: async () => {
      k1BootFetches += 1;
      return { signed_checkpoint: k1Checkpoint };
    },
    nowSec: 50,
    sessionId: 'k1-coord-rot',
  });
  assert.equal(k1BootFetches, 1);
  assert.equal(sessK1Rot.getPosture().gate, SessionGate.HaltedTrustFailure);

  // Matching k=1 pin does NOT refetch static bootstrap.json.
  const k1MatchStore = createMemoryV2Store();
  await k1MatchStore.savePin(d, null, v.serializePin(v.pinFromState(k1S1)));
  let k1MatchFetches = 0;
  const sessK1Match = await bootV2Session({
    config: k1Config,
    store: k1MatchStore,
    transport: k1Mock.transport,
    fetchBootstrap: async () => {
      k1MatchFetches += 1;
      return { signed_checkpoint: k1Checkpoint };
    },
    nowSec: 50,
    sessionId: 'k1-match',
  });
  assert.equal(k1MatchFetches, 0);
  assert.equal(sessK1Match.getPosture().gate, SessionGate.Ready);

  // 9. IndexedDB CAS mismatch returns Retry (F-ST-idbcas) and tx.onabort returns Unavailable (F-ST-idbabort).
  const prevIdb2 = globalThis.indexedDB;
  let idbTestMode = 'cas';
  globalThis.indexedDB = {
    open() {
      const req = {
        result: {
          objectStoreNames: { contains: () => true },
          transaction() {
            const tx = {
              durability: 'strict',
              abort() {},
              objectStore() {
                return {
                  get() {
                    const getReq = { result: 'different-prev' };
                    queueMicrotask(() => {
                      getReq.onsuccess?.();
                      if (idbTestMode === 'abort') tx.onabort?.();
                      else tx.oncomplete?.();
                    });
                    return getReq;
                  },
                  put() {},
                  delete() {},
                };
              },
            };
            return tx;
          },
        },
      };
      queueMicrotask(() => req.onsuccess?.());
      return req;
    },
  };
  try {
    const idbStore = await createIndexedDbV2Store({ dbName: 'mock-cas-abort' });
    idbTestMode = 'cas';
    assert.equal(await idbStore.savePin(d, null, 'v1'), PinPersistenceStatus.Retry);
    idbTestMode = 'abort';
    assert.equal(await idbStore.savePin(d, 'different-prev', 'v2'), PinPersistenceStatus.Unavailable);
  } finally {
    globalThis.indexedDB = prevIdb2;
  }

  // 10. Remaining session guards: recordSealObserved idempotency + halted, uploadMemberWrapBatch empty batch,
  //     planRollover halted/invalid clock, fetchWrapForClaim halted, completedTicks persistence, and mid-session SetTransport(Ohttp).
  const gStore = createMemoryV2Store();
  const sessG1 = await bootV2Session({
    config,
    store: gStore,
    transport: fullMock.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: fullMock.signedCheckpoint }),
    nowSec: 50,
    openLeaseTtlSecs: 5,
    sessionId: 'seal-open-1',
  });
  await sessG1.recordSealObserved(e);
  const sessG2 = await bootV2Session({
    config,
    store: gStore,
    transport: fullMock.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: fullMock.signedCheckpoint }),
    nowSec: 60,
    openLeaseTtlSecs: 5,
    sessionId: 'seal-open-2',
  });
  const afterRepeatSeal = await sessG2.recordSealObserved(e);
  assert.equal(afterRepeatSeal.sealObservedSessionId, 'seal-open-1');
  assert.equal(sessG2.planRollover({ targetEpoch: e, currentNowSec: 120 }).step, RolloverStep.JoinNextEpoch);
  assert.throws(() => sessG2.planRollover({ targetEpoch: e, currentNowSec: -1 }), /Explicit non-negative integer nowSec/);
  await sessG2.recordWrapPageProgress({ tickId: 'e1:mid', pageIndex: 0, totalPages: 2, records: [] });
  await sessG2.recordWrapPageProgress({ tickId: 'e1:mid', pageIndex: 1, totalPages: 2, records: [] });
  assert.deepEqual(sessG2.getProgress().completedTicks, ['e1:mid']);
  await assert.rejects(
    () => sessG2.uploadMemberWrapBatch({ epoch: e, batchSlot: 0n, claimSeqs: [] }),
    /Member batch must contain one to three wraps/,
  );

  const haltedG = await bootV2Session({
    config,
    store: createMemoryV2Store({ durabilityAvailable: false }),
    transport: fullMock.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: fullMock.signedCheckpoint }),
    nowSec: 50,
    sessionId: 'halted-g',
  });
  await assert.rejects(() => haltedG.joinEpoch({ epoch: e }), /Session not ready/);
  await assert.rejects(() => haltedG.recordSealObserved(e), /Session not ready/);
  await assert.rejects(() => haltedG.recordPeerWraps(e, 1), /Session not ready/);
  await assert.rejects(() => haltedG.fetchWrapForClaim({ tickId: 't', epoch: e, claimSeq: 1n }), /Session not ready/);
  assert.throws(() => haltedG.planRollover({ targetEpoch: e, currentNowSec: 50 }), /Session not ready/);

  // Mid-session sync() observing SetTransport(Ohttp) halts as HaltedTransportPolicy (SE31).
  const item4Ohttp = governance(fullMock.state, {
    kind: 'SetTransport',
    mode: 'Ohttp',
    ohttp_relay_url: 'https://relay.example/ohttp',
    ohttp_gateway_key_digest: '00'.repeat(32),
  });
  const midOhttpMock = makeMockTransport({ logEntries: [item1, item2, item3, item4Ohttp], stateGenesis: fixtureGenesis });
  let serveOhttpHead = false;
  const sessMidOhttp = await bootV2Session({
    config,
    store: createMemoryV2Store(),
    transport: {
      ...midOhttpMock.transport,
      checkpointHead: () => (serveOhttpHead ? midOhttpMock.transport.checkpointHead() : fullMock.transport.checkpointHead()),
    },
    fetchBootstrap: async () => ({ signed_checkpoint: fullMock.signedCheckpoint }),
    nowSec: 50,
    sessionId: 'mid-sync-ohttp',
  });
  assert.equal(sessMidOhttp.getPosture().gate, SessionGate.Ready);
  serveOhttpHead = true;
  const postOhttp = await sessMidOhttp.sync(55);
  assert.equal(postOhttp.gate, SessionGate.HaltedTransportPolicy);
});
