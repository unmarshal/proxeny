import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex as hex } from '@noble/hashes/utils.js';
import * as v from '../../sdk/v2/index.mjs';
import { BannerSeverity, evaluateSessionPosture, SessionGate, UiBannerKind, WasmTrapState } from '../../pwa/v2/alarm.mjs';
import {
  bootV2BrowserRuntime,
  classifyCommunityConfigResponse,
  ConfigLoadOutcome,
  createCrossTabAlarmBus,
  createDefaultBlobCredential,
  createTimeoutFetch,
  evaluateOriginProtocolStickiness,
  formatV2PostureStatus,
  inspectPersistedV2Origin,
  loadPinnedBrowserWasm,
  OriginBootDecision,
  persistOriginDowngradeAlarm,
  resolveV2FeatureGate,
  startOpenLeaseHeartbeat,
  startPeriodicSync,
  V2_ORIGIN_BOUND_MARKER_KEY,
  V2FeatureGate,
} from '../../pwa/v2/runtime.mjs';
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
import {
  bootV2Session,
  classifyLeaseRefresh,
  classifyStatePinAlignment,
  LeaseRefreshAction,
  ORIGIN_ALARM_KEY,
  ORIGIN_LEASE_KEY,
  StatePinAlignment,
  toProverArtifacts,
} from '../../pwa/v2/session.mjs';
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

const repoRoot = fileURLToPath(new URL('../../', import.meta.url));

function resolveLocalWasmArtifacts() {
  const pkgDir = process.env.PROXENY_WASM_PKG_DIR
    ? resolve(process.env.PROXENY_WASM_PKG_DIR)
    : resolve(repoRoot, process.env.CARGO_TARGET_DIR ?? 'target', 'wasm-pkg');
  const expectedSha256 = (
    process.env.PROXENY_EXPECTED_WASM_SHA256
    ?? readFileSync(resolve(repoRoot, 'nix/wasm-core.sha256'), 'utf8')
  ).trim();
  const wasmBytes = readFileSync(resolve(pkgDir, 'proxeny_core_wasm_bg.wasm'));
  const bindingsUrl = pathToFileURL(resolve(pkgDir, 'proxeny_core_wasm.js')).href;
  return { wasmBytes, bindingsUrl, expectedSha256 };
}

function createFakeEventTarget(initialState = {}) {
  const listeners = new Map();
  return {
    ...initialState,
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, new Set());
      listeners.get(type).add(fn);
    },
    removeEventListener(type, fn) {
      listeners.get(type)?.delete(fn);
    },
    dispatch(type) {
      for (const fn of [...(listeners.get(type) ?? [])]) {
        fn();
      }
    },
    listenerCount(type) {
      return listeners.get(type)?.size ?? 0;
    },
  };
}

test('resolveV2FeatureGate, formatV2PostureStatus, loadPinnedBrowserWasm, and startOpenLeaseHeartbeat enforce fail-closed runtime guards', async () => {
  // Feature gate resolution: disabled by default, ?v2=0 overrides build/storage flags.
  assert.equal(resolveV2FeatureGate(), V2FeatureGate.Disabled);
  assert.equal(resolveV2FeatureGate({ search: '?v2=1' }), V2FeatureGate.Enabled);
  assert.equal(resolveV2FeatureGate({ search: '?foo=bar&v2=true' }), V2FeatureGate.Enabled);
  assert.equal(resolveV2FeatureGate({ buildEnabled: true }), V2FeatureGate.Enabled);
  assert.equal(resolveV2FeatureGate({ storageFlag: '1' }), V2FeatureGate.Enabled);
  assert.equal(resolveV2FeatureGate({ buildEnabled: true, storageFlag: '1', search: '?v2=0' }), V2FeatureGate.Disabled);
  assert.equal(resolveV2FeatureGate({ buildEnabled: true, search: '?v2=false' }), V2FeatureGate.Disabled);

  // Posture formatting covers all SessionGate cases.
  assert.equal(formatV2PostureStatus({ gate: SessionGate.Ready, banners: [] }).badgeText, 'v2 Verified');
  assert.equal(formatV2PostureStatus({ gate: SessionGate.NotSynced, banners: [] }).badgeText, 'v2 Offline');
  assert.equal(formatV2PostureStatus({ gate: SessionGate.HaltedCompromise, banners: [] }).isError, true);
  assert.equal(formatV2PostureStatus({ gate: SessionGate.HaltedPinUnavailable, banners: [] }).badgeText, 'v2 Halted');
  assert.equal(formatV2PostureStatus({ gate: SessionGate.HaltedTransportPolicy, banners: [] }).isError, true);
  assert.equal(formatV2PostureStatus({ gate: SessionGate.HaltedTrustFailure, banners: [] }).isError, true);
  assert.equal(formatV2PostureStatus(null).badgeText, 'v2 Locked');

  // loadPinnedBrowserWasm fails closed on bad SHA format, bad HTTP responses, and tampered bytes before importing bindings.
  const { wasmBytes, bindingsUrl, expectedSha256 } = resolveLocalWasmArtifacts();
  await assert.rejects(
    () => loadPinnedBrowserWasm({ wasmUrl: './a.wasm', bindingsUrl, expectedSha256: 'not-a-sha', allowReinit: true }),
    /Invalid pinned WASM SHA-256 format/,
  );
  for (const badResp of [
    { ok: true, status: 206, redirected: false, type: 'basic', arrayBuffer: async () => wasmBytes.buffer },
    { ok: true, status: 200, redirected: true, type: 'basic', arrayBuffer: async () => wasmBytes.buffer },
    { ok: true, status: 200, redirected: false, type: 'opaque', arrayBuffer: async () => wasmBytes.buffer },
  ]) {
    await assert.rejects(
      () => loadPinnedBrowserWasm({
        wasmUrl: './proxeny-core-wasm.wasm',
        bindingsUrl,
        expectedSha256,
        fetchFn: async () => badResp,
        allowReinit: true,
      }),
      /Invalid HTTP response loading pinned WASM/,
    );
  }
  let importedOnTamper = false;
  await assert.rejects(
    () => loadPinnedBrowserWasm({
      wasmUrl: './proxeny-core-wasm.wasm',
      bindingsUrl,
      expectedSha256,
      fetchFn: async () => ({
        ok: true,
        status: 200,
        redirected: false,
        type: 'basic',
        arrayBuffer: async () => Uint8Array.from([0x00, 0x61, 0x73, 0x6d]).buffer,
      }),
      importBindings: async () => {
        importedOnTamper = true;
        throw new Error('should not import bindings on SHA-256 mismatch');
      },
      allowReinit: true,
    }),
    /Pinned WASM SHA-256 mismatch/,
  );
  assert.equal(importedOnTamper, false);

  const loaded = await loadPinnedBrowserWasm({
    wasmUrl: './proxeny-core-wasm.wasm',
    bindingsUrl,
    expectedSha256,
    fetchFn: async () => ({
      ok: true,
      status: 200,
      redirected: false,
      type: 'basic',
      arrayBuffer: async () => wasmBytes.buffer.slice(wasmBytes.byteOffset, wasmBytes.byteOffset + wasmBytes.byteLength),
    }),
    importBindings: url => import(url),
    allowReinit: true,
  });
  assert.equal(loaded.sha256, expectedSha256);
  assert.equal(loaded.alreadyInitialized, false);

  // startOpenLeaseHeartbeat: fires on interval, visibilitychange(visible), focus; ignores hidden; catches errors; cleans up on stop().
  assert.throws(() => startOpenLeaseHeartbeat({ session: null }), /heartbeatOpenLease/);
  assert.throws(() => startOpenLeaseHeartbeat({ session: { heartbeatOpenLease: async () => {} }, intervalMs: 0 }), /positive integer/);

  const ticks = [];
  const errors = [];
  let failNext = false;
  let clock = 100;
  let scheduledCallback = null;
  let clearedId = null;
  const visibilityTarget = createFakeEventTarget({ visibilityState: 'hidden' });
  const focusTarget = createFakeEventTarget();
  const hb = startOpenLeaseHeartbeat({
    session: {
      async heartbeatOpenLease(ts) {
        if (failNext) {
          failNext = false;
          throw new Error('transient lease failure');
        }
        ticks.push(ts);
      },
    },
    intervalMs: 1000,
    nowSec: () => clock,
    setIntervalFn: fn => {
      scheduledCallback = fn;
      return 42;
    },
    clearIntervalFn: id => {
      clearedId = id;
    },
    visibilityTarget,
    focusTarget,
    onError: err => errors.push(err.message),
  });

  // Interval tick skips while hidden, then fires when visible.
  scheduledCallback();
  await new Promise(r => setImmediate(r));
  assert.deepEqual(ticks, []);
  visibilityTarget.visibilityState = 'visible';
  scheduledCallback();
  await new Promise(r => setImmediate(r));
  assert.deepEqual(ticks, [100]);

  // Hidden visibilitychange is ignored; visible triggers beat.
  clock = 110;
  visibilityTarget.visibilityState = 'hidden';
  visibilityTarget.dispatch('visibilitychange');
  await new Promise(r => setImmediate(r));
  assert.deepEqual(ticks, [100]);
  visibilityTarget.visibilityState = 'visible';
  visibilityTarget.dispatch('visibilitychange');
  await new Promise(r => setImmediate(r));
  assert.deepEqual(ticks, [100, 110]);

  // Focus triggers beat; errors go to onError.
  clock = 120;
  failNext = true;
  focusTarget.dispatch('focus');
  await new Promise(r => setImmediate(r));
  assert.deepEqual(errors, ['transient lease failure']);

  // Stop cleans up timer and listeners and suppresses future beats.
  hb.stop();
  assert.equal(clearedId, 42);
  assert.equal(visibilityTarget.listenerCount('visibilitychange'), 0);
  assert.equal(focusTarget.listenerCount('focus'), 0);
  clock = 130;
  await hb.beat();
  assert.deepEqual(ticks, [100, 110]);
});

test('bootV2BrowserRuntime stays inert behind disabled flag and wires WASM, session, open-lease heartbeat, and pagehide cleanup when enabled', async () => {
  const s0 = v.V2ClientState.fromGenesis(fixtureGenesis);
  const item1 = policy(s0);
  const s1 = apply(s0, item1);
  const item2 = open(s1);
  const s2 = apply(s1, item2);
  const item3 = activate(s2);
  const mock = makeMockTransport({ logEntries: [item1, item2, item3], stateGenesis: fixtureGenesis });
  const frozenBootstrap = await mock.transport.bootstrap();
  const runtimeTransport = {
    ...mock.transport,
    bootstrap: async () => frozenBootstrap,
  };
  const config = makeV2Config();
  const { wasmBytes, bindingsUrl, expectedSha256 } = resolveLocalWasmArtifacts();

  // Disabled gate makes zero fetch, store, or transport calls.
  let fetchCalls = 0;
  const disabledRuntime = await bootV2BrowserRuntime({
    config,
    buildEnabled: false,
    search: '',
    storageFlag: null,
    wasmUrl: './proxeny-core-wasm.wasm',
    bindingsUrl,
    expectedWasmSha256: expectedSha256,
    allowReinit: true,
    fetchFn: async () => {
      fetchCalls += 1;
      throw new Error('must not fetch when disabled');
    },
    transport: {
      async bootstrap() { throw new Error('must not contact coordinator when disabled'); },
      async checkpointHead() { throw new Error('must not contact coordinator when disabled'); },
    },
  });
  assert.equal(disabledRuntime.gate, V2FeatureGate.Disabled);
  assert.equal(disabledRuntime.session, null);
  assert.equal(disabledRuntime.getPosture(), null);
  assert.equal(fetchCalls, 0);

  // Enabled gate verifies WASM, boots session, updates appOpenLeases on heartbeat, and frees handle on pagehide.
  const store = createMemoryV2Store();
  let clock = 50;
  const postures = [];
  const intervalFns = [];
  let clearedCount = 0;
  const unloadTarget = createFakeEventTarget();
  const runtime = await bootV2BrowserRuntime({
    config,
    buildEnabled: false,
    search: '?v2=1',
    wasmUrl: './proxeny-core-wasm.wasm',
    bindingsUrl,
    expectedWasmSha256: expectedSha256,
    store,
    transport: runtimeTransport,
    fetchBootstrap: async () => ({ signed_checkpoint: mock.signedCheckpoint }),
    fetchFn: async () => ({
      ok: true,
      status: 200,
      redirected: false,
      type: 'basic',
      arrayBuffer: async () => wasmBytes.buffer.slice(wasmBytes.byteOffset, wasmBytes.byteOffset + wasmBytes.byteLength),
    }),
    importBindings: url => import(url),
    allowReinit: true,
    nowSec: () => clock,
    sessionId: 'browser-runtime-open',
    heartbeatIntervalMs: 5000,
    setIntervalFn: fn => {
      intervalFns.push(fn);
      return intervalFns.length;
    },
    clearIntervalFn: () => {
      clearedCount += 1;
    },
    visibilityTarget: createFakeEventTarget({ visibilityState: 'visible' }),
    focusTarget: createFakeEventTarget(),
    unloadTarget,
    onPosture: posture => postures.push(posture.gate),
  });

  assert.equal(runtime.gate, V2FeatureGate.Enabled);
  assert.equal(runtime.wasm.sha256, expectedSha256);
  assert.equal(runtime.getPosture().gate, SessionGate.Ready);
  assert.equal(runtime.session.getState().treeSize, 3n);
  assert.deepEqual(postures, [SessionGate.Ready]);

  const leaseBefore = JSON.parse(await store.readAppOpenLease('__proxeny_origin_app_open_lease__'));
  assert.equal(leaseBefore.openId, 'browser-runtime-open');
  assert.equal(leaseBefore.lastActiveAtSec, 50);

  clock = 75;
  assert.equal(intervalFns.length, 2);
  intervalFns[0]();
  await runtime.heartbeat.beat();
  const leaseAfter = JSON.parse(await store.readAppOpenLease('__proxeny_origin_app_open_lease__'));
  assert.equal(leaseAfter.openId, 'browser-runtime-open');
  assert.equal(leaseAfter.lastActiveAtSec, 75);

  const syncedPosture = await runtime.sync(80);
  assert.equal(syncedPosture.gate, SessionGate.Ready);
  assert.deepEqual(postures, [SessionGate.Ready, SessionGate.Ready]);

  // pagehide disposes runtime, stops heartbeat + periodic sync timers, and frees WASM protocol state handle.
  const handleBeforeDispose = runtime.session.getState();
  unloadTarget.dispatch('pagehide');
  assert.equal(clearedCount, 2);
  assert.equal(runtime.session.getState(), null);
  assert.throws(() => handleBeforeDispose.treeSize, /Protocol state handle was freed/);
});

test('origin protocol stickiness, cross-tab alarms, trap recovery, persisted transport policy, lease-fork prevention, pending-claim expiry, timeouts, and bundled vkeys/PoW', async () => {
  // 1. DEFAULT_V2_VERIFYING_KEYS matches committed interop/v2/vectors.json exactly.
  assert.deepEqual(v.DEFAULT_V2_VERIFYING_KEYS, {
    join_gate: vectors.vkeys.join_gate,
    claim_gate: vectors.vkeys.claim_gate,
    ban_chunk_gate: vectors.vkeys.ban_chunk_gate,
  });

  // 2. Origin protocol stickiness: pure core + persisted inspection + downgrade alarm.
  assert.equal(
    evaluateOriginProtocolStickiness({
      detectedVersion: v.ProtocolVersion.V1,
      persistedState: { isV2Sticky: false, persistedAlarm: null },
      featureGate: V2FeatureGate.Disabled,
    }),
    OriginBootDecision.RunV1,
  );
  assert.equal(
    evaluateOriginProtocolStickiness({
      detectedVersion: v.ProtocolVersion.V1,
      persistedState: { isV2Sticky: true, persistedAlarm: null },
      featureGate: V2FeatureGate.Disabled,
    }),
    OriginBootDecision.HaltDowngradeAlarm,
  );
  assert.equal(
    evaluateOriginProtocolStickiness({
      detectedVersion: v.ProtocolVersion.V2,
      persistedState: { isV2Sticky: true, persistedAlarm: { kind: v.AuditAlarmKind.ConsistencyProofFailed, message: 'fork' } },
      featureGate: V2FeatureGate.Disabled,
    }),
    OriginBootDecision.HaltPersistedAlarm,
  );
  assert.equal(
    evaluateOriginProtocolStickiness({
      detectedVersion: v.ProtocolVersion.V2,
      persistedState: { isV2Sticky: false, persistedAlarm: null },
      featureGate: V2FeatureGate.Disabled,
    }),
    OriginBootDecision.V2Disabled,
  );
  assert.equal(
    evaluateOriginProtocolStickiness({
      detectedVersion: v.ProtocolVersion.V2,
      persistedState: { isV2Sticky: false, persistedAlarm: null },
      featureGate: V2FeatureGate.Enabled,
    }),
    OriginBootDecision.BootV2,
  );

  const stickyStore = createMemoryV2Store();
  assert.equal((await inspectPersistedV2Origin(stickyStore)).isV2Sticky, false);
  const s0 = v.V2ClientState.fromGenesis(fixtureGenesis);
  const item1 = policy(s0);
  const s1 = apply(s0, item1);
  const item2 = open(s1);
  const s2 = apply(s1, item2);
  const item3 = activate(s2);
  const mock = makeMockTransport({ logEntries: [item1, item2, item3], stateGenesis: fixtureGenesis });
  const config = makeV2Config();
  await stickyStore.savePin(d, null, v.serializePin(v.pinFromState(mock.state)));
  const inspected = await inspectPersistedV2Origin(stickyStore);
  assert.equal(inspected.isV2Sticky, true);
  assert.equal(inspected.hasAnyPin, true);
  const downgradeRecord = await persistOriginDowngradeAlarm({ store: stickyStore, nowSec: 77 });
  assert.equal(downgradeRecord.kind, v.AuditAlarmKind.AuditCheckpointMismatch);
  const afterDowngrade = await inspectPersistedV2Origin(stickyStore);
  assert.equal(afterDowngrade.persistedAlarm?.kind, v.AuditAlarmKind.AuditCheckpointMismatch);

  // 3. Persisted transport policy halts returning boots with ZERO Direct Coordinator calls.
  const item4Ohttp = governance(mock.state, {
    kind: 'SetTransport',
    mode: 'Ohttp',
    ohttp_relay_url: 'https://relay.example/ohttp',
    ohttp_gateway_key_digest: '00'.repeat(32),
  });
  const ohttpLogMock = makeMockTransport({ logEntries: [item1, item2, item3, item4Ohttp], stateGenesis: fixtureGenesis });
  const transportStore = createMemoryV2Store();
  const sessLearnOhttp = await bootV2Session({
    config,
    store: transportStore,
    transport: ohttpLogMock.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: ohttpLogMock.signedCheckpoint }),
    nowSec: 50,
    sessionId: 'learn-ohttp',
  });
  assert.equal(sessLearnOhttp.getPosture().gate, SessionGate.HaltedTransportPolicy);
  let directCallsOnReturn = 0;
  const sessReturnOhttp = await bootV2Session({
    config,
    store: transportStore,
    transport: {
      async bootstrap() { directCallsOnReturn += 1; throw new Error('must not contact coordinator on persisted Ohttp'); },
      async checkpointHead() { directCallsOnReturn += 1; throw new Error('must not contact coordinator'); },
    },
    fetchBootstrap: async () => ({ signed_checkpoint: ohttpLogMock.signedCheckpoint }),
    nowSec: 55,
    sessionId: 'return-ohttp',
  });
  assert.equal(sessReturnOhttp.getPosture().gate, SessionGate.HaltedTransportPolicy);
  assert.equal(directCallsOnReturn, 0);

  // 4. Cross-tab alarm broadcast + store check halt already-open tabs immediately.
  const channels = new Map();
  class FakeBroadcastChannel {
    constructor(name) {
      this.name = name;
      this.listeners = new Set();
      if (!channels.has(name)) channels.set(name, new Set());
      channels.get(name).add(this);
    }
    addEventListener(type, fn) {
      if (type === 'message') this.listeners.add(fn);
    }
    postMessage(data) {
      for (const peer of channels.get(this.name) ?? []) {
        if (peer === this) continue;
        for (const fn of peer.listeners) fn({ data });
      }
    }
    close() {
      channels.get(this.name)?.delete(this);
      this.listeners.clear();
    }
  }

  const sharedStore = createMemoryV2Store();
  let rollbackHead = false;
  const rollbackMock = makeMockTransport({ logEntries: [item1], stateGenesis: fixtureGenesis });
  const sharedTransport = {
    ...mock.transport,
    checkpointHead: () => (rollbackHead ? rollbackMock.transport.checkpointHead() : mock.transport.checkpointHead()),
  };
  const { wasmBytes, bindingsUrl, expectedSha256 } = resolveLocalWasmArtifacts();
  const realBindings = await import(bindingsUrl);
  const frozenBoot = await mock.transport.bootstrap();
  const tab1Postures = [];
  const tab2Postures = [];
  const runtimeOpts = (sessionId, postures) => ({
    config,
    search: '?v2=1',
    wasmUrl: './proxeny-core-wasm.wasm',
    bindings: realBindings,
    expectedWasmSha256: expectedSha256,
    store: sharedStore,
    transport: { ...sharedTransport, bootstrap: async () => frozenBoot },
    fetchBootstrap: async () => ({ signed_checkpoint: mock.signedCheckpoint }),
    fetchFn: async () => ({
      ok: true,
      status: 200,
      redirected: false,
      type: 'basic',
      arrayBuffer: async () => wasmBytes.buffer.slice(wasmBytes.byteOffset, wasmBytes.byteOffset + wasmBytes.byteLength),
    }),
    nowSec: () => 50,
    sessionId,
    setIntervalFn: () => 1,
    clearIntervalFn: () => {},
    visibilityTarget: createFakeEventTarget({ visibilityState: 'visible' }),
    focusTarget: createFakeEventTarget(),
    unloadTarget: createFakeEventTarget(),
    BroadcastChannelCtor: FakeBroadcastChannel,
    storageTarget: null,
    onPosture: p => postures.push(p.gate),
  });
  const tab1 = await bootV2BrowserRuntime(runtimeOpts('tab-1', tab1Postures));
  const tab2 = await bootV2BrowserRuntime(runtimeOpts('tab-2', tab2Postures));
  assert.equal(tab1.getPosture().gate, SessionGate.Ready);
  assert.equal(tab2.getPosture().gate, SessionGate.Ready);
  rollbackHead = true;
  const t1After = await tab1.sync(55);
  assert.equal(t1After.gate, SessionGate.HaltedCompromise);
  assert.equal(tab2.getPosture().gate, SessionGate.HaltedCompromise);
  assert.equal(tab2Postures.at(-1), SessionGate.HaltedCompromise);
  await assert.rejects(() => tab2.session.recordJoin(e), /Session not ready \(halted_compromise\)/);
  await assert.rejects(() => tab2.sync(56), /Session halted \(halted_compromise\)/);
  tab1.dispose();
  tab2.dispose();

  // Even without BroadcastChannel, an open tab refuses rollover actions if another tab persisted an alarm.
  const noBcStore = createMemoryV2Store();
  const quietTab = await bootV2Session({
    config,
    store: noBcStore,
    transport: mock.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: mock.signedCheckpoint }),
    nowSec: 50,
    sessionId: 'quiet-tab',
  });
  assert.equal(quietTab.getPosture().gate, SessionGate.Ready);
  await persistOriginDowngradeAlarm({ store: noBcStore, nowSec: 55 });
  await assert.rejects(() => quietTab.recordJoin(e), /Session not ready \(halted_compromise\)/);
  assert.equal(quietTab.getPosture().gate, SessionGate.HaltedCompromise);

  // 5. WASM trap recovery: sync() rebuilds from trusted genesis + persisted pin instead of halting as trust failure.
  const trapStore = createMemoryV2Store();
  const frozenTrapBoot = await mock.transport.bootstrap();
  const sessTrap = await bootV2Session({
    config,
    store: trapStore,
    transport: { ...mock.transport, bootstrap: async () => frozenTrapBoot },
    fetchBootstrap: async () => ({ signed_checkpoint: mock.signedCheckpoint }),
    verifyingKeys: v.DEFAULT_V2_VERIFYING_KEYS,
    nowSec: 50,
    sessionId: 'trap-recovery',
  });
  assert.equal(sessTrap.getPosture().gate, SessionGate.Ready);
  // Force a WASM generation bump (simulating post-trap instance reset so old state throws WasmTrapResetError).
  v.initWasmCore(realBindings, wasmBytes, { allowReinit: true });
  const recovered = await sessTrap.sync(55);
  assert.equal(recovered.gate, SessionGate.Ready);
  assert.equal(sessTrap.getState().treeSize, 3n);
  sessTrap.dispose();

  // 6. Lease-fork prevention: a frozen tab that thaws adopts the newer live openId so Rollover Separation holds across tabs.
  const forkStore = createMemoryV2Store();
  const forkTransport = { ...mock.transport, bootstrap: async () => frozenBoot };
  const frozenTabA = await bootV2Session({
    config,
    store: forkStore,
    transport: forkTransport,
    fetchBootstrap: async () => ({ signed_checkpoint: mock.signedCheckpoint }),
    nowSec: 50,
    openLeaseTtlSecs: 10,
    sessionId: 'tab-a',
  });
  assert.equal(frozenTabA.getEffectiveOpenId(), 'tab-a');
  const freshTabB = await bootV2Session({
    config,
    store: forkStore,
    transport: forkTransport,
    fetchBootstrap: async () => ({ signed_checkpoint: mock.signedCheckpoint }),
    nowSec: 100,
    openLeaseTtlSecs: 10,
    sessionId: 'tab-b',
  });
  assert.equal(freshTabB.getEffectiveOpenId(), 'tab-b');
  // Tab A thaws at t=105 and joins -> must adopt live openId 'tab-b', so Tab B CANNOT claim in the same open!
  await frozenTabA.recordJoin(e, { nowSec: 105 });
  assert.equal(frozenTabA.getEffectiveOpenId(), 'tab-b');
  await assert.rejects(
    () => freshTabB.recordClaim(e, 0, { nowSec: 106 }),
    /Rollover Separation: join_gate and claim_gate require separate app-opens/,
  );

  // 7. Pending claim reservations serialize concurrent tabs AND expire after TTL instead of permanently burning the slot.
  const pendingProgress = {
    ...emptyRolloverProgress(),
    pendingClaims: {
      [`${String(e)}:0`]: { sessionId: 'crashed-tab', expiresAtSec: 200 },
    },
  };
  assert.throws(
    () => assertRolloverActionAllowed({
      action: RolloverAction.Claim,
      epoch: e,
      slot: 0,
      progress: pendingProgress,
      sessionId: 'live-tab',
      nowSec: 199,
    }),
    /active pending claim/,
  );
  assert.doesNotThrow(() => assertRolloverActionAllowed({
    action: RolloverAction.Claim,
    epoch: e,
    slot: 0,
    progress: pendingProgress,
    sessionId: 'live-tab',
    nowSec: 200,
  }));

  // 8. createTimeoutFetch aborts hung requests cleanly; startPeriodicSync ticks when visible and stops on alarm.
  const timedFetch = createTimeoutFetch(
    (_url, init) => new Promise((resolve, reject) => {
      const slow = setTimeout(() => resolve({ ok: true, status: 200 }), 120);
      slow.unref?.();
      init.signal.addEventListener('abort', () => {
        clearTimeout(slow);
        reject(init.signal.reason);
      }, { once: true });
    }),
    30,
  );
  await assert.rejects(() => timedFetch('http://127.0.0.1/hang'), err => err instanceof TypeError && /timed out/i.test(err.message));

  let syncTicks = 0;
  let syncCallback = null;
  let syncCleared = false;
  const vis = createFakeEventTarget({ visibilityState: 'hidden' });
  const ps = startPeriodicSync({
    session: {
      getPosture: () => ({ gate: SessionGate.Ready }),
      async sync(ts) {
        syncTicks += 1;
        return { gate: ts >= 200 ? SessionGate.HaltedCompromise : SessionGate.Ready };
      },
    },
    intervalMs: 1000,
    nowSec: () => (syncTicks === 0 ? 100 : 200),
    setIntervalFn: fn => {
      syncCallback = fn;
      return 77;
    },
    clearIntervalFn: () => {
      syncCleared = true;
    },
    visibilityTarget: vis,
  });
  syncCallback();
  await new Promise(r => setImmediate(r));
  assert.equal(syncTicks, 0);
  vis.visibilityState = 'visible';
  syncCallback();
  await new Promise(r => setImmediate(r));
  assert.equal(syncTicks, 1);
  assert.equal(syncCleared, false);
  await ps.tick();
  assert.equal(syncTicks, 2);
  assert.equal(syncCleared, true);

  // 9. bootV2BrowserRuntime defaults verifyingKeys (can replay proof leaves) and default PoW blobCredential.
  const sealJoin = vectors.blobDigests.enrollmentSeal.value[0];
  const proofState0 = v.V2ClientState.fromGenesis(fixtureGenesis, v.DEFAULT_V2_VERIFYING_KEYS);
  const pItem1 = open(proofState0);
  const pS1 = apply(proofState0, pItem1);
  const pItem2 = activate(pS1);
  const pS2 = apply(pS1, pItem2);
  const merkleRootE = new (await import('@semaphore-protocol/group')).Group([BigInt(sealJoin.commitment_c)]).root;
  const sealRawBlob = v.canonical([sealJoin]);
  const sealDigest = v.digest(sealRawBlob);
  const sealLeaf = {
    class: v.StateLeafClass.EnrollmentSeal,
    header: new v.LeafHeader(pS2.treeSize, pS2.typeHeads),
    epoch: e,
    batchCount: 1,
    merkleRootE,
    batchDigest: v.wireHex(sealDigest),
    coordSig: ed25519.sign(
      v.canonical(v.enrollmentSealSigPreimage(d, pS2.treeSize, e, 1, v.wireHex(sealDigest), merkleRootE)),
      coord,
    ),
  };
  const pItem3 = { leaf: sealLeaf, companions: { blobs: new Map([[sealDigest, sealRawBlob]]) } };
  const proofS3 = pS2.applyLeaf(sealLeaf, v.encodeStateLeaf(sealLeaf), pItem3.companions);
  const proofCp = checkpoint(proofS3);
  const proofRawLeaves = [pItem1, pItem2, pItem3].map(x => v.encodeStateLeaf(x.leaf));
  const proofBlobs = new Map([
    ...pItem1.companions.blobs,
    ...pItem3.companions.blobs,
  ]);
  let powBlobCredSeen = false;
  const proofTransport = {
    async bootstrap() {
      const payloadHex = hex(pItem1.leaf.payloadDigest);
      return {
        genesis: fixtureGenesis,
        signed_checkpoint: proofCp,
        governance: [{
          leaf: { raw_leaf: hex(proofRawLeaves[0]), aux_json: pItem1.companions.aux_json },
          payload: hex(proofBlobs.get(payloadHex)),
        }],
      };
    },
    async checkpointHead() {
      return { raw: proofCp, controlSeq: '0' };
    },
    async tile(path) {
      const m = /^tile\/data\/(\d+)(?:\.p\/(\d+))?$/u.exec(path);
      const start = Number(m[1]) * 256;
      const width = m[2] ? Number(m[2]) : 256;
      const chunk = proofRawLeaves.slice(start, start + width);
      const out = new Uint8Array(chunk.reduce((sum, x) => sum + x.length, 0));
      let off = 0;
      for (const c of chunk) { out.set(c, off); off += c.length; }
      return out;
    },
    async leafEvidence(seq) {
      return seq === 0n ? pItem1.companions.aux_json : null;
    },
    async powParams(ep) {
      return { epoch: String(ep), pow_bits: '18' };
    },
    async blob(digestHex, cred) {
      if (digestHex === sealDigest) {
        assert.equal(cred?.kind, 'pow', 'Expected default BlobFetch PoW credential for proof blob');
        powBlobCredSeen = true;
      }
      return proofBlobs.get(digestHex);
    },
  };
  const proofRuntime = await bootV2BrowserRuntime({
    config,
    search: '?v2=1',
    wasmUrl: './proxeny-core-wasm.wasm',
    bindings: realBindings,
    expectedWasmSha256: expectedSha256,
    store: createMemoryV2Store(),
    transport: proofTransport,
    fetchBootstrap: async () => ({ signed_checkpoint: proofCp }),
    nowSec: () => 50,
    sessionId: 'proof-default-test',
    setIntervalFn: () => 1,
    clearIntervalFn: () => {},
    visibilityTarget: createFakeEventTarget({ visibilityState: 'visible' }),
    focusTarget: createFakeEventTarget(),
    unloadTarget: createFakeEventTarget(),
    BroadcastChannelCtor: null,
    storageTarget: null,
  });
  assert.equal(proofRuntime.getPosture().gate, SessionGate.Ready, JSON.stringify(proofRuntime.getPosture()));
  assert.equal(proofRuntime.session.getState().treeSize, 3n);
  assert.equal(powBlobCredSeen, true);
  assert.equal(typeof createDefaultBlobCredential({ transport: proofTransport, deploymentId: d }), 'function');
  proofRuntime.dispose();
});

test('multi-tab lagging rebuild, claim reservation renewal, non-rollback lease refresh, boot/periodic alarm UI, downgrade config outcomes, and bounded WASM trap backoff', async () => {
  const s0 = v.V2ClientState.fromGenesis(fixtureGenesis);
  const item1 = policy(s0);
  const s1 = apply(s0, item1);
  const item2 = open(s1);
  const s2 = apply(s1, item2);
  const item3 = activate(s2);
  const mock2 = makeMockTransport({ logEntries: [item1, item2], stateGenesis: fixtureGenesis });
  const mock3 = makeMockTransport({ logEntries: [item1, item2, item3], stateGenesis: fixtureGenesis });
  const config = makeV2Config();

  // 1. Finding 1: Lagging tab rebuilds cleanly when another tab advances the persisted pin,
  //    AND rejects a forked stored pin with ConsistencyProofFailed instead of trusting it blindly.
  let activeMock = mock2;
  const lagStore = createMemoryV2Store();
  const lagTransport = {
    bootstrap: () => activeMock.transport.bootstrap(),
    checkpointHead: () => activeMock.transport.checkpointHead(),
    checkpoint: () => activeMock.transport.checkpoint(),
    tile: p => activeMock.transport.tile(p),
    blob: (k, c) => activeMock.transport.blob(k, c),
    leafEvidence: seq => activeMock.transport.leafEvidence(seq),
  };
  const fetchLagBoot = async () => ({ signed_checkpoint: activeMock.signedCheckpoint });

  const lagTab1 = await bootV2Session({
    config,
    store: lagStore,
    transport: lagTransport,
    fetchBootstrap: fetchLagBoot,
    nowSec: 50,
    sessionId: 'lag-tab-1',
  });
  const lagTab2 = await bootV2Session({
    config,
    store: lagStore,
    transport: lagTransport,
    fetchBootstrap: fetchLagBoot,
    nowSec: 50,
    sessionId: 'lag-tab-2',
  });
  assert.equal(lagTab1.getPosture().gate, SessionGate.Ready);
  assert.equal(lagTab2.getPosture().gate, SessionGate.Ready);
  assert.equal(lagTab1.getState().treeSize, 2n);
  assert.equal(lagTab2.getState().treeSize, 2n);

  // Log grows to treeSize 3; Tab 1 syncs and advances the persisted pin first.
  activeMock = mock3;
  const tab1Advanced = await lagTab1.sync(55);
  assert.equal(tab1Advanced.gate, SessionGate.Ready);
  assert.equal(lagTab1.getState().treeSize, 3n);
  assert.equal(classifyStatePinAlignment(lagTab2.getState(), lagTab1.getPin()), StatePinAlignment.StoredPinAhead);

  // Lagging Tab 2 syncs next: MUST catch up cleanly to Ready at treeSize 3 (NOT HaltedTrustFailure).
  const tab2CaughtUp = await lagTab2.sync(56);
  assert.equal(tab2CaughtUp.gate, SessionGate.Ready, JSON.stringify(tab2CaughtUp));
  assert.equal(lagTab2.getState().treeSize, 3n);
  lagTab1.dispose();
  lagTab2.dispose();

  // Negative test for Finding 1: a forked stored pin at higher treeSize that does NOT extend the
  // lagging tab's in-memory prefix MUST halt with ConsistencyProofFailed (HaltedCompromise).
  const forkItem1 = governance(s0, { kind: 'SetPolicy', ...s0.policy, pow_bits_default: '20' });
  const forkS1 = apply(s0, forkItem1);
  const forkItem2 = open(forkS1);
  const forkS2 = apply(forkS1, forkItem2);
  const forkItem3 = activate(forkS2);
  const forkMock3 = makeMockTransport({ logEntries: [forkItem1, forkItem2, forkItem3], stateGenesis: fixtureGenesis });
  const forkPinStore = createMemoryV2Store();
  let forkActive = mock2;
  const forkLagTab = await bootV2Session({
    config,
    store: forkPinStore,
    transport: {
      bootstrap: () => forkActive.transport.bootstrap(),
      checkpointHead: () => forkActive.transport.checkpointHead(),
      checkpoint: () => forkActive.transport.checkpoint(),
      tile: p => forkActive.transport.tile(p),
      blob: (k, c) => forkActive.transport.blob(k, c),
      leafEvidence: seq => forkActive.transport.leafEvidence(seq),
    },
    fetchBootstrap: async () => ({ signed_checkpoint: forkActive.signedCheckpoint }),
    nowSec: 50,
    sessionId: 'fork-lag-tab',
  });
  assert.equal(forkLagTab.getPosture().gate, SessionGate.Ready);
  const prevPinRaw = await forkPinStore.readPin(config.deploymentId);
  await forkPinStore.savePin(config.deploymentId, prevPinRaw, v.serializePin(v.pinFromState(forkMock3.state)));
  forkActive = forkMock3;
  const forkResult = await forkLagTab.sync(55);
  assert.equal(forkResult.gate, SessionGate.HaltedCompromise);
  assert.equal(forkResult.alarmEvidence?.kind, v.AuditAlarmKind.ConsistencyProofFailed);
  forkLagTab.dispose();

  // 2. Finding 3: Stale-clock lease refresh adopts newer lease from another tab instead of rolling it back
  //    or forking openId, AND live `clock` advances action timestamps automatically.
  assert.equal(
    classifyLeaseRefresh({ openId: 'other', startedAtSec: 100, lastActiveAtSec: 200 }, 100, 300),
    LeaseRefreshAction.AdoptNewer,
  );
  const leaseStore = createMemoryV2Store();
  let liveNow = 100;
  const leaseTabA = await bootV2Session({
    config,
    store: leaseStore,
    transport: mock3.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: mock3.signedCheckpoint }),
    nowSec: 100,
    openLeaseTtlSecs: 300,
    sessionId: 'stale-tab-a',
  });
  const leaseTabB = await bootV2Session({
    config,
    store: leaseStore,
    transport: mock3.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: mock3.signedCheckpoint }),
    nowSec: 100,
    clock: () => liveNow,
    openLeaseTtlSecs: 300,
    sessionId: 'live-tab-b',
  });
  assert.equal(leaseTabA.getEffectiveOpenId(), 'stale-tab-a');
  assert.equal(leaseTabB.getEffectiveOpenId(), 'stale-tab-a');

  // Advance Tab B's live clock by 100s (> 60s skew window) and act without explicit nowSec.
  liveNow = 200;
  await leaseTabB.recordPeerWraps(e, 2);
  const afterTabB = JSON.parse(await leaseStore.readAppOpenLease(ORIGIN_LEASE_KEY));
  assert.equal(afterTabB.openId, 'stale-tab-a');
  assert.equal(afterTabB.lastActiveAtSec, 200);

  // Tab A still has cached sessionNowSec = 100 (100s stale!) and acts without explicit nowSec:
  // MUST NOT roll lastActiveAtSec back to 100 or fork openId; total wraps across A + B stay capped at 3!
  await leaseTabA.recordPeerWraps(e, 1);
  const afterTabA = JSON.parse(await leaseStore.readAppOpenLease(ORIGIN_LEASE_KEY));
  assert.equal(afterTabA.openId, 'stale-tab-a');
  assert.equal(afterTabA.lastActiveAtSec, 200);
  await assert.rejects(() => leaseTabB.recordPeerWraps(e, 1), /Cannot exceed 3 peer wraps per open/);
  await assert.rejects(() => leaseTabA.recordPeerWraps(e, 1), /Cannot exceed 3 peer wraps per open/);
  leaseTabA.dispose();
  leaseTabB.dispose();

  // 3. Finding 2: Slow claim renews its pending reservation while proving so Multi-Handle Separation holds
  //    past initial TTL, AND a frozen tab whose reservation expired aborts BEFORE network submission & commit.
  const renewStore = createMemoryV2Store();
  let renewClock = 50;
  let releaseProof;
  let proofStartedResolve;
  const proofStarted = new Promise(resolve => { proofStartedResolve = resolve; });
  const proofGate = new Promise(resolve => { releaseProof = resolve; });
  const slowClaimTab1 = await bootV2Session({
    config,
    store: renewStore,
    transport: mock3.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: mock3.signedCheckpoint }),
    claimPersonaImpl: async () => {
      proofStartedResolve();
      await proofGate;
      throw new Error('Abort after verifying renewal');
    },
    nowSec: 50,
    clock: () => renewClock,
    openLeaseTtlSecs: 300,
    claimReservationTtlSecs: 10,
    claimReservationRenewIntervalMs: 15,
    sessionId: 'slow-claim-tab-1',
  });
  const slowClaimTab2 = await bootV2Session({
    config,
    store: renewStore,
    transport: mock3.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: mock3.signedCheckpoint }),
    nowSec: 50,
    clock: () => renewClock,
    openLeaseTtlSecs: 300,
    claimReservationTtlSecs: 10,
    sessionId: 'slow-claim-tab-2',
  });
  const slowClaimPromise = slowClaimTab1.claimPersona({
    epoch: e,
    slot: 0,
    entropy: v.wireHex(inputs.entropy),
  });
  await proofStarted;
  // Advance clock past initial TTL (50 + 10 = 60 -> 80) and wait for periodic renewal tick.
  renewClock = 80;
  await new Promise(r => setTimeout(r, 60));
  const renewedProg = JSON.parse(await renewStore.readProgress(config.deploymentId));
  assert.ok(
    renewedProg.pendingClaims[`${String(e)}:0`]?.expiresAtSec >= 90,
    `Expected in-flight renewal to extend expiresAtSec >= 90, got ${JSON.stringify(renewedProg.pendingClaims)}`,
  );
  // Sibling tab MUST still be blocked from claiming slot 1 in the same open!
  await assert.rejects(
    () => slowClaimTab2.recordClaim(e, 1, { nowSec: 80 }),
    /Multi-Handle Separation/,
  );
  releaseProof();
  await assert.rejects(() => slowClaimPromise, /Abort after verifying renewal/);
  // After failure, reservation is cleaned up cleanly (not resurrected by a late renewal).
  await new Promise(r => setTimeout(r, 30));
  const afterFailProg = JSON.parse(await renewStore.readProgress(config.deploymentId));
  assert.equal(afterFailProg.pendingClaims[`${String(e)}:0`], undefined);
  slowClaimTab1.dispose();
  slowClaimTab2.dispose();

  // Negative tests for Finding 2:
  // (a) Frozen tab (renewal interval = 0) whose reservation expires while proving MUST abort BEFORE
  //     sending transport.claimPersona if another tab claimed the sibling slot in the same open.
  const frozenClaimStore = createMemoryV2Store();
  let frozenClock = 50;
  let frozenPostCount = 0;
  let releaseFrozenProof;
  let frozenProofStartedResolve;
  const frozenProofStarted = new Promise(resolve => { frozenProofStartedResolve = resolve; });
  const frozenProofGate = new Promise(resolve => { releaseFrozenProof = resolve; });
  const frozenTab1 = await bootV2Session({
    config,
    store: frozenClaimStore,
    transport: {
      ...mock3.transport,
      async claimPersona() {
        frozenPostCount += 1;
        return { log_seq: '99' };
      },
    },
    claimPersonaImpl: async ({ transport: t }) => {
      frozenProofStartedResolve();
      await frozenProofGate;
      await t.claimPersona(e, {}, null, { slot: 0 });
      return { claimSeq: 99n };
    },
    fetchBootstrap: async () => ({ signed_checkpoint: mock3.signedCheckpoint }),
    nowSec: 50,
    clock: () => frozenClock,
    openLeaseTtlSecs: 300,
    claimReservationTtlSecs: 10,
    claimReservationRenewIntervalMs: 0,
    sessionId: 'frozen-claim-1',
  });
  const frozenTab2 = await bootV2Session({
    config,
    store: frozenClaimStore,
    transport: mock3.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: mock3.signedCheckpoint }),
    nowSec: 50,
    clock: () => frozenClock,
    openLeaseTtlSecs: 300,
    claimReservationTtlSecs: 10,
    sessionId: 'frozen-claim-2',
  });
  const frozenClaimPromise = frozenTab1.claimPersona({ epoch: e, slot: 0 });
  await frozenProofStarted;
  // Tab 1 is frozen past TTL (50 + 10 = 60 -> 80); Tab 2 claims slot 1 in the same open.
  frozenClock = 80;
  await frozenTab2.recordClaim(e, 1, { nowSec: 80 });
  releaseFrozenProof();
  await assert.rejects(() => frozenClaimPromise, /Multi-Handle Separation/);
  assert.equal(frozenPostCount, 0, 'Pre-submit gate MUST abort before sending network claim POST');
  const frozenProg = JSON.parse(await frozenClaimStore.readProgress(config.deploymentId));
  assert.equal(frozenProg.claimedSlots[`${String(e)}:0`], undefined);
  assert.equal(frozenProg.claimedSlots[`${String(e)}:1`], 'frozen-claim-1');
  frozenTab1.dispose();
  frozenTab2.dispose();

  // (b) Commit-path re-check: even if a sibling tab claims slot 1 in the window AFTER transport.claimPersona
  //     returns and BEFORE commit, session.claimPersona refuses to record both slots in claimedSlots.
  const commitRaceStore = createMemoryV2Store();
  let commitClock = 50;
  let tab2CommitRace;
  const commitTab1 = await bootV2Session({
    config,
    store: commitRaceStore,
    transport: {
      ...mock3.transport,
      async claimPersona() {
        commitClock = 80;
        await tab2CommitRace.recordClaim(e, 1, { nowSec: 80 });
        return { log_seq: '100' };
      },
    },
    claimPersonaImpl: async ({ transport: t }) => {
      await t.claimPersona(e, {}, null, { slot: 0 });
      return { claimSeq: 100n };
    },
    fetchBootstrap: async () => ({ signed_checkpoint: mock3.signedCheckpoint }),
    nowSec: 50,
    clock: () => commitClock,
    openLeaseTtlSecs: 300,
    claimReservationTtlSecs: 10,
    claimReservationRenewIntervalMs: 0,
    sessionId: 'commit-race-1',
  });
  tab2CommitRace = await bootV2Session({
    config,
    store: commitRaceStore,
    transport: mock3.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: mock3.signedCheckpoint }),
    nowSec: 50,
    clock: () => commitClock,
    openLeaseTtlSecs: 300,
    claimReservationTtlSecs: 10,
    sessionId: 'commit-race-2',
  });
  await assert.rejects(() => commitTab1.claimPersona({ epoch: e, slot: 0 }), /Multi-Handle Separation/);
  const commitRaceProg = JSON.parse(await commitRaceStore.readProgress(config.deploymentId));
  assert.equal(commitRaceProg.claimedSlots[`${String(e)}:0`], undefined);
  assert.equal(commitRaceProg.claimedSlots[`${String(e)}:1`], 'commit-race-1');
  commitTab1.dispose();
  tab2CommitRace.dispose();

  // 4. Finding 4: Booting tab buffers alarms broadcast mid-boot, AND periodic sync redraws UI
  //    even when session.sync() discovers a persisted external alarm and throws.
  const bootAlarmStore = createMemoryV2Store();
  const { wasmBytes: bootWasmBytes, bindingsUrl: bootBindingsUrl, expectedSha256: bootExpectedSha } = resolveLocalWasmArtifacts();
  const bootBindings = await import(bootBindingsUrl);

  const bootChannels = new Map();
  class BootFakeBroadcastChannel {
    constructor(name) {
      this.name = name;
      this.listeners = new Set();
      if (!bootChannels.has(name)) bootChannels.set(name, new Set());
      bootChannels.get(name).add(this);
    }
    addEventListener(type, fn) { if (type === 'message') this.listeners.add(fn); }
    postMessage(data) {
      for (const peer of bootChannels.get(this.name) ?? []) {
        if (peer === this) continue;
        for (const fn of peer.listeners) fn({ data: structuredClone(data) });
      }
    }
    close() {
      bootChannels.get(this.name)?.delete(this);
      this.listeners.clear();
    }
  }

  let releaseBootHead;
  let bootHeadEnteredResolve;
  const bootHeadEntered = new Promise(resolve => { bootHeadEnteredResolve = resolve; });
  const bootHeadGate = new Promise(resolve => { releaseBootHead = resolve; });
  const bootingPostures = [];
  const frozenBootData = await mock3.transport.bootstrap();
  const bootingPromise = bootV2BrowserRuntime({
    config,
    search: '?v2=1',
    wasmUrl: './proxeny-core-wasm.wasm',
    bindings: bootBindings,
    expectedWasmSha256: bootExpectedSha,
    store: bootAlarmStore,
    transport: {
      ...mock3.transport,
      bootstrap: async () => frozenBootData,
      async checkpointHead() {
        bootHeadEnteredResolve();
        await bootHeadGate;
        return mock3.transport.checkpointHead();
      },
    },
    fetchBootstrap: async () => ({ signed_checkpoint: mock3.signedCheckpoint }),
    fetchFn: async () => ({
      ok: true,
      status: 200,
      redirected: false,
      type: 'basic',
      arrayBuffer: async () => bootWasmBytes.buffer.slice(bootWasmBytes.byteOffset, bootWasmBytes.byteOffset + bootWasmBytes.byteLength),
    }),
    nowSec: () => 50,
    sessionId: 'booting-tab',
    setIntervalFn: () => 1,
    clearIntervalFn: () => {},
    visibilityTarget: createFakeEventTarget({ visibilityState: 'visible' }),
    focusTarget: createFakeEventTarget(),
    unloadTarget: createFakeEventTarget(),
    BroadcastChannelCtor: BootFakeBroadcastChannel,
    storageTarget: null,
    onPosture: p => bootingPostures.push(p.gate),
  });
  await bootHeadEntered;
  // Broadcast an alarm while the tab is mid-boot (before bootV2Session returns).
  const senderBus = createCrossTabAlarmBus({ BroadcastChannelCtor: BootFakeBroadcastChannel, storageTarget: null, windowTarget: null });
  senderBus.broadcastAlarm({ kind: v.AuditAlarmKind.ConsistencyProofFailed, message: 'Mid-boot peer rollback alarm' });
  senderBus.close();
  releaseBootHead();
  const bootedTab = await bootingPromise;
  assert.equal(bootedTab.getPosture().gate, SessionGate.HaltedCompromise);
  assert.equal(bootingPostures.at(-1), SessionGate.HaltedCompromise);
  bootedTab.dispose();

  // Periodic sync redraws UI when another tab persists an alarm in storage (session.sync throws).
  const psAlarmStore = createMemoryV2Store();
  const psPostures = [];
  let psCleared = false;
  const psSess = await bootV2Session({
    config,
    store: psAlarmStore,
    transport: mock3.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: mock3.signedCheckpoint }),
    nowSec: 50,
    sessionId: 'ps-external-alarm',
    onPostureChange: p => psPostures.push(p.gate),
  });
  assert.equal(psSess.getPosture().gate, SessionGate.Ready);
  const psHandle = startPeriodicSync({
    session: psSess,
    intervalMs: 1000,
    nowSec: () => 55,
    setIntervalFn: () => 88,
    clearIntervalFn: () => { psCleared = true; },
    visibilityTarget: createFakeEventTarget({ visibilityState: 'visible' }),
    onPosture: p => psPostures.push(p.gate),
  });
  await persistOriginDowngradeAlarm({ store: psAlarmStore, nowSec: 54 });
  await psHandle.tick();
  assert.equal(psSess.getPosture().gate, SessionGate.HaltedCompromise);
  assert.equal(psPostures.at(-1), SessionGate.HaltedCompromise);
  assert.equal(psCleared, true);
  psSess.dispose();

  // 5. Finding 5 + IndexedDB sticky marker: parsed contradictory config on v2-sticky origin halts with
  //    downgrade alarm; transport errors (401/403/404/429/5xx/non-JSON) enter V2ConfigOffline without
  //    permanently bricking the origin; localStorage marker catches IDB unavailability.
  for (const status of [401, 403, 404, 429, 500, 503]) {
    const httpErr = classifyCommunityConfigResponse({ ok: false, status, bodyText: '' });
    assert.equal(httpErr.outcome, ConfigLoadOutcome.TransientError, `HTTP ${status}`);
    assert.equal(
      evaluateOriginProtocolStickiness({
        detectedVersion: httpErr.detectedVersion,
        configOutcome: httpErr.outcome,
        persistedState: { isV2Sticky: true, persistedAlarm: null },
        featureGate: V2FeatureGate.Enabled,
      }),
      OriginBootDecision.V2ConfigOffline,
      `HTTP ${status} must not permanently brick v2 origin`,
    );
  }
  const nonJson = classifyCommunityConfigResponse({ ok: true, status: 200, bodyText: '<html>captive portal</html>' });
  assert.equal(nonJson.outcome, ConfigLoadOutcome.TransientError);
  assert.equal(
    evaluateOriginProtocolStickiness({
      detectedVersion: nonJson.detectedVersion,
      configOutcome: nonJson.outcome,
      persistedState: { isV2Sticky: true, persistedAlarm: null },
      featureGate: V2FeatureGate.Enabled,
    }),
    OriginBootDecision.V2ConfigOffline,
  );
  for (const badBody of ['{"protocolVersion":1}', '{"protocolVersion":"2"}', '{"deploymentId":"v1"}', '[]']) {
    const parsedBad = classifyCommunityConfigResponse({ ok: true, status: 200, bodyText: badBody });
    assert.equal(
      evaluateOriginProtocolStickiness({
        detectedVersion: parsedBad.detectedVersion,
        configOutcome: parsedBad.outcome,
        persistedState: { isV2Sticky: true, persistedAlarm: null },
        featureGate: V2FeatureGate.Enabled,
      }),
      OriginBootDecision.HaltDowngradeAlarm,
      badBody,
    );
  }
  assert.equal(
    evaluateOriginProtocolStickiness({
      detectedVersion: null,
      configOutcome: ConfigLoadOutcome.InvalidOrDowngraded,
      persistedState: { isV2Sticky: true, persistedAlarm: null },
      featureGate: V2FeatureGate.Enabled,
    }),
    OriginBootDecision.HaltDowngradeAlarm,
  );
  assert.equal(
    evaluateOriginProtocolStickiness({
      detectedVersion: null,
      configOutcome: ConfigLoadOutcome.TransientError,
      persistedState: { isV2Sticky: true, persistedAlarm: null },
      featureGate: V2FeatureGate.Enabled,
    }),
    OriginBootDecision.V2ConfigOffline,
  );
  const fakeMarkerStorage = {
    getItem: key => (key === V2_ORIGIN_BOUND_MARKER_KEY ? '1' : null),
  };
  const unavailableOriginState = await inspectPersistedV2Origin(
    createMemoryV2Store({ durabilityAvailable: false }),
    { storageTarget: fakeMarkerStorage },
  );
  assert.equal(unavailableOriginState.isV2Sticky, true);
  assert.equal(unavailableOriginState.storageUnavailable, true);

  // 6. Finding 7: Second WASM trap during rebuild uses bounded retry cap, exponential backoff,
  //    and non-compromise WasmRuntimeFault posture instead of HaltedTrustFailure / Compromise.
  const doubleTrapStore = createMemoryV2Store();
  let trapMode = 'ok';
  let transportCallsDuringBackoff = 0;
  const doubleTrapSess = await bootV2Session({
    config,
    store: doubleTrapStore,
    transport: {
      ...mock3.transport,
      bootstrap: async () => frozenBootData,
      async checkpointHead() {
        transportCallsDuringBackoff += 1;
        if (trapMode === 'trap-rebuild') {
          throw new v.WasmTrapResetError('Simulated rebuild trap');
        }
        return mock3.transport.checkpointHead();
      },
    },
    fetchBootstrap: async () => ({ signed_checkpoint: mock3.signedCheckpoint }),
    verifyingKeys: v.DEFAULT_V2_VERIFYING_KEYS,
    nowSec: 50,
    maxWasmTrapRetries: 3,
    wasmTrapBackoffSecs: 5,
    sessionId: 'double-trap-sess',
  });
  assert.equal(doubleTrapSess.getPosture().gate, SessionGate.Ready);

  // Force trap #1 (generation mismatch on old state) + trap #2 during rebuild.
  v.initWasmCore(bootBindings, bootWasmBytes, { allowReinit: true });
  trapMode = 'trap-rebuild';
  const afterDoubleTrap = await doubleTrapSess.sync(55);
  assert.equal(afterDoubleTrap.gate, SessionGate.NotSynced);
  assert.notEqual(afterDoubleTrap.gate, SessionGate.HaltedTrustFailure);
  assert.equal(
    afterDoubleTrap.banners.some(b => b.severity === BannerSeverity.Compromise),
    false,
    'WASM runtime trap MUST NOT produce a Compromise severity banner',
  );
  assert.equal(
    afterDoubleTrap.banners.find(b => b.kind === UiBannerKind.WasmRuntimeFault)?.severity,
    BannerSeverity.Warning,
  );

  // During exponential backoff (55 + 5*2 = 65), sync(60) MUST NOT hit transport/WASM again.
  const callsBeforeBackoff = transportCallsDuringBackoff;
  const duringBackoff = await doubleTrapSess.sync(60);
  assert.equal(duringBackoff.gate, SessionGate.NotSynced);
  assert.equal(transportCallsDuringBackoff, callsBeforeBackoff);

  // After backoff expires (t=65), trap #3 exhausts retry cap -> HaltedRuntimeFault (non-compromise).
  const exhausted = await doubleTrapSess.sync(65);
  assert.equal(exhausted.gate, SessionGate.HaltedRuntimeFault);
  assert.equal(exhausted.banners[0].kind, UiBannerKind.WasmRuntimeFault);
  assert.equal(exhausted.banners[0].severity, BannerSeverity.Warning);
  const exhaustedChrome = formatV2PostureStatus(exhausted);
  assert.equal(exhaustedChrome.badgeText, 'v2 Runtime Error');
  assert.equal(exhaustedChrome.tone, 'neutral');
  await assert.rejects(() => doubleTrapSess.sync(70), /Session halted \(halted_runtime_fault\)/);
  doubleTrapSess.dispose();

  // Also verify cold-boot WASM trap produces non-compromise WasmRuntimeFault (not HaltedTrustFailure).
  const coldTrapPosture = evaluateSessionPosture({
    config,
    syncError: new v.WasmTrapResetError('cold boot trap'),
    hasSyncedState: false,
    wasmTrapState: WasmTrapState.Recoverable,
  });
  assert.equal(coldTrapPosture.gate, SessionGate.NotSynced);
  assert.equal(coldTrapPosture.banners.some(b => b.severity === BannerSeverity.Compromise), false);
});
