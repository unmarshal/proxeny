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
import { createMemoryLockManager, createTabHandoffBus, LockAcquireStatus, tryAcquireOriginWriterLock } from '../../pwa/v2/lock.mjs';
import {
  ALLOWED_TRANSITIONS,
  ClaimPhase,
  createInitialSessionState,
  LeaseResolutionKind,
  reduceSession,
  resolveAppOpenLease,
  SessionEffectKind,
  SessionEventKind,
  TabPhase,
  YieldState,
} from '../../pwa/v2/reducer.mjs';
import {
  AdmissionStatus,
  assertRolloverActionAllowed,
  BoardKeyStatus,
  ClaimSlotStatus,
  classifyClaimPostOutcome,
  classifyJoinPostOutcome,
  computePublicWrapTick,
  emptyRolloverProgress,
  EnrollmentStatus,
  JoinStatus,
  MAX_PENDING_CLAIM_RETRIES,
  MAX_WRAPS_PER_OPEN,
  planRolloverStep,
  reconcileClaimSlotsFromState,
  reconcileJoinFromState,
  RolloverAction,
  RolloverMode,
  RolloverStep,
  SubmitOutcome,
  WrapTickKind,
} from '../../pwa/v2/rollover.mjs';
import { createIndexedDbV2Store, createMemoryV2Store, PinPersistenceStatus, StoragePersistenceState } from '../../pwa/v2/storage.mjs';
import {
  bootV2Session,
  ORIGIN_ALARM_KEY,
  ORIGIN_LEASE_KEY,
  SessionFencedError,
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

  progress = {
    ...progress,
    claimedSlots: {
      '2:0': { status: ClaimSlotStatus.Confirmed, sessionId: 'open-2', personaPkHex: null, nullifier: null },
    },
  };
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

  // Symmetric Rollover Separation (verified in specs/ClientSession.tla): join_gate is ALSO rejected
  // in the same app-open after a claim_gate has already occurred.
  assert.throws(
    () => assertRolloverActionAllowed({
      action: RolloverAction.Join,
      epoch: 3n,
      progress: {
        ...emptyRolloverProgress(),
        claimedSlots: { '2:0': { status: ClaimSlotStatus.Confirmed, sessionId: 'open-9', personaPkHex: null, nullifier: null } },
      },
      sessionId: 'open-9',
    }),
    /Rollover Separation: join_gate and claim_gate require separate app-opens/,
  );
  assert.doesNotThrow(() => assertRolloverActionAllowed({
    action: RolloverAction.Join,
    epoch: 3n,
    progress: {
      ...emptyRolloverProgress(),
      claimedSlots: { '2:0': { status: ClaimSlotStatus.Confirmed, sessionId: 'open-9', personaPkHex: null, nullifier: null } },
    },
    sessionId: 'open-10',
  }));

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
  await sessSwitchId.acknowledgeAndResetAlarm();
  const syncAfterAck = await sessSwitchId.sync(57);
  assert.equal(syncAfterAck.gate, SessionGate.HaltedCompromise);
  assert.equal(switchCalls, 0);
  // A subsequent boot with allowReonboard: true still sees the persisted alarm until acknowledged.
  const sessSwitchReonboard = await bootV2Session({
    config: altConfig,
    store: switchStore,
    transport: zeroCallSwitchTransport,
    fetchBootstrap: async () => ({ signed_checkpoint: mock.signedCheckpoint }),
    nowSec: 58,
    sessionId: 'switch-id-reonboard',
    allowReonboard: true,
  });
  assert.equal(sessSwitchReonboard.getPosture().gate, SessionGate.HaltedCompromise);
  assert.equal(switchCalls, 0);
  // Previous epoch (sessSwitchId) is fenced out from clearing the alarm after sessSwitchReonboard took ownership.
  await assert.rejects(() => sessSwitchId.acknowledgeAndResetAlarm(), /Could not clear persisted alarm/);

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
  const corruptEp = (await corruptStore.advanceOwnerEpoch()).ownerEpoch;
  await corruptStore.savePin(d, null, '{corrupted', { expectedOwnerEpoch: corruptEp });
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

  // 4. Single-writer pin persistence accepts an identical already-stored pin at the same size
  //    and fails closed with HaltedPinUnavailable on persistent unexpected Retry.
  const fullMock = makeMockTransport({ logEntries: [item1, item2, item3], stateGenesis: fixtureGenesis });
  const samePinStore = createMemoryV2Store();
  let injectedIdenticalPin = false;
  const idempotentPinStore = {
    ...samePinStore,
    async savePin(depId, prev, val, opts) {
      if (!injectedIdenticalPin && prev === null) {
        injectedIdenticalPin = true;
        await samePinStore.savePin(depId, null, val, opts);
      }
      return samePinStore.savePin(depId, prev, val, opts);
    },
  };
  const sessSamePin = await bootV2Session({
    config,
    store: idempotentPinStore,
    transport: fullMock.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: fullMock.signedCheckpoint }),
    nowSec: 50,
    sessionId: 'same-pin-ok',
  });
  assert.equal(sessSamePin.getPosture().gate, SessionGate.Ready);
  assert.equal(sessSamePin.getState().treeSize, 3n);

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
    async saveProgress(depId, prev, val, opts) {
      if (!injectedProgressConflict && prev === null) {
        injectedProgressConflict = true;
        const otherTab = { ...emptyRolloverProgress(), joinedEpoch: String(e), joinSessionId: 'tab-A' };
        await progRaceBase.saveProgress(depId, null, JSON.stringify(otherTab), opts);
      }
      return progRaceBase.saveProgress(depId, prev, val, opts);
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
    assert.deepEqual(await relaxedIdb.advanceOwnerEpoch(), { status: PinPersistenceStatus.Unavailable, ownerEpoch: null });
    assert.equal(await relaxedIdb.savePin(d, null, 'pin-data', { expectedOwnerEpoch: 1 }), PinPersistenceStatus.Unavailable);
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

  // 2. Sequential tabs within openLeaseTtlSecs share one effective openId across join, claim, and wrap counts,
  //    while the superseded older tab is fenced out by ownerEpoch.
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
  await sessTabA.recordJoin(e);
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
  await assert.rejects(() => sessTabA.recordPeerWraps(e, 1), SessionFencedError);
  await assert.rejects(
    () => sessTabB.claimPersona({ epoch: e, slot: 0 }),
    /Rollover Separation: join_gate and claim_gate require separate app-opens/,
  );

  // Phase 1 (`InClaim`): transient proving/network failure writes ZERO claimedSlots so retrying slot 0 reaches fetch().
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
  // Phase 1 (`InClaim`): zero DB write while proving so a crash/failure mid-proof burns nothing.
  assert.equal(raceTabA.getPhase(), TabPhase.InClaim);
  assert.equal(raceTabA.getProgress().claimedSlots[`${String(e)}:0`], undefined);
  releaseTabAClaim(new TypeError('transient network failure'));
  await assert.rejects(() => pendingClaimA, /transient network failure/);
  assert.equal(raceTabA.getPhase(), TabPhase.Ready);
  assert.equal(raceTabA.getProgress().claimedSlots[`${String(e)}:0`], undefined);
  claimPhase = 'retry';
  await assert.rejects(
    () => raceTabA.claimPersona({ epoch: e, slot: 0, entropy: claimEntropy }),
    /RETRY_REACHED_FETCH/,
  );
  assert.equal(retryClaimFetched, true);
  raceTabA.dispose();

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

  await sessHbSkew.heartbeatOpenLease(57);
  await sessHbSkew.recordJoin(e, { nowSec: 58 });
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
  await assert.rejects(() => sessHbB.recordPeerWraps(e, 1, { nowSec: 67 }), /Cannot exceed 3 peer wraps per open/);
  await assert.rejects(() => sessHbA.recordPeerWraps(e, 1, { nowSec: 67 }), SessionFencedError);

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
  // tryRotateExpiredOpenLease does NOT slide lastActiveAtSec forward while active,
  // and rotates to a fresh openId once idle past openLeaseTtlSecs.
  const noExtend = await sessHbFresh.tryRotateExpiredOpenLease(85);
  assert.equal(noExtend.rotated, false);
  assert.equal(noExtend.openId, 'hb-tab-fresh');
  assert.equal(noExtend.remainingSecs, 6);
  assert.equal(JSON.parse(await hbStore.readAppOpenLease('__proxeny_origin_app_open_lease__')).lastActiveAtSec, 80);

  const rotated = await sessHbFresh.tryRotateExpiredOpenLease(91);
  assert.equal(rotated.rotated, true);
  assert.notEqual(rotated.openId, 'hb-tab-fresh');
  assert.equal(sessHbFresh.getEffectiveOpenId(), rotated.openId);
  assert.equal(sessHbFresh.getOpenLeaseInfo().lastActiveAtSec, 91);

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
    // Two-phase join Phase 1 (`Proving`): ZERO DB write while proving, yet concurrent same-tab join rejects immediately!
    assert.equal(sessJoinRollback.getProgress().joinedEpoch, null);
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
        /Rollover join already in progress/,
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
  await sessTabB.recordPeerWraps(e, 1);
  await sessTabB.recordPeerWraps(e, 1);
  assert.equal(sessTabB.getProgress().peerWrapsInSession, 2);
  await assert.rejects(() => sessTabB.recordPeerWraps(e, 2), /Cannot exceed 3 peer wraps per open/);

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

  // 4. Dead local mutex removed; ownerEpoch fencing protects writes without holding any lock across network I/O.
  const lockCheckStore = createMemoryV2Store();
  assert.equal('withExclusiveLock' in lockCheckStore, false);
  const fencedBootSess = await bootV2Session({
    config,
    store: lockCheckStore,
    transport: fullMock.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: fullMock.signedCheckpoint }),
    nowSec: 50,
    sessionId: 'lock-free-net',
  });
  assert.equal(fencedBootSess.getOwnerEpoch(), 1);
  assert.equal(await lockCheckStore.readOwnerEpoch(), 1);
  fencedBootSess.dispose();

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
  assert.throws(() => haltedSess.postAnonymousContent('board', {}), /Session not ready/);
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
    async savePin(depId, prev, val, opts) {
      if (!injectedOlderDiv && prev === null) {
        injectedOlderDiv = true;
        await olderDivStore.savePin(depId, null, v.serializePin(badOlderPin), opts);
      }
      return olderDivStore.savePin(depId, prev, val, opts);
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
    async savePin(depId, prev, val, opts) {
      if (!injectedSameSizeDiv && prev === null) {
        injectedSameSizeDiv = true;
        await sameSizeDivStore.savePin(depId, null, v.serializePin(sameSizeBadPin), opts);
      }
      return sameSizeDivStore.savePin(depId, prev, val, opts);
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
  const k1Ep = (await k1Store.advanceOwnerEpoch()).ownerEpoch;
  const oldCoordPin = v.pinFromState(k1S0);
  oldCoordPin.coordPk.fill(0x22);
  await k1Store.savePin(d, null, v.serializePin(oldCoordPin), { expectedOwnerEpoch: k1Ep });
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
  const k1MatchEp = (await k1MatchStore.advanceOwnerEpoch()).ownerEpoch;
  await k1MatchStore.savePin(d, null, v.serializePin(v.pinFromState(k1S1)), { expectedOwnerEpoch: k1MatchEp });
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

  // 9. Real createIndexedDbV2Store multi-store atomic ownerEpoch fencing (idbAdvanceOwnerEpoch + idbCasSave),
  //    CAS mismatch (F-ST-idbcas), and tx.onabort (F-ST-idbabort).
  const prevIdb2 = globalThis.indexedDB;
  let idbTestMode = 'normal';
  const idbBacking = {
    pins: new Map(),
    progress: new Map(),
    alarms: new Map(),
    originBindings: new Map(),
    appOpenLeases: new Map(),
  };
  globalThis.indexedDB = {
    open() {
      const req = {
        result: {
          objectStoreNames: { contains: name => name in idbBacking },
          transaction(storeNames, mode = 'readonly', opts = {}) {
            const allowed = Array.isArray(storeNames) ? storeNames : [storeNames];
            const staged = new Map();
            let pendingOps = 0;
            let aborted = false;
            const tx = {
              durability: opts?.durability ?? 'default',
              abort() { aborted = true; },
              objectStore(name) {
                if (!allowed.includes(name)) {
                  throw new Error(`Store ${name} not in transaction scope [${allowed.join(',')}]`);
                }
                const table = idbBacking[name];
                return {
                  get(key) {
                    pendingOps += 1;
                    const getReq = { result: staged.has(name) && staged.get(name).has(key) ? staged.get(name).get(key) : table.get(key) };
                    queueMicrotask(() => {
                      if (!aborted) getReq.onsuccess?.();
                      pendingOps -= 1;
                      if (pendingOps === 0) {
                        if (aborted || idbTestMode === 'abort') {
                          tx.onabort?.();
                        } else {
                          for (const [sName, entries] of staged.entries()) {
                            for (const [k, vVal] of entries.entries()) {
                              if (vVal === undefined) idbBacking[sName].delete(k);
                              else idbBacking[sName].set(k, vVal);
                            }
                          }
                          tx.oncomplete?.();
                        }
                      }
                    });
                    return getReq;
                  },
                  put(val, key) {
                    if (mode !== 'readwrite') throw new Error('Read-only tx');
                    if (!staged.has(name)) staged.set(name, new Map());
                    staged.get(name).set(key, val);
                  },
                  delete(key) {
                    if (mode !== 'readwrite') throw new Error('Read-only tx');
                    if (!staged.has(name)) staged.set(name, new Map());
                    staged.get(name).set(key, undefined);
                  },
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
    const idbStore = await createIndexedDbV2Store({ dbName: 'mock-fenced-idb' });
    assert.equal(await idbStore.readOwnerEpoch(), 0);
    // Missing or zero expectedOwnerEpoch on fresh store (currentEpoch === 0) MUST fail closed with Fenced!
    assert.equal(await idbStore.savePin(d, null, 'unfenced'), PinPersistenceStatus.Fenced);
    assert.equal(await idbStore.savePin(d, null, 'epoch-zero', { expectedOwnerEpoch: 0 }), PinPersistenceStatus.Fenced);
    assert.equal(await idbStore.readPin(d), null);

    // Advance ownerEpoch to 1 via real idbAdvanceOwnerEpoch and save pin atomically.
    assert.deepEqual(await idbStore.advanceOwnerEpoch(), { status: PinPersistenceStatus.Saved, ownerEpoch: 1 });
    assert.equal(await idbStore.readOwnerEpoch(), 1);
    assert.equal(await idbStore.savePin(d, null, 'v1', { expectedOwnerEpoch: 1 }), PinPersistenceStatus.Saved);
    assert.equal(await idbStore.readPin(d), 'v1');

    // CAS mismatch returns Retry (F-ST-idbcas).
    assert.equal(await idbStore.savePin(d, null, 'v2', { expectedOwnerEpoch: 1 }), PinPersistenceStatus.Retry);
    assert.equal(await idbStore.readPin(d), 'v1');

    // Advance ownerEpoch to 2 -> stale epoch 1 is atomically FENCED OUT in real idbCasSave!
    assert.deepEqual(await idbStore.advanceOwnerEpoch(), { status: PinPersistenceStatus.Saved, ownerEpoch: 2 });
    assert.equal(await idbStore.savePin(d, 'v1', 'stale-overwrite', { expectedOwnerEpoch: 1 }), PinPersistenceStatus.Fenced);
    assert.equal(await idbStore.saveProgress(d, null, 'stale', { expectedOwnerEpoch: 1 }), PinPersistenceStatus.Fenced);
    assert.equal(await idbStore.readPin(d), 'v1');
    assert.equal(await idbStore.readProgress(d), null);

    // Matching epoch 2 succeeds; tx.onabort returns Unavailable (F-ST-idbabort).
    assert.equal(await idbStore.savePin(d, 'v1', 'v2', { expectedOwnerEpoch: 2 }), PinPersistenceStatus.Saved);
    assert.equal(await idbStore.readPin(d), 'v2');
    idbTestMode = 'abort';
    assert.equal(await idbStore.savePin(d, 'v2', 'v3', { expectedOwnerEpoch: 2 }), PinPersistenceStatus.Unavailable);
    assert.equal(await idbStore.readPin(d), 'v2');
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
    ?? v.parsePinnedWasmSha256(readFileSync(resolve(repoRoot, 'nix/wasm-core.sha256'), 'utf8'), {
      hostSystem: v.resolveHostNixSystem(process),
    })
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
    dispatch(type, event) {
      for (const fn of [...(listeners.get(type) ?? [])]) {
        fn(event);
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
  let allowBeats = true;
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
    shouldBeat: () => allowBeats,
    onError: err => errors.push(err.message),
  });

  // Interval tick skips while hidden, then fires when visible.
  scheduledCallback();
  await new Promise(r => setImmediate(r));
  assert.deepEqual(ticks, []);
  visibilityTarget.visibilityState = 'visible';
  allowBeats = false;
  scheduledCallback();
  focusTarget.dispatch('focus');
  await new Promise(r => setImmediate(r));
  assert.deepEqual(ticks, [], 'Paused heartbeat must not renew lease on interval or focus');
  allowBeats = true;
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
    lockManager: createMemoryLockManager(),
    onPosture: posture => postures.push(posture.gate),
  });
  try {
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
    assert.equal(runtime.session, null);
    assert.throws(() => handleBeforeDispose.treeSize, /Protocol state handle was freed/);
  } finally {
    runtime.dispose();
  }
});

test('origin protocol stickiness, cross-tab alarms, trap recovery, persisted transport policy, lease-fork prevention, pending-claim expiry, timeouts, and bundled vkeys/PoW', async () => {
  // 1. DEFAULT_V2_VERIFYING_KEYS matches committed interop/v2/vectors.json exactly.
  assert.deepEqual(v.DEFAULT_V2_VERIFYING_KEYS, {
    join_gate: vectors.vkeys.join_gate,
    claim_gate: vectors.vkeys.claim_gate,
    ban_chunk_gate: vectors.vkeys.ban_chunk_gate,
  });

  // 2. Origin protocol stickiness: fresh origin halts non-compromise on non-v2 config; sticky origin raises downgrade alarm.
  assert.equal(
    evaluateOriginProtocolStickiness({
      detectedVersion: null,
      persistedState: { isV2Sticky: false, persistedAlarm: null },
      featureGate: V2FeatureGate.Disabled,
    }),
    OriginBootDecision.HaltUnsupportedConfig,
  );
  assert.equal(
    evaluateOriginProtocolStickiness({
      detectedVersion: null,
      persistedState: { isV2Sticky: true, persistedAlarm: null },
      featureGate: V2FeatureGate.Disabled,
    }),
    OriginBootDecision.HaltDowngradeAlarm,
  );
  assert.equal(
    evaluateOriginProtocolStickiness({
      detectedVersion: v.ProtocolVersion.V2,
      persistedState: { isV2Sticky: true, storageUnavailable: true, persistedAlarm: null },
      featureGate: V2FeatureGate.Enabled,
    }),
    OriginBootDecision.HaltStorageUnavailable,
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
  const stickyEp = (await stickyStore.advanceOwnerEpoch()).ownerEpoch;
  await stickyStore.savePin(d, null, v.serializePin(v.pinFromState(mock.state)), { expectedOwnerEpoch: stickyEp });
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
  const sharedLockManager = createMemoryLockManager();
  const realBindings = await import(bindingsUrl);
  const frozenBoot = await mock.transport.bootstrap();
  const tab1Postures = [];
  const tab2Postures = [];
  let coordCalls = 0;
  const runtimeOpts = (sessionId, postures) => ({
    config,
    search: '?v2=1',
    wasmUrl: './proxeny-core-wasm.wasm',
    bindings: realBindings,
    expectedWasmSha256: expectedSha256,
    store: sharedStore,
    transport: {
      ...sharedTransport,
      bootstrap: async () => { coordCalls += 1; return frozenBoot; },
      checkpointHead: async () => { coordCalls += 1; return sharedTransport.checkpointHead(); },
    },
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
    lockManager: sharedLockManager,
    onPosture: p => postures.push(p.gate),
  });
  const tab1 = await bootV2BrowserRuntime(runtimeOpts('tab-1', tab1Postures));
  assert.equal(tab1.getPosture().gate, SessionGate.Ready);
  const callsAfterTab1 = coordCalls;
  // Single active tab: Tab 2 opens Parked with ZERO Coordinator requests.
  const tab2 = await bootV2BrowserRuntime(runtimeOpts('tab-2', tab2Postures));
  assert.equal(tab2.getPosture().gate, SessionGate.Parked);
  assert.equal(tab2.session, null);
  assert.equal(coordCalls, callsAfterTab1);
  // "Use here" takeover: Tab 1 yields cleanly to Parked and Tab 2 acquires lock -> Ready.
  const tab2AfterTakeover = await tab2.takeOver();
  assert.equal(tab2AfterTakeover.gate, SessionGate.Ready);
  assert.equal(tab1.getPosture().gate, SessionGate.Parked);
  assert.equal(tab1.session, null);
  // Rollback alarm in active Tab 2 halts Tab 2 AND broadcasts immediately to parked Tab 1.
  rollbackHead = true;
  const t2After = await tab2.sync(55);
  assert.equal(t2After.gate, SessionGate.HaltedCompromise);
  assert.equal(tab1.getPosture().gate, SessionGate.HaltedCompromise);
  assert.equal(tab1Postures.at(-1), SessionGate.HaltedCompromise);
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
  // Tab A thaws at t=105 after Tab B took ownership -> fenced out immediately (zero writes, parks cleanly)!
  await assert.rejects(() => frozenTabA.recordJoin(e, { nowSec: 105 }), SessionFencedError);
  assert.equal(frozenTabA.getPhase(), TabPhase.Parked);
  // Active owner Tab B joins in 'tab-b' and cannot claim in the same open.
  await freshTabB.recordJoin(e, { nowSec: 105 });
  await assert.rejects(
    () => freshTabB.recordClaim(e, 0, { nowSec: 106 }),
    /Rollover Separation: join_gate and claim_gate require separate app-opens/,
  );
  // Once the 10s lease expires (t=125), Tab B refreshes and adopts a fresh openId ('tab-b:125') so claim succeeds!
  await freshTabB.recordClaim(e, 0, { nowSec: 125 });
  assert.equal(freshTabB.getEffectiveOpenId(), 'tab-b:125');

  // 7. Two-phase claim under single-active-tab: mid-proof crash burns nothing; pre-POST persistence
  //    enforces Multi-Handle Separation even across a crash-after-POST!
  assert.equal(formatV2PostureStatus({ gate: SessionGate.Parked }).showTakeOver, true);
  assert.equal(formatV2PostureStatus({ gate: SessionGate.Parked }).badgeText, 'Active in another tab');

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
    lockManager: createMemoryLockManager(),
  });
  assert.equal(proofRuntime.getPosture().gate, SessionGate.Ready, JSON.stringify(proofRuntime.getPosture()));
  assert.equal(proofRuntime.session.getState().treeSize, 3n);
  assert.equal(powBlobCredSeen, true);
  assert.equal(typeof createDefaultBlobCredential({ transport: proofTransport, deploymentId: d }), 'function');
  proofRuntime.dispose();
});

test('pure reducer, single-active-tab lock handoff, two-phase claim, non-rollback lease refresh, boot/periodic alarm UI, config outcomes, and bounded WASM trap backoff', async () => {
  const s0 = v.V2ClientState.fromGenesis(fixtureGenesis);
  const item1 = policy(s0);
  const s1 = apply(s0, item1);
  const item2 = open(s1);
  const s2 = apply(s1, item2);
  const item3 = activate(s2);
  const mock2 = makeMockTransport({ logEntries: [item1, item2], stateGenesis: fixtureGenesis });
  const mock3 = makeMockTransport({ logEntries: [item1, item2, item3], stateGenesis: fixtureGenesis });
  const config = makeV2Config();

  // 1. Pure reducer (`reduceSession`) mirrors specs/ClientSession.tla:
  //    - YieldRequested during Ready yields immediately with ReleaseLock + StopTimers.
  //    - YieldRequested during PostingClaim defers until ClaimSettled so an in-flight POST never races.
  //    - LockUnavailable parks cleanly; SyncFailed(WasmTrapResetError) backs off then halts non-compromise.
  const initState = createInitialSessionState({ config, openId: 'open-1', maxWasmTrapRetries: 2, wasmTrapBackoffSecs: 5 });
  assert.equal(initState.phase, TabPhase.Booting);
  const synced = reduceSession(initState, { type: SessionEventKind.SyncSucceeded, nowSec: 50, openId: 'open-1' });
  assert.equal(synced.state.phase, TabPhase.Ready);
  assert.equal(synced.state.posture.gate, SessionGate.Ready);

  const yieldedFromReady = reduceSession(synced.state, { type: SessionEventKind.YieldRequested });
  assert.equal(yieldedFromReady.state.phase, TabPhase.Parked);
  assert.equal(yieldedFromReady.state.posture.gate, SessionGate.Parked);
  assert.ok(yieldedFromReady.effects.some(eff => eff.type === SessionEffectKind.ReleaseLock));

  const inClaim = reduceSession(synced.state, { type: SessionEventKind.ClaimProofStarted, slot: 0, openId: 'open-1' });
  assert.equal(inClaim.state.phase, TabPhase.InClaim);
  const posting = reduceSession(inClaim.state, { type: SessionEventKind.ClaimPersistedAndPosting, slot: 0, openId: 'open-1' });
  assert.equal(posting.state.phase, TabPhase.PostingClaim);
  const deferredYield = reduceSession(posting.state, { type: SessionEventKind.YieldRequested });
  assert.equal(deferredYield.state.phase, TabPhase.PostingClaim);
  assert.equal(deferredYield.state.yieldState, YieldState.DeferredUntilPostSettles);
  assert.equal(deferredYield.effects.length, 0);
  // Transition table has no dead events, enforces HaltedIsFinal, and lets ExternalAlarmObserved override non-compromise halts.
  assert.deepEqual([...ALLOWED_TRANSITIONS[TabPhase.HaltedStorage]], [SessionEventKind.ExternalAlarmObserved]);
  assert.equal(ALLOWED_TRANSITIONS[TabPhase.HaltedCompromise].has(SessionEventKind.AlarmAcknowledged), true);
  assert.throws(() => reduceSession(synced.state, { type: 'unknown_event_m4a' }), /Unknown session event type/);
  const afterPostSettled = reduceSession(deferredYield.state, { type: SessionEventKind.ClaimSettled });
  assert.equal(afterPostSettled.state.phase, TabPhase.Parked);
  assert.ok(afterPostSettled.effects.some(eff => eff.type === SessionEffectKind.ReleaseLock));

  // Web Lock manager single-active-tab mutual exclusion & release.
  const lockMgr = createMemoryLockManager();
  const lockA = await tryAcquireOriginWriterLock({ lockManager: lockMgr, lockName: 'test-lock' });
  assert.equal(lockA.acquired, true);
  const lockB = await tryAcquireOriginWriterLock({ lockManager: lockMgr, lockName: 'test-lock' });
  assert.equal(lockB.acquired, false);
  await lockA.release();
  const lockC = await tryAcquireOriginWriterLock({ lockManager: lockMgr, lockName: 'test-lock' });
  assert.equal(lockC.acquired, true);
  lockC.release();

  // 2. Non-rollback lease resolution (`resolveAppOpenLease`) + live `clock`:
  //    never rolls lastActiveAtSec backwards or forks openId when stored lease is ahead of stale clock.
  const adoptedNewer = resolveAppOpenLease({
    existing: { openId: 'other', startedAtSec: 100, lastActiveAtSec: 200 },
    nowSec: 100,
    ttlSecs: 300,
    sessionId: 'stale-tab',
  });
  assert.equal(adoptedNewer.kind, LeaseResolutionKind.AdoptNewerClock);
  assert.equal(adoptedNewer.lease.openId, 'other');
  assert.equal(adoptedNewer.lease.lastActiveAtSec, 200);
  assert.equal(adoptedNewer.shouldWrite, false);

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
  liveNow = 200;
  await leaseTabB.recordPeerWraps(e, 2);
  const afterTabB = JSON.parse(await leaseStore.readAppOpenLease(ORIGIN_LEASE_KEY));
  assert.equal(afterTabB.openId, 'stale-tab-a');
  assert.equal(afterTabB.lastActiveAtSec, 200);
  // Backward clock (150 < 200) on the active owner still adopts newer lease without rewinding!
  await leaseTabB.recordPeerWraps(e, 1, { nowSec: 150 });
  const afterBackward = JSON.parse(await leaseStore.readAppOpenLease(ORIGIN_LEASE_KEY));
  assert.equal(afterBackward.openId, 'stale-tab-a');
  assert.equal(afterBackward.lastActiveAtSec, 200);
  await assert.rejects(() => leaseTabB.recordPeerWraps(e, 1), /Cannot exceed 3 peer wraps per open/);
  // Superseded Tab A is fenced out by ownerEpoch and cannot mutate storage!
  await assert.rejects(() => leaseTabA.recordPeerWraps(e, 1), SessionFencedError);
  leaseTabA.dispose();
  leaseTabB.dispose();

  // 3. Two-phase claim (specs/ClientSession.tla):
  //    (a) Crash/abort during Phase 1 (`InClaim`) writes ZERO claimedSlots so slot 0 is NOT burned.
  //    (b) Phase 2 (`PostingClaim`) persists claimedSlots BEFORE network POST and defers yieldToOtherTab()
  //        until POST settles, so a crash mid-POST still blocks slot 1 in the same app-open!
  const twoPhaseStore = createMemoryV2Store();
  let phaseClock = 50;
  let releasePost;
  let postEnteredResolve;
  const postEntered = new Promise(resolve => { postEnteredResolve = resolve; });
  const postGate = new Promise(resolve => { releasePost = resolve; });
  let lockReleased = false;
  const claimSess = await bootV2Session({
    config,
    store: twoPhaseStore,
    transport: {
      ...mock3.transport,
      async claimPersona() {
        // At the moment transport.claimPersona runs, claimedSlots[e:0] MUST ALREADY be persisted as Posting!
        const persistedBeforePost = JSON.parse(await twoPhaseStore.readProgress(config.deploymentId));
        assert.equal(persistedBeforePost.claimedSlots[`${String(e)}:0`].status, ClaimSlotStatus.Posting);
        assert.equal(persistedBeforePost.claimedSlots[`${String(e)}:0`].sessionId, 'two-phase-tab');
        postEnteredResolve();
        await postGate;
        return { log_seq: '99' };
      },
    },
    claimPersonaImpl: async ({ transport: t }) => {
      await t.claimPersona(e, {}, null, { slot: 0 });
      return { claimSeq: 99n };
    },
    fetchBootstrap: async () => ({ signed_checkpoint: mock3.signedCheckpoint }),
    nowSec: 50,
    clock: () => phaseClock,
    openLeaseTtlSecs: 300,
    sessionId: 'two-phase-tab',
    onReleaseLock: () => { lockReleased = true; },
  });
  const inFlightClaim = claimSess.claimPersona({ epoch: e, slot: 0 });
  await postEntered;
  assert.equal(claimSess.getPhase(), TabPhase.PostingClaim);
  // Requesting lock yield while POST is in flight MUST defer until POST settles.
  assert.equal(claimSess.yieldToOtherTab(), false);
  assert.equal(lockReleased, false);
  releasePost();
  const claimOutcome = await inFlightClaim;
  assert.equal(claimOutcome.claimSeq, 99n);
  // Once POST settled, the deferred yield releases the lock cleanly and parks the tab.
  assert.equal(lockReleased, true);
  assert.equal(claimSess.getPhase(), TabPhase.Parked);

  // A reopened tab within LeaseTtl adopts 'two-phase-tab' and is blocked from claiming slot 1 AND from joining!
  const reopenedAfterClaim = await bootV2Session({
    config,
    store: twoPhaseStore,
    transport: mock3.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: mock3.signedCheckpoint }),
    nowSec: 60,
    openLeaseTtlSecs: 300,
    sessionId: 'reopened-tab',
  });
  assert.equal(reopenedAfterClaim.getEffectiveOpenId(), 'two-phase-tab');
  await assert.rejects(() => reopenedAfterClaim.recordClaim(e, 1, { nowSec: 60 }), /Multi-Handle Separation/);
  await assert.rejects(() => reopenedAfterClaim.recordJoin(e + 1n, { nowSec: 60 }), /Rollover Separation/);
  reopenedAfterClaim.dispose();
  claimSess.dispose();

  // Single-active-tab handoff across log growth: Tab 1 boots at treeSize 2, yields, log grows to 3,
  // Tab 2 takes over cleanly at treeSize 3 without any lagging-tab error.
  const handoffStore = createMemoryV2Store();
  let handoffMock = mock2;
  const handoffTransport = {
    bootstrap: () => handoffMock.transport.bootstrap(),
    checkpointHead: () => handoffMock.transport.checkpointHead(),
    checkpoint: () => handoffMock.transport.checkpoint(),
    tile: p => handoffMock.transport.tile(p),
    blob: (k, c) => handoffMock.transport.blob(k, c),
    leafEvidence: seq => handoffMock.transport.leafEvidence(seq),
  };
  const handoffTab1 = await bootV2Session({
    config,
    store: handoffStore,
    transport: handoffTransport,
    fetchBootstrap: async () => ({ signed_checkpoint: handoffMock.signedCheckpoint }),
    nowSec: 50,
    sessionId: 'handoff-1',
  });
  assert.equal(handoffTab1.getState().treeSize, 2n);
  assert.equal(handoffTab1.yieldToOtherTab(), true);
  handoffMock = mock3;
  const handoffTab2 = await bootV2Session({
    config,
    store: handoffStore,
    transport: handoffTransport,
    fetchBootstrap: async () => ({ signed_checkpoint: handoffMock.signedCheckpoint }),
    nowSec: 55,
    sessionId: 'handoff-2',
  });
  assert.equal(handoffTab2.getPosture().gate, SessionGate.Ready);
  assert.equal(handoffTab2.getState().treeSize, 3n);
  handoffTab2.dispose();
  handoffTab1.dispose();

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
    lockManager: createMemoryLockManager(),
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

test('ownerEpoch fencing, lock steal + AbortController, fail-closed missing Web Locks, 503 claim reconciliation, orthogonal (gate, claimPhase), failed takeOver cleanup, and bfcache', async () => {
  const s0 = v.V2ClientState.fromGenesis(fixtureGenesis);
  const item1 = policy(s0);
  const s1 = apply(s0, item1);
  const item2 = open(s1);
  const s2 = apply(s1, item2);
  const item3 = activate(s2);
  const mock2 = makeMockTransport({ logEntries: [item1, item2], stateGenesis: fixtureGenesis });
  const mock3 = makeMockTransport({ logEntries: [item1, item2, item3], stateGenesis: fixtureGenesis });
  const config = v.parseV2CommunityConfig(makeRawV2Config());

  const { wasmBytes, bindingsUrl, expectedSha256 } = resolveLocalWasmArtifacts();
  const wasmBindings = await import(bindingsUrl);
  const wasmArrayBuf = () => wasmBytes.buffer.slice(wasmBytes.byteOffset, wasmBytes.byteOffset + wasmBytes.byteLength);

  // 1. Store-level ownerEpoch fencing rejects stale/invalid expectedOwnerEpoch across ALL 6 write methods.
  const fenceStore = createMemoryV2Store();
  assert.equal(await fenceStore.readOwnerEpoch(), 0);
  const ep1 = await fenceStore.advanceOwnerEpoch();
  assert.deepEqual(ep1, { status: PinPersistenceStatus.Saved, ownerEpoch: 1 });
  assert.equal(await fenceStore.savePin('d1', null, 'pin-v1', { expectedOwnerEpoch: 1 }), PinPersistenceStatus.Saved);
  assert.equal(await fenceStore.saveAlarm('a1', null, 'alarm-v1', { expectedOwnerEpoch: 1 }), PinPersistenceStatus.Saved);
  const ep2 = await fenceStore.advanceOwnerEpoch();
  assert.deepEqual(ep2, { status: PinPersistenceStatus.Saved, ownerEpoch: 2 });
  assert.equal(await fenceStore.savePin('d1', 'pin-v1', 'stale', { expectedOwnerEpoch: 1 }), PinPersistenceStatus.Fenced);
  assert.equal(await fenceStore.saveProgress('d1', null, 'stale', { expectedOwnerEpoch: 1 }), PinPersistenceStatus.Fenced);
  assert.equal(await fenceStore.saveAlarm('a1', 'alarm-v1', 'stale', { expectedOwnerEpoch: 1 }), PinPersistenceStatus.Fenced);
  assert.equal(await fenceStore.clearAlarm('a1', 'alarm-v1', { expectedOwnerEpoch: 1 }), PinPersistenceStatus.Fenced);
  assert.equal(await fenceStore.saveOriginBinding('b1', null, 'stale', { expectedOwnerEpoch: 1 }), PinPersistenceStatus.Fenced);
  assert.equal(await fenceStore.saveAppOpenLease('l1', null, 'stale', { expectedOwnerEpoch: 1 }), PinPersistenceStatus.Fenced);
  assert.equal(await fenceStore.savePin('d1', 'pin-v1', 'bad', { expectedOwnerEpoch: 0 }), PinPersistenceStatus.Fenced);
  assert.equal(await fenceStore.readPin('d1'), 'pin-v1');
  assert.equal(await fenceStore.readAlarm('a1'), 'alarm-v1');

  // 2. Missing navigator.locks MUST fail closed (never fake acquired: true).
  const noLockRes = await tryAcquireOriginWriterLock({ lockManager: null });
  assert.equal(noLockRes.status, LockAcquireStatus.Unavailable);
  assert.equal(noLockRes.acquired, false);
  let coordCallsWithoutLock = 0;
  const noLockStore = createMemoryV2Store();
  const noLockPostures = [];
  const noLockRuntime = await bootV2BrowserRuntime({
    config,
    search: '?v2=1',
    wasmUrl: './proxeny-core-wasm.wasm',
    bindings: wasmBindings,
    expectedWasmSha256: expectedSha256,
    store: noLockStore,
    transport: {
      ...mock2.transport,
      async bootstrap() { coordCallsWithoutLock += 1; return mock2.transport.bootstrap(); },
      async checkpointHead() { coordCallsWithoutLock += 1; return mock2.transport.checkpointHead(); },
    },
    fetchBootstrap: async () => ({ signed_checkpoint: mock2.signedCheckpoint }),
    fetchFn: async () => ({ ok: true, status: 200, redirected: false, type: 'basic', arrayBuffer: async () => wasmArrayBuf() }),
    nowSec: () => 50,
    sessionId: 'no-lock-tab',
    setIntervalFn: () => 1,
    clearIntervalFn: () => {},
    visibilityTarget: createFakeEventTarget({ visibilityState: 'visible' }),
    focusTarget: createFakeEventTarget(),
    unloadTarget: createFakeEventTarget(),
    BroadcastChannelCtor: null,
    storageTarget: null,
    lockManager: null,
    onPosture: p => noLockPostures.push(p),
  });
  assert.equal(noLockRuntime.getPosture().gate, SessionGate.HaltedPinUnavailable);
  assert.equal(noLockRuntime.getPosture().banners[0].kind, 'lock_unavailable');
  assert.equal(noLockRuntime.session, null);
  assert.equal(coordCallsWithoutLock, 0);
  assert.equal(await noLockStore.readOwnerEpoch(), 0);
  assert.equal((await noLockRuntime.takeOver()).gate, SessionGate.HaltedPinUnavailable);
  noLockRuntime.dispose();

  // 3. Two-tab late-await + steal fencing probe:
  //    Tab 1 starts sync() whose checkpointHead hangs at treeSize 2; Tab 2 steals the Web Lock
  //    and syncs at treeSize 3 (ownerEpoch = 2). When Tab 1's hanging sync resolves, Tab 1 is
  //    fenced out with ZERO writes, Tab 2's pin stays at treeSize 3, and ZERO compromise alarm fires!
  const stealStore = createMemoryV2Store();
  const stealLocks = createMemoryLockManager();
  let tab1HeadEnteredResolve;
  const tab1HeadEntered = new Promise(resolve => { tab1HeadEnteredResolve = resolve; });
  let releaseTab1Head;
  const tab1HeadGate = new Promise(resolve => { releaseTab1Head = resolve; });
  let tab1HoldSync = false;
  let tab1AbortedCount = 0;

  const tab1Controller = new AbortController();
  tab1Controller.signal.addEventListener('abort', () => { tab1AbortedCount += 1; });

  const tab1Lock = await tryAcquireOriginWriterLock({
    lockManager: stealLocks,
    onStolen: () => tab1Controller.abort(new Error('stolen')),
  });
  assert.equal(tab1Lock.status, LockAcquireStatus.Acquired);
  const tab1EpochAdv = await stealStore.advanceOwnerEpoch();
  const tab1Sess = await bootV2Session({
    config,
    store: stealStore,
    ownerEpoch: tab1EpochAdv.ownerEpoch,
    signal: tab1Controller.signal,
    transport: {
      ...mock2.transport,
      async checkpointHead() {
        if (tab1HoldSync) {
          tab1HeadEnteredResolve();
          await tab1HeadGate;
        }
        return mock2.transport.checkpointHead();
      },
    },
    fetchBootstrap: async () => ({ signed_checkpoint: mock2.signedCheckpoint }),
    nowSec: 50,
    sessionId: 'steal-tab-1',
  });
  assert.equal(tab1Sess.getState().treeSize, 2n);

  // Start Tab 1 sync that hangs mid-network at size 2.
  tab1HoldSync = true;
  const pendingTab1Sync = tab1Sess.sync(55);
  await tab1HeadEntered;

  // Tab 2 steals the lock (`steal: true`), advances ownerEpoch to 2, and syncs to treeSize 3!
  const tab2Lock = await tryAcquireOriginWriterLock({ lockManager: stealLocks, steal: true });
  assert.equal(tab2Lock.status, LockAcquireStatus.Acquired);
  const tab2EpochAdv = await stealStore.advanceOwnerEpoch();
  assert.equal(tab2EpochAdv.ownerEpoch, 2);
  const tab2Sess = await bootV2Session({
    config,
    store: stealStore,
    ownerEpoch: tab2EpochAdv.ownerEpoch,
    transport: mock3.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: mock3.signedCheckpoint }),
    nowSec: 60,
    sessionId: 'steal-tab-2',
  });
  assert.equal(tab2Sess.getPosture().gate, SessionGate.Ready);
  assert.equal(tab2Sess.getState().treeSize, 3n);
  assert.equal(tab1AbortedCount, 1);

  // Release Tab 1's hanging size-2 response -> MUST NOT overwrite Tab 2's size-3 pin or write any alarm!
  releaseTab1Head();
  const tab1AfterLateSync = await pendingTab1Sync;
  assert.equal(tab1AfterLateSync.gate, SessionGate.Parked);
  assert.equal(v.parsePin(await stealStore.readPin(config.deploymentId)).treeSize, 3n);
  assert.equal(await stealStore.readAlarm(ORIGIN_ALARM_KEY), null);
  assert.equal((await tab2Sess.sync(65)).gate, SessionGate.Ready);
  tab2Sess.dispose();
  tab1Sess.dispose();
  await tab2Lock.release();

  // 4. Sound claim reconciliation:
  //    - Definite non-409 4xx immediately transitions to Rejected (retryable, keeps Multi-Handle Separation).
  //    - 503 / 409 / timeout stays Unknown and NEVER auto-flips to Rejected on absence from the log!
  //    - Posting, Unknown, AND Rejected ALL heal to Confirmed when matching nullifier / linkTag / personaPkHex lands.
  //    - Different personaPkHex on same (epoch, slot) MUST NOT falsely confirm our slot.
  const claim503Store = createMemoryV2Store();
  let postBehavior = '400';
  const fakePkBytes = fill(32, 0xaa);
  const fakePkHex = hex(fakePkBytes);
  const otherPkHex = hex(fill(32, 0xbb));
  let syncedClaims = new Map();

  const claim503Sess = await bootV2Session({
    config,
    store: claim503Store,
    transport: {
      ...mock3.transport,
      async claimPersona() {
        if (postBehavior === '503') throw new v.V2HttpError(503, 'Service Unavailable', null);
        if (postBehavior === '400') throw new v.V2HttpError(400, 'Bad Proof', null);
        if (postBehavior === '409') throw new v.V2HttpError(409, 'Conflict', null);
        return { log_seq: '101' };
      },
    },
    claimPersonaImpl: async ({ transport: t, slot }) => {
      await t.claimPersona(
        e,
        { claim_gate_inputs: { nullifier: '777', link_tag_l: '888' } },
        null,
        { slot, key: fakePkBytes },
      );
      return { claimSeq: 101n };
    },
    fetchBootstrap: async () => ({ signed_checkpoint: mock3.signedCheckpoint }),
    nowSec: 50,
    openLeaseTtlSecs: 300,
    sessionId: 'claim-503-open',
  });
  Object.defineProperty(claim503Sess.getState(), 'claims', {
    configurable: true,
    get: () => syncedClaims,
  });

  // (a) Definite 400 -> immediately Rejected (allows same-slot retry, STILL blocks sibling slot 1!).
  await assert.rejects(() => claim503Sess.claimPersona({ epoch: e, slot: 0 }), /Bad Proof/);
  assert.equal(claim503Sess.getProgress().claimedSlots[`${String(e)}:0`].status, ClaimSlotStatus.Rejected);
  await assert.rejects(() => claim503Sess.claimPersona({ epoch: e, slot: 1 }), /Multi-Handle Separation/);

  // (b) 503 on retry -> Unknown; stays blocked BEFORE sync AND stays Unknown even if absent on sync!
  postBehavior = '503';
  await assert.rejects(() => claim503Sess.claimPersona({ epoch: e, slot: 0 }), /Service Unavailable/);
  assert.equal(claim503Sess.getProgress().claimedSlots[`${String(e)}:0`].status, ClaimSlotStatus.Unknown);
  assert.equal(claim503Sess.getProgress().claimedSlots[`${String(e)}:0`].personaPkHex, fakePkHex);
  assert.equal(claim503Sess.getProgress().claimedSlots[`${String(e)}:0`].linkTag, '888');
  await assert.rejects(() => claim503Sess.claimPersona({ epoch: e, slot: 0 }), /pending log reconciliation/);
  await assert.rejects(() => claim503Sess.claimPersona({ epoch: e, slot: 1 }), /Multi-Handle Separation/);

  // Sync with a DIFFERENT personaPkHex on same (epoch, slot) MUST NOT confirm OR auto-reject Unknown!
  syncedClaims = new Map([[99n, { epoch: e, slot: 0, pk: otherPkHex }]]);
  await claim503Sess.sync(55);
  assert.equal(claim503Sess.getProgress().claimedSlots[`${String(e)}:0`].status, ClaimSlotStatus.Unknown);
  await assert.rejects(() => claim503Sess.claimPersona({ epoch: e, slot: 0 }), /pending log reconciliation/);

  // Once our exact claim lands on the Coordinator log -> heals Unknown to Confirmed!
  syncedClaims = new Map([[101n, { epoch: e, slot: 0, pk: fakePkHex }]]);
  await claim503Sess.sync(60);
  assert.equal(claim503Sess.getProgress().claimedSlots[`${String(e)}:0`].status, ClaimSlotStatus.Confirmed);
  await assert.rejects(() => claim503Sess.claimPersona({ epoch: e, slot: 0 }), /already claimed/);

  // Pure reconciliation unit checks:
  //   - Posting/Unknown absent from log stay Posting/Unknown (NEVER auto-rejected!).
  //   - Posting, Unknown, AND Rejected all heal to Confirmed by personaPkHex, nullifier, or linkTag!
  //   - Different personaPkHex on same (epoch, slot) does NOT match.
  const recNoAutoReject = reconcileClaimSlotsFromState(
    {
      ...emptyRolloverProgress(),
      claimedSlots: {
        '2:0': { status: ClaimSlotStatus.Posting, sessionId: 's1', personaPkHex: fakePkHex, nullifier: '777', linkTag: '888' },
        '2:1': { status: ClaimSlotStatus.Unknown, sessionId: 's2', personaPkHex: otherPkHex, nullifier: null, linkTag: null },
      },
    },
    new Map([[5n, { epoch: 2n, slot: 0, pk: otherPkHex }]]),
  );
  assert.equal(recNoAutoReject.changed, false);
  assert.equal(recNoAutoReject.progress.claimedSlots['2:0'].status, ClaimSlotStatus.Posting);
  assert.equal(recNoAutoReject.progress.claimedSlots['2:1'].status, ClaimSlotStatus.Unknown);

  // Posting explicitly blocks re-claim in assertRolloverActionAllowed.
  assert.throws(
    () => assertRolloverActionAllowed({
      action: RolloverAction.Claim,
      epoch: 2n,
      slot: 0,
      progress: recNoAutoReject.progress,
      sessionId: 's3',
    }),
    /pending log reconciliation/,
  );

  // Rejected heals to Confirmed when matching nullifier/linkTag/personaPkHex appears!
  const recHealRejected = reconcileClaimSlotsFromState(
    {
      ...emptyRolloverProgress(),
      claimedSlots: {
        '2:0': { status: ClaimSlotStatus.Rejected, sessionId: 's1', personaPkHex: fakePkHex, nullifier: '777', linkTag: null },
        '2:1': { status: ClaimSlotStatus.Posting, sessionId: 's2', personaPkHex: null, nullifier: null, linkTag: '999' },
      },
    },
    new Map([
      [5n, { epoch: 2n, slot: 0, pk: otherPkHex, nullifier: '777' }],
      [6n, { epoch: 2n, slot: 1, pk: otherPkHex, linkTag: '999' }],
    ]),
  );
  assert.equal(recHealRejected.changed, true);
  assert.equal(recHealRejected.progress.claimedSlots['2:0'].status, ClaimSlotStatus.Confirmed);
  assert.equal(recHealRejected.progress.claimedSlots['2:1'].status, ClaimSlotStatus.Confirmed);
  claim503Sess.dispose();

  // 5. Orthogonal (gate, claimPhase) & terminal HaltedIsFinal in pure reduceSession:
  const r0 = createInitialSessionState({ config, openId: 'o1' });
  const rReady = reduceSession(r0, { type: SessionEventKind.SyncSucceeded, nowSec: 100, openId: 'o1' }).state;
  const rPosting = reduceSession(rReady, { type: SessionEventKind.ClaimPersistedAndPosting, slot: 0, openId: 'o1' }).state;
  assert.equal(rPosting.claimPhase, ClaimPhase.Posting);
  // Transient network failure while Posting MUST NOT erase ClaimPhase.Posting or allow premature yield!
  const rOfflineWhilePosting = reduceSession(rPosting, {
    type: SessionEventKind.SyncFailed,
    error: new TypeError('offline'),
    nowSec: 101,
  }).state;
  assert.equal(rOfflineWhilePosting.claimPhase, ClaimPhase.Posting);
  assert.equal(rOfflineWhilePosting.phase, TabPhase.PostingClaim);
  const rYieldWhileOfflinePosting = reduceSession(rOfflineWhilePosting, { type: SessionEventKind.YieldRequested });
  assert.equal(rYieldWhileOfflinePosting.state.yieldState, YieldState.DeferredUntilPostSettles);
  assert.equal(rYieldWhileOfflinePosting.effects.some(ef => ef.type === SessionEffectKind.ReleaseLock), false);

  // HaltedIsFinal: once in HaltedStorage or HaltedCompromise, non-ack events are no-ops.
  const rHaltedStorage = reduceSession(rReady, { type: SessionEventKind.StorageUnavailable }).state;
  assert.equal(rHaltedStorage.phase, TabPhase.HaltedStorage);
  for (const ev of [
    { type: SessionEventKind.SyncSucceeded, nowSec: 105, openId: 'o1' },
    { type: SessionEventKind.YieldRequested },
    { type: SessionEventKind.FencedOut },
    { type: SessionEventKind.AlarmAcknowledged },
  ]) {
    const res = reduceSession(rHaltedStorage, ev);
    assert.equal(res.state.phase, TabPhase.HaltedStorage);
    assert.deepEqual(res.effects, []);
  }
  const rHaltedCompromise = reduceSession(rReady, {
    type: SessionEventKind.ExternalAlarmObserved,
    alarmRecord: { kind: v.AuditAlarmKind.ConsistencyProofFailed, message: 'fork' },
  }).state;
  assert.equal(rHaltedCompromise.phase, TabPhase.HaltedCompromise);
  assert.equal(reduceSession(rHaltedCompromise, { type: SessionEventKind.SyncSucceeded, nowSec: 105 }).state.phase, TabPhase.HaltedCompromise);
  assert.equal(reduceSession(rHaltedCompromise, { type: SessionEventKind.AlarmAcknowledged }).state.phase, TabPhase.Offline);

  // 6. Failed takeOver() releases Web Lock cleanly (never leaks exclusive lock!) + durable boot-time yield + bfcache.
  function makeFakeBC() {
    const channels = new Set();
    return class FakeBC {
      constructor(name) {
        this.name = name;
        this.listeners = new Set();
        channels.add(this);
      }
      addEventListener(type, fn) { if (type === 'message') this.listeners.add(fn); }
      postMessage(data) {
        for (const ch of channels) {
          if (ch !== this && ch.name === this.name) {
            for (const fn of ch.listeners) fn({ data: structuredClone(data) });
          }
        }
      }
      close() { channels.delete(this); }
    };
  }
  const sharedLocks2 = createMemoryLockManager();
  const sharedStore2 = createMemoryV2Store();
  const unloadA = createFakeEventTarget();
  const FakeBC2 = makeFakeBC();
  const tabA = await bootV2BrowserRuntime({
    config,
    search: '?v2=1',
    wasmUrl: './proxeny-core-wasm.wasm',
    bindings: wasmBindings,
    expectedWasmSha256: expectedSha256,
    store: sharedStore2,
    transport: mock3.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: mock3.signedCheckpoint }),
    fetchFn: async () => ({ ok: true, status: 200, redirected: false, type: 'basic', arrayBuffer: async () => wasmArrayBuf() }),
    nowSec: () => 50,
    sessionId: 'takeover-tab-a',
    setIntervalFn: () => 1,
    clearIntervalFn: () => {},
    visibilityTarget: createFakeEventTarget({ visibilityState: 'visible' }),
    focusTarget: createFakeEventTarget(),
    unloadTarget: unloadA,
    BroadcastChannelCtor: FakeBC2,
    storageTarget: null,
    lockManager: sharedLocks2,
  });
  assert.equal(tabA.getPosture().gate, SessionGate.Ready);

  // Tab B opens parked, then calls takeOver() with a failing WASM integrity check -> MUST release lock!
  const tabB = await bootV2BrowserRuntime({
    config,
    search: '?v2=1',
    wasmUrl: './proxeny-core-wasm.wasm',
    bindings: wasmBindings,
    expectedWasmSha256: '0'.repeat(64),
    allowReinit: true,
    store: sharedStore2,
    transport: mock3.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: mock3.signedCheckpoint }),
    fetchFn: async () => ({ ok: true, status: 200, redirected: false, type: 'basic', arrayBuffer: async () => wasmArrayBuf() }),
    nowSec: () => 55,
    sessionId: 'takeover-tab-b-bad',
    setIntervalFn: () => 1,
    clearIntervalFn: () => {},
    visibilityTarget: createFakeEventTarget({ visibilityState: 'visible' }),
    focusTarget: createFakeEventTarget(),
    unloadTarget: createFakeEventTarget(),
    BroadcastChannelCtor: FakeBC2,
    storageTarget: null,
    lockManager: sharedLocks2,
  });
  assert.equal(tabB.getPosture().gate, SessionGate.Parked);
  await assert.rejects(() => tabB.takeOver(), /SHA-256|integrity|mismatch/i);
  // Lock MUST be released after failed takeOver() so Tab A can reclaim cleanly!
  await new Promise(r => setTimeout(r, 20));
  assert.equal(sharedLocks2.isHeld('proxeny-v2-session-owner'), false);
  assert.equal((await tabA.takeOver()).gate, SessionGate.Ready);

  // bfcache: pagehide({ persisted: true }) releases lock without disposing; pageshow({ persisted: true }) re-acquires!
  unloadA.dispatch('pagehide', { persisted: true });
  await new Promise(r => setTimeout(r, 20));
  assert.equal(sharedLocks2.isHeld('proxeny-v2-session-owner'), false);
  assert.equal(tabA.getPosture().gate, SessionGate.Parked);
  unloadA.dispatch('pageshow', { persisted: true });
  await new Promise(r => setTimeout(r, 60));
  assert.equal(tabA.getPosture().gate, SessionGate.Ready);

  tabB.dispose();
  tabA.dispose();

  // Durable boot-time yield + steal: Tab 1 hangs mid-boot (before session exists), Tab 2 takes over cleanly!
  const bootStealLocks = createMemoryLockManager();
  const bootStealStore = createMemoryV2Store();
  const FakeBC3 = makeFakeBC();
  let boot1EnteredResolve;
  const boot1Entered = new Promise(resolve => { boot1EnteredResolve = resolve; });
  let releaseBoot1;
  const boot1Gate = new Promise(resolve => { releaseBoot1 = resolve; });
  const boot1Promise = bootV2BrowserRuntime({
    config,
    search: '?v2=1',
    wasmUrl: './proxeny-core-wasm.wasm',
    bindings: wasmBindings,
    expectedWasmSha256: expectedSha256,
    store: bootStealStore,
    transport: {
      ...mock3.transport,
      async checkpointHead() {
        boot1EnteredResolve();
        await boot1Gate;
        return mock3.transport.checkpointHead();
      },
    },
    fetchBootstrap: async () => ({ signed_checkpoint: mock3.signedCheckpoint }),
    fetchFn: async () => ({ ok: true, status: 200, redirected: false, type: 'basic', arrayBuffer: async () => wasmArrayBuf() }),
    nowSec: () => 50,
    sessionId: 'boot-hang-1',
    setIntervalFn: () => 1,
    clearIntervalFn: () => {},
    visibilityTarget: createFakeEventTarget({ visibilityState: 'visible' }),
    focusTarget: createFakeEventTarget(),
    unloadTarget: createFakeEventTarget(),
    BroadcastChannelCtor: FakeBC3,
    storageTarget: null,
    lockManager: bootStealLocks,
  });
  await boot1Entered;
  const boot2 = await bootV2BrowserRuntime({
    config,
    search: '?v2=1',
    wasmUrl: './proxeny-core-wasm.wasm',
    bindings: wasmBindings,
    expectedWasmSha256: expectedSha256,
    store: bootStealStore,
    transport: mock3.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: mock3.signedCheckpoint }),
    fetchFn: async () => ({ ok: true, status: 200, redirected: false, type: 'basic', arrayBuffer: async () => wasmArrayBuf() }),
    nowSec: () => 55,
    sessionId: 'boot-steal-2',
    setIntervalFn: () => 1,
    clearIntervalFn: () => {},
    visibilityTarget: createFakeEventTarget({ visibilityState: 'visible' }),
    focusTarget: createFakeEventTarget(),
    unloadTarget: createFakeEventTarget(),
    BroadcastChannelCtor: FakeBC3,
    storageTarget: null,
    lockManager: bootStealLocks,
  });
  assert.equal(boot2.getPosture().gate, SessionGate.Parked);
  // Tab 2 calls takeOver() while Tab 1 is still mid-boot -> steals lock and becomes Ready!
  const boot2Posture = await boot2.takeOver({ timeoutMs: 120 });
  assert.equal(boot2Posture.gate, SessionGate.Ready);
  releaseBoot1();
  const boot1 = await boot1Promise;
  assert.equal(boot1.getPosture().gate, SessionGate.Parked);
  assert.equal(boot1.session, null);
  boot2.dispose();
  boot1.dispose();

  // Frozen/unresponsive holder (no BroadcastChannel delivery): takeOver() escalates to `steal: true`!
  const frozenLocks = createMemoryLockManager();
  const frozenStore = createMemoryV2Store();
  const stuckHolder = await tryAcquireOriginWriterLock({ lockManager: frozenLocks });
  assert.equal(stuckHolder.acquired, true);
  const stealerTab = await bootV2BrowserRuntime({
    config,
    search: '?v2=1',
    wasmUrl: './proxeny-core-wasm.wasm',
    bindings: wasmBindings,
    expectedWasmSha256: expectedSha256,
    store: frozenStore,
    transport: mock3.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: mock3.signedCheckpoint }),
    fetchFn: async () => ({ ok: true, status: 200, redirected: false, type: 'basic', arrayBuffer: async () => wasmArrayBuf() }),
    nowSec: () => 60,
    sessionId: 'stealer-tab',
    setIntervalFn: () => 1,
    clearIntervalFn: () => {},
    visibilityTarget: createFakeEventTarget({ visibilityState: 'visible' }),
    focusTarget: createFakeEventTarget(),
    unloadTarget: createFakeEventTarget(),
    BroadcastChannelCtor: null,
    storageTarget: null,
    lockManager: frozenLocks,
  });
  assert.equal(stealerTab.getPosture().gate, SessionGate.Parked);
  const stolenPosture = await stealerTab.takeOver({ timeoutMs: 60 });
  assert.equal(stolenPosture.gate, SessionGate.Ready);
  stealerTab.dispose();

  // 7. Deterministic `derivePersonaSeed` prevents key loss on 503/crash/steal while keeping slots/epochs/deployments independent.
  const seedE1S0a = v.derivePersonaSeed(v.wireHex(inputs.entropy), d, 1n, 0);
  const seedE1S0b = v.derivePersonaSeed(v.wireHex(inputs.entropy), d, 1n, 0);
  const seedE1S1 = v.derivePersonaSeed(v.wireHex(inputs.entropy), d, 1n, 1);
  const seedE2S0 = v.derivePersonaSeed(v.wireHex(inputs.entropy), d, 2n, 0);
  assert.equal(seedE1S0a.length, 32);
  assert.equal(hex(seedE1S0a), hex(seedE1S0b));
  assert.notEqual(hex(seedE1S0a), hex(seedE1S1));
  assert.notEqual(hex(seedE1S0a), hex(seedE2S0));
  assert.throws(() => v.derivePersonaSeed(v.wireHex(inputs.entropy), d, 1n, 2), /Persona slot must be 0 or 1/);

  // 8. Non-opt-in fencing: store without advanceOwnerEpoch/readOwnerEpoch fails closed at BOTH
  //    bootV2Session AND bootV2BrowserRuntime, and direct store writes without expectedOwnerEpoch return Fenced!
  const unfencedStore = {
    ...createMemoryV2Store(),
    advanceOwnerEpoch: undefined,
    readOwnerEpoch: undefined,
  };
  await assert.rejects(
    () => bootV2Session({
      config,
      store: unfencedStore,
      transport: mock3.transport,
      fetchBootstrap: async () => ({ signed_checkpoint: mock3.signedCheckpoint }),
      nowSec: 50,
      sessionId: 'unfenced-sess',
    }),
    /monotonic ownerEpoch fencing/,
  );
  const unfencedRuntime = await bootV2BrowserRuntime({
    config,
    search: '?v2=1',
    wasmUrl: './proxeny-core-wasm.wasm',
    bindings: wasmBindings,
    expectedWasmSha256: expectedSha256,
    store: unfencedStore,
    transport: mock3.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: mock3.signedCheckpoint }),
    fetchFn: async () => ({ ok: true, status: 200, redirected: false, type: 'basic', arrayBuffer: async () => wasmArrayBuf() }),
    nowSec: () => 50,
    sessionId: 'unfenced-rt',
    setIntervalFn: () => 1,
    clearIntervalFn: () => {},
    visibilityTarget: createFakeEventTarget({ visibilityState: 'visible' }),
    focusTarget: createFakeEventTarget(),
    unloadTarget: createFakeEventTarget(),
    BroadcastChannelCtor: null,
    storageTarget: null,
    lockManager: createMemoryLockManager(),
  });
  assert.equal(unfencedRuntime.getPosture().gate, SessionGate.HaltedPinUnavailable);
  assert.equal(unfencedRuntime.session, null);
  unfencedRuntime.dispose();

  // 9. Polite `yield-deferred` during `ClaimPhase.Posting`:
  //    (a) Tab 2 waits politely while peer posts, AND even if deferredTimeoutMs expires, Tab 2 does NOT steal
  //        while peer is posting unless `forceStealWhilePosting: true`!
  //    (b) Concurrent double-click `claimPersona` while Posting rejects WITHOUT clearing ClaimPhase.Posting!
  //    (c) Claim is serialized against an in-flight sync (waits for sync to finish before proving).
  //    (d) Phase 2 re-check (M3): progress mutated during Phase 1 proving rejects before transport.claimPersona!
  const deferLocks2 = createMemoryLockManager();
  const deferStore2 = createMemoryV2Store();
  const DeferBC2 = makeFakeBC();
  let tab1YieldDeferredSeen = false;
  let tab1LockStolen = false;
  let tab1YieldedAnnounced = false;
  const tab1DirectLock = await tryAcquireOriginWriterLock({
    lockManager: deferLocks2,
    onStolen: () => { tab1LockStolen = true; },
  });
  let post2EnteredResolve;
  const post2Entered = new Promise(resolve => { post2EnteredResolve = resolve; });
  let releasePost2;
  const post2Gate = new Promise(resolve => { releasePost2 = resolve; });
  const tab1Adv = await deferStore2.advanceOwnerEpoch();
  const tab1Handoff = createTabHandoffBus({
    BroadcastChannelCtor: DeferBC2,
    storageTarget: null,
    windowTarget: null,
    onYieldRequest: () => {
      const yielded = tab1DeferSess.yieldToOtherTab();
      if (!yielded) {
        tab1YieldDeferredSeen = true;
        tab1Handoff.announceYieldDeferred();
      }
    },
  });
  const tab1DeferSess = await bootV2Session({
    config,
    store: deferStore2,
    ownerEpoch: tab1Adv.ownerEpoch,
    transport: {
      ...mock3.transport,
      async claimPersona() {
        post2EnteredResolve();
        await post2Gate;
        return { log_seq: '205' };
      },
    },
    claimPersonaImpl: async ({ transport: t, slot }) => {
      await t.claimPersona(e, {}, null, { slot, key: fakePkBytes });
      return { claimSeq: 205n };
    },
    fetchBootstrap: async () => ({ signed_checkpoint: mock3.signedCheckpoint }),
    nowSec: 50,
    sessionId: 'defer-sess-1',
    onReleaseLock: () => {
      void Promise.resolve(tab1DirectLock.release()).finally(() => {
        tab1YieldedAnnounced = true;
        tab1Handoff.announceYielded();
      });
    },
  });
  const deferTab2B = await bootV2BrowserRuntime({
    config,
    search: '?v2=1',
    wasmUrl: './proxeny-core-wasm.wasm',
    bindings: wasmBindings,
    expectedWasmSha256: expectedSha256,
    store: deferStore2,
    transport: mock3.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: mock3.signedCheckpoint }),
    fetchFn: async () => ({ ok: true, status: 200, redirected: false, type: 'basic', arrayBuffer: async () => wasmArrayBuf() }),
    nowSec: () => 55,
    sessionId: 'defer-sess-2',
    setIntervalFn: () => 1,
    clearIntervalFn: () => {},
    visibilityTarget: createFakeEventTarget({ visibilityState: 'visible' }),
    focusTarget: createFakeEventTarget(),
    unloadTarget: createFakeEventTarget(),
    BroadcastChannelCtor: DeferBC2,
    storageTarget: null,
    lockManager: deferLocks2,
  });
  assert.equal(deferTab2B.getPosture().gate, SessionGate.Parked);
  const inFlightDeferClaim = tab1DeferSess.claimPersona({ epoch: e, slot: 0 });
  await post2Entered;

  // Same-slot double-click while Posting MUST reject WITHOUT clearing ClaimPhase.Posting!
  await assert.rejects(() => tab1DeferSess.claimPersona({ epoch: e, slot: 0 }), /already in progress/);
  assert.equal(tab1DeferSess.getClaimPhase(), ClaimPhase.Posting);
  assert.equal(tab1DeferSess.getPhase(), TabPhase.PostingClaim);

  // Even if deferredTimeoutMs expires (90ms), Tab 2 MUST NOT steal while peer is posting!
  const noStealResult = await deferTab2B.takeOver({ timeoutMs: 50, deferredTimeoutMs: 90 });
  assert.equal(noStealResult.gate, SessionGate.Parked);
  assert.equal(tab1YieldDeferredSeen, true);
  assert.equal(tab1LockStolen, false);

  // Now wait politely with longer deferredTimeoutMs and release Tab 1's POST -> clean handoff!
  const deferTakeoverPromise = deferTab2B.takeOver({ timeoutMs: 80, deferredTimeoutMs: 2000 });
  await new Promise(r => setTimeout(r, 60));
  assert.equal(tab1LockStolen, false);
  releasePost2();
  const deferClaimRes = await inFlightDeferClaim;
  assert.equal(deferClaimRes.claimSeq, 205n);
  const deferTakeoverPosture = await deferTakeoverPromise;
  assert.equal(deferTakeoverPosture.gate, SessionGate.Ready);
  assert.equal(tab1LockStolen, false);
  assert.equal(tab1YieldedAnnounced, true);
  assert.equal(JSON.parse(await deferStore2.readProgress(config.deploymentId)).claimedSlots[`${String(e)}:0`].status, ClaimSlotStatus.Confirmed);
  deferTab2B.dispose();
  tab1DeferSess.dispose();
  tab1Handoff.close();

  // Claim serialized against in-flight sync + Phase 2 re-check (M3):
  const serStore = createMemoryV2Store();
  let syncStartedRes;
  const syncStarted = new Promise(r => { syncStartedRes = r; });
  let releaseSync;
  const syncGate = new Promise(r => { releaseSync = r; });
  let holdSyncNow = false;
  const orderLog = [];
  const serSess = await bootV2Session({
    config,
    store: serStore,
    transport: {
      ...mock3.transport,
      async checkpointHead() {
        if (holdSyncNow) {
          orderLog.push('sync-begin');
          syncStartedRes();
          await syncGate;
          orderLog.push('sync-end');
        }
        return mock3.transport.checkpointHead();
      },
      async claimPersona() {
        orderLog.push('claim-post');
        return { log_seq: '300' };
      },
    },
    claimPersonaImpl: async ({ transport: t, slot }) => {
      orderLog.push('claim-prove');
      await t.claimPersona(e, {}, null, { slot, key: fakePkBytes });
      return { claimSeq: 300n };
    },
    fetchBootstrap: async () => ({ signed_checkpoint: mock3.signedCheckpoint }),
    nowSec: 50,
    sessionId: 'ser-open',
  });
  holdSyncNow = true;
  const inflightSync = serSess.sync(55);
  await syncStarted;
  const queuedClaim = serSess.claimPersona({ epoch: e, slot: 0 });
  await new Promise(r => setTimeout(r, 20));
  // Claim MUST NOT start proving while sync is in flight!
  assert.deepEqual(orderLog, ['sync-begin']);
  releaseSync();
  await inflightSync;
  await queuedClaim;
  assert.deepEqual(orderLog, ['sync-begin', 'sync-end', 'claim-prove', 'claim-post']);
  serSess.dispose();

  // Phase 2 M3 check: progress mutated during Phase 1 proving causes Phase 2 to reject BEFORE transport.claimPersona!
  const m3Store = createMemoryV2Store();
  let m3PostCalled = false;
  const m3Sess = await bootV2Session({
    config,
    store: m3Store,
    transport: {
      ...mock3.transport,
      async claimPersona() { m3PostCalled = true; return { log_seq: '301' }; },
    },
    claimPersonaImpl: async ({ transport: t, slot }) => {
      // Simulate sibling slot 1 being recorded in progress before Phase 2 submits slot 0.
      const prevRaw = await m3Store.readProgress(config.deploymentId);
      const curEp = await m3Store.readOwnerEpoch();
      const updated = {
        ...emptyRolloverProgress(),
        claimedSlots: { [`${String(e)}:1`]: { status: ClaimSlotStatus.Confirmed, sessionId: 'm3-open', personaPkHex: null, nullifier: null } },
      };
      await m3Store.saveProgress(config.deploymentId, prevRaw, JSON.stringify(updated), { expectedOwnerEpoch: curEp });
      await t.claimPersona(e, {}, null, { slot, key: fakePkBytes });
      return { claimSeq: 301n };
    },
    fetchBootstrap: async () => ({ signed_checkpoint: mock3.signedCheckpoint }),
    nowSec: 50,
    sessionId: 'm3-open',
  });
  await assert.rejects(() => m3Sess.claimPersona({ epoch: e, slot: 0 }), /Multi-Handle Separation/);
  assert.equal(m3PostCalled, false);
  m3Sess.dispose();

  // 10. Two-phase joinEpoch sound reconciliation:
  //     - 503 -> Unknown (stays Unknown on absence, preserves Rollover Separation taint, heals to Confirmed on enrollmentMembers match!).
  //     - Definite 400 -> Rejected (preserves Rollover Separation taint, retryable!).
  const join503Store = createMemoryV2Store();
  let joinPostBehavior = '400';
  let syncedEnrollmentMembers = [];
  const join503Sess = await bootV2Session({
    config,
    store: join503Store,
    transport: {
      ...mock3.transport,
      async joinEpoch() {
        const persisted = JSON.parse(await join503Store.readProgress(config.deploymentId));
        assert.equal(persisted.joinStatus, JoinStatus.Posting);
        assert.equal(persisted.joinedEpoch, String(e));
        assert.equal(persisted.joinCommitment, '123456789');
        if (joinPostBehavior === '503') throw new v.V2HttpError(503, 'Join Unavailable', null);
        if (joinPostBehavior === '400') throw new v.V2HttpError(400, 'Invalid Join Proof', null);
        return { queued: true };
      },
    },
    joinEpochImpl: async ({ transport: t, epoch: ep }) => {
      await t.joinEpoch(ep, { join_gate_inputs: { c_e: '123456789' } }, null);
      return { queued: true };
    },
    fetchBootstrap: async () => ({ signed_checkpoint: mock3.signedCheckpoint }),
    nowSec: 50,
    openLeaseTtlSecs: 300,
    sessionId: 'join-503-open',
  });
  const origJoinEpochRec = join503Sess.getState().epochRecord.bind(join503Sess.getState());
  Object.defineProperty(join503Sess.getState(), 'epochRecord', {
    configurable: true,
    value: ep => ({ ...origJoinEpochRec(ep), enrollmentMembers: syncedEnrollmentMembers }),
  });

  // (a) Definite 400 -> Rejected (keeps joinSessionId Rollover Separation taint, retryable!).
  await assert.rejects(() => join503Sess.joinEpoch({ epoch: e }), /Invalid Join Proof/);
  assert.equal(join503Sess.getProgress().joinStatus, JoinStatus.Rejected);
  assert.equal(join503Sess.getProgress().joinSessionId, 'join-503-open');
  await assert.rejects(() => join503Sess.claimPersona({ epoch: e, slot: 0 }), /Rollover Separation/);

  // (b) 503 on retry -> Unknown; stays Unknown on sync when absent; heals to Confirmed when commitment lands!
  joinPostBehavior = '503';
  await assert.rejects(() => join503Sess.joinEpoch({ epoch: e }), /Join Unavailable/);
  assert.equal(join503Sess.getProgress().joinStatus, JoinStatus.Unknown);
  await assert.rejects(() => join503Sess.joinEpoch({ epoch: e }), /pending log reconciliation/);
  await join503Sess.sync(60);
  assert.equal(join503Sess.getProgress().joinStatus, JoinStatus.Unknown);
  syncedEnrollmentMembers = ['123456789'];
  await join503Sess.sync(90);
  assert.equal(join503Sess.getProgress().joinStatus, JoinStatus.Confirmed);
  await assert.rejects(() => join503Sess.joinEpoch({ epoch: e }), /Rollover join already recorded/);

  // Pure reconcileJoinFromState unit check: heals Rejected/Unknown on match, never auto-rejects on absence!
  const recJoinStay = reconcileJoinFromState(
    { ...emptyRolloverProgress(), joinedEpoch: '2', joinSessionId: 's1', joinStatus: JoinStatus.Unknown, joinCommitment: '999' },
    [],
  );
  assert.equal(recJoinStay.changed, false);
  const recJoinHeal = reconcileJoinFromState(
    { ...emptyRolloverProgress(), joinedEpoch: '2', joinSessionId: 's1', joinStatus: JoinStatus.Rejected, joinCommitment: '999' },
    ['999'],
  );
  assert.equal(recJoinHeal.changed, true);
  assert.equal(recJoinHeal.progress.joinStatus, JoinStatus.Confirmed);
  join503Sess.dispose();

  // 11. Real AbortController cancels in-flight WASM fetch cleanly on yield/steal -> parks WITHOUT throwing/alarm!
  const wasmAbortLocks = createMemoryLockManager();
  const wasmAbortStore = createMemoryV2Store();
  const WasmAbortBC = makeFakeBC();
  let wasmFetchEnteredRes;
  const wasmFetchEntered = new Promise(r => { wasmFetchEnteredRes = r; });
  let capturedWasmSignal = null;
  const wasmTab1Promise = bootV2BrowserRuntime({
    config,
    search: '?v2=1',
    wasmUrl: './proxeny-core-wasm.wasm',
    bindings: wasmBindings,
    expectedWasmSha256: expectedSha256,
    allowReinit: true,
    store: wasmAbortStore,
    transport: mock3.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: mock3.signedCheckpoint }),
    fetchFn: (_url, init = {}) => new Promise((_resolve, reject) => {
      capturedWasmSignal = init.signal;
      wasmFetchEnteredRes();
      init.signal.addEventListener('abort', () => {
        const err = new Error('aborted');
        err.name = 'AbortError';
        reject(err);
      }, { once: true });
    }),
    nowSec: () => 50,
    sessionId: 'wasm-abort-1',
    setIntervalFn: () => 1,
    clearIntervalFn: () => {},
    visibilityTarget: createFakeEventTarget({ visibilityState: 'visible' }),
    focusTarget: createFakeEventTarget(),
    unloadTarget: createFakeEventTarget(),
    BroadcastChannelCtor: WasmAbortBC,
    storageTarget: null,
    lockManager: wasmAbortLocks,
  });
  await wasmFetchEntered;
  assert.equal(capturedWasmSignal.aborted, false);
  const wasmTab2 = await bootV2BrowserRuntime({
    config,
    search: '?v2=1',
    wasmUrl: './proxeny-core-wasm.wasm',
    bindings: wasmBindings,
    expectedWasmSha256: expectedSha256,
    store: wasmAbortStore,
    transport: mock3.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: mock3.signedCheckpoint }),
    fetchFn: async () => ({ ok: true, status: 200, redirected: false, type: 'basic', arrayBuffer: async () => wasmArrayBuf() }),
    nowSec: () => 55,
    sessionId: 'wasm-abort-2',
    setIntervalFn: () => 1,
    clearIntervalFn: () => {},
    visibilityTarget: createFakeEventTarget({ visibilityState: 'visible' }),
    focusTarget: createFakeEventTarget(),
    unloadTarget: createFakeEventTarget(),
    BroadcastChannelCtor: WasmAbortBC,
    storageTarget: null,
    lockManager: wasmAbortLocks,
  });
  const wasmTab2Posture = await wasmTab2.takeOver({ timeoutMs: 200 });
  assert.equal(wasmTab2Posture.gate, SessionGate.Ready);
  // Real AbortController MUST have aborted Tab 1's in-flight WASM fetch, and Tab 1 MUST resolve Parked (no false alarm)!
  assert.equal(capturedWasmSignal.aborted, true);
  const wasmTab1 = await wasmTab1Promise;
  assert.equal(wasmTab1.getPosture().gate, SessionGate.Parked);
  wasmTab2.dispose();
  wasmTab1.dispose();

  // 12. External compromise alarm arriving during takeover MUST NOT be hidden by Parked / "Use here"!
  const alarmTakeoverLocks = createMemoryLockManager();
  const alarmTakeoverStore = createMemoryV2Store();
  const AlarmTakeoverBC = makeFakeBC();
  let holdLock = await tryAcquireOriginWriterLock({ lockManager: alarmTakeoverLocks });
  let badWasmEnteredRes;
  const badWasmEntered = new Promise(r => { badWasmEnteredRes = r; });
  let releaseBadWasm;
  const badWasmGate = new Promise(r => { releaseBadWasm = r; });
  const alarmTakeoverPostures = [];
  const alarmTab = await bootV2BrowserRuntime({
    config,
    search: '?v2=1',
    wasmUrl: './proxeny-core-wasm.wasm',
    bindings: wasmBindings,
    expectedWasmSha256: '0'.repeat(64),
    allowReinit: true,
    store: alarmTakeoverStore,
    transport: mock3.transport,
    fetchBootstrap: async () => ({ signed_checkpoint: mock3.signedCheckpoint }),
    fetchFn: async () => {
      badWasmEnteredRes();
      await badWasmGate;
      return { ok: true, status: 200, redirected: false, type: 'basic', arrayBuffer: async () => wasmArrayBuf() };
    },
    nowSec: () => 50,
    sessionId: 'alarm-during-takeover',
    setIntervalFn: () => 1,
    clearIntervalFn: () => {},
    visibilityTarget: createFakeEventTarget({ visibilityState: 'visible' }),
    focusTarget: createFakeEventTarget(),
    unloadTarget: createFakeEventTarget(),
    BroadcastChannelCtor: AlarmTakeoverBC,
    storageTarget: null,
    lockManager: alarmTakeoverLocks,
    onPosture: p => alarmTakeoverPostures.push(p),
  });
  assert.equal(alarmTab.getPosture().gate, SessionGate.Parked);
  await holdLock.release();
  const takeoverDuringAlarm = alarmTab.takeOver({ timeoutMs: 200 });
  await badWasmEntered;
  // Peer broadcasts compromise alarm mid-takeover!
  const peerAlarmBus = createCrossTabAlarmBus({ BroadcastChannelCtor: AlarmTakeoverBC, storageTarget: null, windowTarget: null });
  peerAlarmBus.broadcastAlarm({ kind: v.AuditAlarmKind.ConsistencyProofFailed, message: 'Peer fork during takeover' });
  peerAlarmBus.close();
  releaseBadWasm();
  const afterTakeoverAlarm = await takeoverDuringAlarm;
  assert.equal(afterTakeoverAlarm.gate, SessionGate.HaltedCompromise);
  assert.equal(alarmTab.getPosture().gate, SessionGate.HaltedCompromise);
  assert.equal(formatV2PostureStatus(alarmTab.getPosture()).showTakeOver, false);
  alarmTab.dispose();

  // 13. ExternalAlarmObserved overrides non-compromise halts (HaltedStorage -> HaltedCompromise).
  const haltedStorageOverridden = reduceSession(rHaltedStorage, {
    type: SessionEventKind.ExternalAlarmObserved,
    alarmRecord: { kind: v.AuditAlarmKind.ConsistencyProofFailed, message: 'peer fork while storage halted' },
  });
  assert.equal(haltedStorageOverridden.state.phase, TabPhase.HaltedCompromise);
  assert.equal(haltedStorageOverridden.state.posture.gate, SessionGate.HaltedCompromise);

  // 14. Item 2: Typed Coordinator outcome classification (Landed / NotLanded / Ambiguous) — M11!
  assert.equal(
    classifyClaimPostOutcome(new v.V2HttpError(400, 'Repeated claim nullifier', { error: 'Repeated claim nullifier', code: 'claim_nullifier_spent' })),
    SubmitOutcome.Landed,
  );
  assert.equal(
    classifyClaimPostOutcome(new v.V2HttpError(400, 'Repeated claim link tag', { error: 'Repeated claim link tag', code: 'claim_link_tag_replayed' })),
    SubmitOutcome.Ambiguous,
  );
  assert.equal(
    classifyClaimPostOutcome(new v.V2HttpError(409, 'Work token already consumed', { error: 'Work token already consumed', code: 'work_token_consumed' })),
    SubmitOutcome.NotLanded,
  );
  assert.equal(
    classifyClaimPostOutcome(new v.V2HttpError(409, 'Database constraint conflict', { error: 'Database constraint conflict', code: 'constraint_conflict' })),
    SubmitOutcome.NotLanded,
  );
  assert.equal(
    classifyClaimPostOutcome(new v.V2HttpError(409, 'Other conflict', { error: 'Other conflict' })),
    SubmitOutcome.Ambiguous,
  );
  assert.equal(
    classifyClaimPostOutcome(new v.V2HttpError(408, 'Request Timeout', null)),
    SubmitOutcome.Ambiguous,
  );
  assert.equal(
    classifyClaimPostOutcome(new v.V2HttpError(503, 'Service Unavailable', null)),
    SubmitOutcome.Ambiguous,
  );
  assert.equal(classifyClaimPostOutcome(new TypeError('Failed to fetch')), SubmitOutcome.Ambiguous);
  assert.equal(
    classifyJoinPostOutcome(new v.V2HttpError(409, 'Work token already consumed', { error: 'Work token already consumed', code: 'work_token_consumed' })),
    SubmitOutcome.NotLanded,
  );
  assert.equal(
    classifyJoinPostOutcome(new v.V2HttpError(409, 'Database constraint conflict', { error: 'Database constraint conflict', code: 'constraint_conflict' })),
    SubmitOutcome.Ambiguous,
  );

  // 15. Item 1: Bounded deterministic same-key retry + RolloverStep.RetryPendingClaim + PendingClaimRetry banner
  //     + typed 409 work_token_consumed (NotLanded -> Rejected) + 400 claim_nullifier_spent (Landed -> halt retries as Unknown)!
  const retryClaimStore = createMemoryV2Store();
  let retryPostOutcome = 'network';
  let retrySyncClaims = new Map();
  const detEntropy = v.wireHex(inputs.entropy);
  const detSeed0 = v.derivePersonaSeed(detEntropy, config.deploymentId, e, 0);
  const detPk0 = ed25519.getPublicKey(detSeed0);
  const detPk0Hex = hex(detPk0);
  const retrySess = await bootV2Session({
    config,
    store: retryClaimStore,
    transport: {
      ...mock3.transport,
      async claimPersona() {
        if (retryPostOutcome === 'network') throw new TypeError('Failed to fetch');
        if (retryPostOutcome === '409-pow') {
          throw new v.V2HttpError(409, 'Work token already consumed', { error: 'Work token already consumed', code: 'work_token_consumed' });
        }
        if (retryPostOutcome === '400-spent') {
          throw new v.V2HttpError(400, 'Repeated claim nullifier', { error: 'Repeated claim nullifier', code: 'claim_nullifier_spent' });
        }
        return { log_seq: '404' };
      },
    },
    claimPersonaImpl: async ({ transport: t, slot, entropy: ent, personaSeed }) => {
      const seed = personaSeed ?? v.derivePersonaSeed(ent, config.deploymentId, e, slot);
      const pk = ed25519.getPublicKey(seed);
      await t.claimPersona(e, { claim_gate_inputs: { nullifier: '555', link_tag_l: '666' } }, null, { slot, key: pk });
      return { claimSeq: 404n, personaSeed: seed, personaPk: pk };
    },
    fetchBootstrap: async () => ({ signed_checkpoint: mock3.signedCheckpoint }),
    nowSec: 50,
    openLeaseTtlSecs: 300,
    sessionId: 'retry-pending-open',
  });
  Object.defineProperty(retrySess.getState(), 'claims', { configurable: true, get: () => retrySyncClaims });

  // (a) 409 work_token_consumed -> NotLanded -> Rejected (immediately retryable, does NOT wedge!).
  retryPostOutcome = '409-pow';
  await assert.rejects(() => retrySess.claimPersona({ epoch: e, slot: 0, entropy: detEntropy }), /Work token already consumed/);
  assert.equal(retrySess.getProgress().claimedSlots[`${String(e)}:0`].status, ClaimSlotStatus.Rejected);

  // (b) Network TypeError -> Ambiguous -> Unknown; planRolloverStep returns RetryPendingClaim (NOT AwaitEnrollmentSeal!)
  //     AND posture shows UiBannerKind.PendingClaimRetry warning banner!
  retryPostOutcome = 'network';
  await assert.rejects(() => retrySess.claimPersona({ epoch: e, slot: 0, entropy: detEntropy }), /Failed to fetch/);
  assert.equal(retrySess.getProgress().claimedSlots[`${String(e)}:0`].status, ClaimSlotStatus.Unknown);
  assert.equal(retrySess.getProgress().claimedSlots[`${String(e)}:0`].retryCount, 0);
  assert.equal(
    retrySess.getPosture().banners.some(b => b.kind === UiBannerKind.PendingClaimRetry),
    true,
    'Pending Unknown claim MUST surface PendingClaimRetry banner',
  );
  const retryPlan = retrySess.planRollover({
    targetEpoch: e,
    admissionStatus: AdmissionStatus.Admitted,
    enrollmentStatus: EnrollmentStatus.Sealed,
    boardKeyStatus: BoardKeyStatus.Missing,
    slot: 0,
    currentNowSec: 55,
  });
  assert.equal(retryPlan.step, RolloverStep.RetryPendingClaim);
  assert.equal(retryPlan.retriesRemaining, MAX_PENDING_CLAIM_RETRIES);

  // Retrying with a DIFFERENT persona key MUST be rejected (zero risk of linking two keys to one nullifier!).
  await assert.rejects(
    () => retrySess.claimPersona({ epoch: e, slot: 0, personaSeed: fill(32, 0x99) }),
    /pending log reconciliation/,
  );

  // Retrying with the EXACT SAME deterministic entropy SUCCEEDS in reaching transport and increments retryCount!
  retryPostOutcome = '400-spent';
  await assert.rejects(() => retrySess.claimPersona({ epoch: e, slot: 0, entropy: detEntropy }), /Repeated claim nullifier/);
  // 400 claim_nullifier_spent (Landed) MUST NOT mark Rejected; sets Unknown with retryCount = MAX_PENDING_CLAIM_RETRIES!
  assert.equal(retrySess.getProgress().claimedSlots[`${String(e)}:0`].status, ClaimSlotStatus.Unknown);
  assert.equal(retrySess.getProgress().claimedSlots[`${String(e)}:0`].retryCount, MAX_PENDING_CLAIM_RETRIES);
  await assert.rejects(
    () => retrySess.claimPersona({ epoch: e, slot: 0, entropy: detEntropy }),
    /reached pending retry limit/,
  );

  // Syncing with matching claim in verified state.claims heals to Confirmed and clears PendingClaimRetry banner!
  retrySyncClaims = new Map([[404n, { epoch: e, slot: 0, pk: detPk0Hex }]]);
  await retrySess.sync(60);
  assert.equal(retrySess.getProgress().claimedSlots[`${String(e)}:0`].status, ClaimSlotStatus.Confirmed);
  assert.equal(retrySess.getPosture().banners.some(b => b.kind === UiBannerKind.PendingClaimRetry), false);
  retrySess.dispose();

  // 16. Item 4 (M1): post-proof requireReadyNotHalted inside guardedTransport.claimPersona rejects if an
  //     origin alarm was persisted during Phase 1 proving BEFORE sending transport.claimPersona!
  const m1Store = createMemoryV2Store();
  let m1PostCalled = false;
  const m1Sess = await bootV2Session({
    config,
    store: m1Store,
    transport: {
      ...mock3.transport,
      async claimPersona() { m1PostCalled = true; return { log_seq: '500' }; },
    },
    claimPersonaImpl: async ({ transport: t, slot }) => {
      // Persist an external compromise alarm mid-proof (between Phase 1 start and Phase 2 POST).
      const ep = await m1Store.readOwnerEpoch();
      await m1Store.saveAlarm(
        ORIGIN_ALARM_KEY,
        null,
        JSON.stringify({ kind: v.AuditAlarmKind.ConsistencyProofFailed, message: 'Mid-proof peer fork' }),
        { expectedOwnerEpoch: ep },
      );
      await t.claimPersona(e, {}, null, { slot, key: fakePkBytes });
      return { claimSeq: 500n };
    },
    fetchBootstrap: async () => ({ signed_checkpoint: mock3.signedCheckpoint }),
    nowSec: 50,
    sessionId: 'm1-post-proof-alarm',
  });
  await assert.rejects(() => m1Sess.claimPersona({ epoch: e, slot: 0 }), /Session not ready \(halted_compromise\)/);
  assert.equal(m1PostCalled, false);
  m1Sess.dispose();

  // 17. Item 4 (RT-BOOT-NOTENURE & RT-COORD-NOTENURE):
  //     Exercise REAL production `timedFetchBootstrap` AND `createDirectTransport` inside `bootV2BrowserRuntime`
  //     (no injected `transport` or `fetchBootstrap`!) and verify tenure abort cancels BOTH production fetches!
  for (const hangTarget of ['bootstrap_json', 'coord_bootstrap']) {
    const prodLocks = createMemoryLockManager();
    const prodStore = createMemoryV2Store();
    const ProdBC = makeFakeBC();
    let targetEnteredRes;
    const targetEntered = new Promise(r => { targetEnteredRes = r; });
    let capturedProdSignal = null;
    const prodBootData = await mock3.transport.bootstrap();

    const prodTab1Promise = bootV2BrowserRuntime({
      config,
      search: '?v2=1',
      wasmUrl: './proxeny-core-wasm.wasm',
      bindings: wasmBindings,
      expectedWasmSha256: expectedSha256,
      store: prodStore,
      // Intentionally omit `transport` AND `fetchBootstrap` so production `createDirectTransport` & `timedFetchBootstrap` run!
      fetchFn: (url, init = {}) => {
        const u = String(url);
        if (u.endsWith('.wasm')) {
          return Promise.resolve({ ok: true, status: 200, redirected: false, type: 'basic', arrayBuffer: async () => wasmArrayBuf() });
        }
        const isBootJson = u.includes('bootstrap.json');
        const isCoordBoot = u.includes('/v2/bootstrap');
        if ((hangTarget === 'bootstrap_json' && isBootJson) || (hangTarget === 'coord_bootstrap' && isCoordBoot)) {
          capturedProdSignal = init.signal;
          targetEnteredRes();
          return new Promise((_resolve, reject) => {
            init.signal.addEventListener('abort', () => {
              const err = new Error('aborted');
              err.name = 'AbortError';
              reject(err);
            }, { once: true });
          });
        }
        if (isBootJson) {
          return Promise.resolve({ ok: true, status: 200, json: async () => ({ signed_checkpoint: mock3.signedCheckpoint }) });
        }
        if (isCoordBoot) {
          return Promise.resolve({ ok: true, status: 200, json: async () => prodBootData });
        }
        return Promise.reject(new TypeError(`Unexpected URL in prod abort test: ${u}`));
      },
      nowSec: () => 50,
      sessionId: `prod-abort-1-${hangTarget}`,
      setIntervalFn: () => 1,
      clearIntervalFn: () => {},
      visibilityTarget: createFakeEventTarget({ visibilityState: 'visible' }),
      focusTarget: createFakeEventTarget(),
      unloadTarget: createFakeEventTarget(),
      BroadcastChannelCtor: ProdBC,
      storageTarget: null,
      lockManager: prodLocks,
    });
    await targetEntered;
    assert.ok(capturedProdSignal, `${hangTarget}: expected AbortSignal on production fetch`);
    assert.equal(capturedProdSignal.aborted, false);

    const prodTab2 = await bootV2BrowserRuntime({
      config,
      search: '?v2=1',
      wasmUrl: './proxeny-core-wasm.wasm',
      bindings: wasmBindings,
      expectedWasmSha256: expectedSha256,
      store: prodStore,
      transport: mock3.transport,
      fetchBootstrap: async () => ({ signed_checkpoint: mock3.signedCheckpoint }),
      fetchFn: async () => ({ ok: true, status: 200, redirected: false, type: 'basic', arrayBuffer: async () => wasmArrayBuf() }),
      nowSec: () => 55,
      sessionId: `prod-abort-2-${hangTarget}`,
      setIntervalFn: () => 1,
      clearIntervalFn: () => {},
      visibilityTarget: createFakeEventTarget({ visibilityState: 'visible' }),
      focusTarget: createFakeEventTarget(),
      unloadTarget: createFakeEventTarget(),
      BroadcastChannelCtor: ProdBC,
      storageTarget: null,
      lockManager: prodLocks,
    });
    const prodTab2Posture = await prodTab2.takeOver({ timeoutMs: 200 });
    assert.equal(prodTab2Posture.gate, SessionGate.Ready);
    assert.equal(capturedProdSignal.aborted, true, `${hangTarget}: production fetch MUST abort on yield/steal`);
    const prodTab1 = await prodTab1Promise;
    assert.equal(prodTab1.getPosture().gate, SessionGate.Parked);
    prodTab2.dispose();
    prodTab1.dispose();
  }
});

test('StaleOpenEpochDeadline is a recoverable liveness halt and witnessed k>=1 first boot skips bootstrap.json', async () => {
  // 1. StaleOpenEpochDeadline halts the live session WITHOUT persisting ORIGIN_ALARM_KEY,
  //    so reloading once a fresh epoch opens recovers cleanly!
  const k0Config = makeV2Config();
  const s0 = v.V2ClientState.fromGenesis(k0Config.genesis);
  const pItem = policy(s0);
  const s1 = apply(s0, pItem);
  const oItem = open(s1);
  const mockStale = makeMockTransport({ logEntries: [pItem, oItem], stateGenesis: k0Config.genesis });
  const store = createMemoryV2Store();

  // Boot past the open epoch deadline (nowSec = 101 > deadline 100): halts with StaleLog, does NOT persist alarm!
  const staleSession = await bootV2Session({
    config: k0Config,
    store,
    transport: mockStale.transport,
    nowSec: 101,
    sessionId: 'stale-boot-1',
    fetchBootstrap: async () => ({ signed_checkpoint: mockStale.signedCheckpoint }),
  });
  assert.equal(staleSession.getPosture().gate, SessionGate.HaltedCompromise);
  assert.equal(staleSession.getPosture().banners.some(b => b.kind === UiBannerKind.StaleLog), true);
  assert.equal(await store.readAlarm(ORIGIN_ALARM_KEY), null, 'StaleOpenEpochDeadline MUST NOT permanently brick storage');
  staleSession.dispose();

  // Reloading when clock/epoch is healthy (nowSec = 50 <= deadline 100) recovers cleanly!
  const recovered = await bootV2Session({
    config: k0Config,
    store,
    transport: mockStale.transport,
    nowSec: 50,
    sessionId: 'stale-boot-2',
    fetchBootstrap: async () => ({ signed_checkpoint: mockStale.signedCheckpoint }),
  });
  assert.equal(recovered.getPosture().gate, SessionGate.Ready);
  recovered.dispose();

  // Legacy upgrade recovery: even if an older build ALREADY persisted StaleOpenEpochDeadline in IndexedDB,
  // inspectPersistedV2Origin MUST NOT permanently brick the origin, and bootV2Session clears it & recovers!
  const legacyStore = createMemoryV2Store();
  const legacyEp = (await legacyStore.advanceOwnerEpoch()).ownerEpoch;
  await legacyStore.saveAlarm(
    ORIGIN_ALARM_KEY,
    null,
    JSON.stringify({ kind: v.AuditAlarmKind.StaleOpenEpochDeadline, message: 'legacy stale deadline', detectedAt: 101 }),
    { expectedOwnerEpoch: legacyEp },
  );
  const inspectedLegacy = await inspectPersistedV2Origin(legacyStore);
  assert.equal(inspectedLegacy.persistedAlarm, null, 'Legacy persisted StaleOpenEpochDeadline must not brick browser boot');
  assert.equal(inspectedLegacy.isV2Sticky, true);
  const upgradedRecovery = await bootV2Session({
    config: k0Config,
    store: legacyStore,
    transport: mockStale.transport,
    nowSec: 50,
    sessionId: 'stale-legacy-recovery',
    fetchBootstrap: async () => ({ signed_checkpoint: mockStale.signedCheckpoint }),
  });
  assert.equal(upgradedRecovery.getPosture().gate, SessionGate.Ready);
  assert.equal(await legacyStore.readAlarm(ORIGIN_ALARM_KEY), null, 'Legacy StaleOpenEpochDeadline alarm should be cleared on boot');
  upgradedRecovery.dispose();

  // 2. Witnessed mode (k >= 1) first boot MUST NOT require fetching static bootstrap.json!
  const witness = { name: 'witness', seed: fill(32, 6) };
  const witnessPubHex = hex(ed25519.getPublicKey(witness.seed));
  const wConfig = makeV2Config({
    k: 1,
    trustMode: v.WitnessTrustMode.Witnessed,
    witnesses: [{ name: witness.name, pub_key: witnessPubHex }],
  });
  const wState0 = v.V2ClientState.fromGenesis(wConfig.genesis);
  const wNote0 = checkpoint(wState0, { witnesses: [witness] });
  let bootstrapFetches = 0;
  const wSession = await bootV2Session({
    config: wConfig,
    store: createMemoryV2Store(),
    transport: {
      bootstrap: async () => ({ genesis: wConfig.genesis, signed_checkpoint: wNote0, governance: [], active_gateway: null }),
      checkpoint: async () => wNote0,
      checkpointHead: async () => ({ raw: wNote0, controlSeq: 0n }),
    },
    nowSec: 50,
    sessionId: 'witnessed-first-boot',
    fetchBootstrap: async () => {
      bootstrapFetches += 1;
      throw new Error('Witnessed first boot must not depend on static bootstrap.json');
    },
  });
  assert.equal(wSession.getPosture().gate, SessionGate.Ready);
  assert.equal(bootstrapFetches, 0, 'Witnessed first boot should skip static bootstrap.json fetch');

  // 3. readAllContent signals truncation when total_pages exceeds maxPages.
  const { packPaddedJsonPage } = await import('../../sdk/v2/wire.mjs');
  const truncEvents = [];
  const paddedPage = pageIdx => packPaddedJsonPage(pageIdx, 3, [{ object_id: String(pageIdx).padStart(64, '0') }]);
  const truncSession = await bootV2Session({
    config: wConfig,
    store: createMemoryV2Store(),
    transport: {
      bootstrap: async () => ({ genesis: wConfig.genesis, signed_checkpoint: wNote0, governance: [], active_gateway: null }),
      checkpoint: async () => wNote0,
      checkpointHead: async () => ({ raw: wNote0, controlSeq: 0n }),
      readContent: async (_ep, _kind, page) => paddedPage(page),
    },
    nowSec: 50,
    sessionId: 'trunc-test',
  });
  const truncItems = await truncSession.readAllContent({
    epoch: 1n,
    kind: 'board',
    credential: { kind: 'read-token', token: new Uint8Array(32) },
    maxPages: 2,
    onTruncated: info => truncEvents.push(info),
  });
  assert.equal(truncItems.length, 2);
  assert.equal(truncItems.truncated, true);
  assert.equal(truncItems.totalPages, 3);
  assert.deepEqual(truncEvents, [{ epoch: 1n, kind: 'board', loadedPages: 2, totalPages: 3 }]);
  truncSession.dispose();
  wSession.dispose();
});
