import assert from 'node:assert/strict';
import test from 'node:test';
import * as v from '../../sdk/v2/index.mjs';
import { d, fill, genesis as fixtureGenesis } from './fixtures.mjs';

function makeV2Config(overrides = {}) {
  const g = structuredClone(fixtureGenesis);
  return {
    protocolVersion: 2,
    deploymentId: d,
    communityName: 'Test V2 Community',
    coordinatorUrl: 'https://coord.example',
    bootstrapUrl: './bootstrap.json',
    genesis: g,
    anchor: {
      origin: g.origin,
      coord_checkpoint_pk: g.coord_checkpoint_pk,
      witnesses: g.witnesses.witnesses,
      threshold_k: g.witnesses.threshold_k,
      trust_mode: v.WitnessTrustMode.UnwitnessedStatic,
      relation: v.AnchorGenesisRelation.Initial,
    },
    categories: ['General', 'Governance'],
    unlockMethods: ['password'],
    onboarding_mode: v.V2OnboardingMode.InviteAndQr,
    links: 'plain',
    ...overrides,
  };
}

test('parseV2CommunityConfig accepts valid witnessed and explicit unwitnessed configs and brands frozen output', () => {
  const gWithWitness = {
    ...structuredClone(fixtureGenesis),
    witnesses: {
      threshold_k: '1',
      witnesses: [{ name: 'w1.example', pub_key: fixtureGenesis.coord_checkpoint_pk }],
    },
  };
  const witnessed = v.parseV2CommunityConfig(makeV2Config({
    genesis: gWithWitness,
    transport: v.V2TransportMode.Direct,
    front_door_copy: 'Welcome to the community',
    motd: 'Scheduled maintenance tonight',
    anchor: {
      origin: gWithWitness.origin,
      coord_checkpoint_pk: gWithWitness.coord_checkpoint_pk,
      witnesses: gWithWitness.witnesses.witnesses,
      threshold_k: '1',
      trust_mode: v.WitnessTrustMode.Witnessed,
      relation: v.AnchorGenesisRelation.Initial,
    },
  }));
  assert.equal(v.isParsedV2Config(witnessed), true);
  assert.equal(v.isParsedV2Config(structuredClone(witnessed)), false);
  assert.equal(Object.isFrozen(witnessed), true);
  assert.equal(Object.isFrozen(witnessed.anchor), true);
  assert.equal(Object.isFrozen(witnessed.artifactManifest.join_gate), true);

  const trust = v.toClientTrustAnchor(witnessed);
  assert.equal(trust.thresholdK, 1);
  assert.equal(witnessed.onboarding_mode, v.V2OnboardingMode.InviteAndQr);
  assert.equal(witnessed.front_door_copy, 'Welcome to the community');
  assert.equal(witnessed.artifactManifest.join_gate.wasmPath,
    v.contentAddressedArtifactPath('join_gate', v.ArtifactKind.Wasm, v.DEFAULT_ARTIFACT_MANIFEST.join_gate.wasm));
  assert.throws(() => v.toClientTrustAnchor(structuredClone(witnessed)), /Expected parsed v2 config/);

  const unwitnessed = v.parseV2CommunityConfig(makeV2Config());
  assert.equal(v.toClientTrustAnchor(unwitnessed).thresholdK, 0);
  assert.equal(unwitnessed.anchor.trustMode, v.WitnessTrustMode.UnwitnessedStatic);

  const migrated = v.parseV2CommunityConfig(makeV2Config({
    anchor: {
      origin: 'migrated-log-v2',
      coord_checkpoint_pk: gWithWitness.coord_checkpoint_pk,
      witnesses: [],
      threshold_k: '0',
      trust_mode: v.WitnessTrustMode.UnwitnessedStatic,
      relation: v.AnchorGenesisRelation.Migrated,
    },
  }));
  assert.equal(migrated.anchor.relation, v.AnchorGenesisRelation.Migrated);
});

test('parseV2CommunityConfig enforces every trust, schema, key, URL, and pinned-manifest guard', () => {
  // Trust mode & threshold invariants
  assert.throws(
    () => v.parseV2CommunityConfig(makeV2Config({
      anchor: {
        origin: fixtureGenesis.origin,
        coord_checkpoint_pk: fixtureGenesis.coord_checkpoint_pk,
        witnesses: [],
        threshold_k: '0',
        trust_mode: v.WitnessTrustMode.Witnessed,
      },
    })),
    /threshold_k = 0 requires explicit trust_mode = "unwitnessed_static"/,
  );

  assert.throws(
    () => v.parseV2CommunityConfig(makeV2Config({
      anchor: {
        origin: fixtureGenesis.origin,
        coord_checkpoint_pk: fixtureGenesis.coord_checkpoint_pk,
        witnesses: [{ name: 'w1.example', pub_key: fixtureGenesis.coord_checkpoint_pk }],
        threshold_k: '1',
        trust_mode: v.WitnessTrustMode.UnwitnessedStatic,
      },
    })),
    /Witnessed threshold_k >= 1 requires trust_mode = "witnessed"/,
  );

  assert.throws(
    () => v.parseV2CommunityConfig(makeV2Config({
      anchor: {
        origin: fixtureGenesis.origin,
        coord_checkpoint_pk: fixtureGenesis.coord_checkpoint_pk,
        witnesses: [{ name: 'w1.example', pub_key: fixtureGenesis.coord_checkpoint_pk }],
        threshold_k: '2',
        trust_mode: v.WitnessTrustMode.Witnessed,
      },
    })),
    /Invalid anchor witness threshold/,
  );

  // Witness key & uniqueness guards
  const otherPub = v.toClientTrustAnchor(v.parseV2CommunityConfig(makeV2Config({
    genesis: {
      ...structuredClone(fixtureGenesis),
      witnesses: { threshold_k: '0', witnesses: [] },
    },
  }))).coordPk;
  assert.throws(
    () => v.parseV2CommunityConfig(makeV2Config({
      anchor: {
        origin: fixtureGenesis.origin,
        coord_checkpoint_pk: fixtureGenesis.coord_checkpoint_pk,
        witnesses: [
          { name: 'w1.example', pub_key: fixtureGenesis.coord_checkpoint_pk },
          { name: 'w1.example', pub_key: '00'.repeat(32) },
        ],
        threshold_k: '1',
        trust_mode: v.WitnessTrustMode.Witnessed,
      },
    })),
    /Invalid anchor witness public key|Duplicate anchor witness/,
  );
  assert.throws(
    () => v.parseV2CommunityConfig(makeV2Config({
      anchor: {
        origin: fixtureGenesis.origin,
        coord_checkpoint_pk: fixtureGenesis.coord_checkpoint_pk,
        witnesses: [
          { name: 'w1.example', pub_key: fixtureGenesis.coord_checkpoint_pk },
          { name: 'w2.example', pub_key: fixtureGenesis.coord_checkpoint_pk },
        ],
        threshold_k: '1',
        trust_mode: v.WitnessTrustMode.Witnessed,
      },
    })),
    /Duplicate anchor witness/,
  );
  assert.throws(
    () => v.parseV2CommunityConfig(makeV2Config({
      anchor: {
        origin: fixtureGenesis.origin,
        coord_checkpoint_pk: fixtureGenesis.coord_checkpoint_pk,
        witnesses: [{ name: 'bad-key', pub_key: '00'.repeat(32) }],
        threshold_k: '1',
        trust_mode: v.WitnessTrustMode.Witnessed,
      },
    })),
    /Invalid anchor witness public key/,
  );
  assert.throws(
    () => v.parseV2CommunityConfig(makeV2Config({
      anchor: {
        origin: fixtureGenesis.origin,
        coord_checkpoint_pk: '00'.repeat(32),
        witnesses: [],
        threshold_k: '0',
        trust_mode: v.WitnessTrustMode.UnwitnessedStatic,
      },
    })),
    /Invalid anchor coordinator checkpoint key/,
  );
  assert.ok(otherPub.length === 32);

  // Relation vs genesis identity guards
  assert.throws(
    () => v.parseV2CommunityConfig(makeV2Config({
      anchor: {
        origin: 'other-origin',
        coord_checkpoint_pk: fixtureGenesis.coord_checkpoint_pk,
        witnesses: [],
        threshold_k: '0',
        trust_mode: v.WitnessTrustMode.UnwitnessedStatic,
        relation: v.AnchorGenesisRelation.Initial,
      },
    })),
    /Anchor differs from genesis without explicit relation = "migrated"/,
  );
  assert.throws(
    () => v.parseV2CommunityConfig(makeV2Config({
      anchor: {
        origin: fixtureGenesis.origin,
        coord_checkpoint_pk: fixtureGenesis.coord_checkpoint_pk,
        witnesses: [],
        threshold_k: '0',
        trust_mode: v.WitnessTrustMode.UnwitnessedStatic,
        relation: v.AnchorGenesisRelation.Migrated,
      },
    })),
    /Migrated anchor must differ from genesis checkpoint identity/,
  );

  // URL & normalization guards
  assert.throws(
    () => v.parseV2CommunityConfig(makeV2Config({ coordinatorUrl: 'http://remote.example' })),
    /must use https or loopback http/,
  );
  assert.throws(
    () => v.parseV2CommunityConfig(makeV2Config({ coordinatorUrl: 'https://user:pass@coord.example' })),
    /credentials, query, or fragment/,
  );
  assert.throws(
    () => v.parseV2CommunityConfig(makeV2Config({ coordinatorUrl: 'https://coord.example/?q=1' })),
    /credentials, query, or fragment/,
  );
  assert.throws(
    () => v.parseV2CommunityConfig(makeV2Config({ coordinatorUrl: 'https://coord.example/#frag' })),
    /credentials, query, or fragment/,
  );
  assert.throws(
    () => v.parseV2CommunityConfig(makeV2Config({ bootstrapUrl: '../secret.json' })),
    /Invalid bootstrapUrl/,
  );
  assert.throws(
    () => v.parseV2CommunityConfig(makeV2Config({ bootstrapUrl: './../secret.json' })),
    /Unsafe relative bootstrapUrl/,
  );
  assert.throws(
    () => v.parseV2CommunityConfig(makeV2Config({ bootstrapUrl: './other-bootstrap.json' })),
    /Unsafe relative bootstrapUrl/,
  );
  for (const [coordinatorUrl, bootstrapUrl] of [
    ['https://coord.example', 'https://coord.example/v2/bootstrap'],
    ['https://coord.example', 'https://coord.example./bootstrap.json'],
    ['https://coord.example', 'https://www.coord.example/bootstrap.json'],
    ['http://127.0.0.1:8787', 'http://localhost:8787/bootstrap.json'],
    ['http://127.0.0.1:8787', 'http://[::ffff:127.0.0.1]:8787/bootstrap.json'],
    ['https://198.51.100.10', 'https://[::ffff:198.51.100.10]/bootstrap.json'],
  ]) {
    assert.throws(
      () => v.parseV2CommunityConfig(makeV2Config({ coordinatorUrl, bootstrapUrl })),
      /bootstrapUrl must not share origin with coordinatorUrl/,
    );
  }
  // Relative ./bootstrap.json MUST also be checked against pageOrigin when provided!
  assert.throws(
    () => v.parseV2CommunityConfig(
      makeV2Config({ coordinatorUrl: 'https://coord.example', bootstrapUrl: './bootstrap.json' }),
      { pageOrigin: 'https://coord.example' },
    ),
    /bootstrapUrl must not share origin with coordinatorUrl/,
  );
  assert.doesNotThrow(
    () => v.parseV2CommunityConfig(
      makeV2Config({ coordinatorUrl: 'https://coord.example', bootstrapUrl: './bootstrap.json' }),
      { pageOrigin: 'https://app.example' },
    ),
  );
  assert.equal(
    v.parseV2CommunityConfig(makeV2Config({
      coordinatorUrl: 'http://127.0.0.1:8787',
      bootstrapUrl: 'http://localhost:4173/bootstrap.json',
    })).bootstrapUrl,
    'http://localhost:4173/bootstrap.json',
  );
  assert.equal(
    v.parseV2CommunityConfig(makeV2Config({
      coordinatorUrl: 'https://coord.example',
      bootstrapUrl: 'https://mirror.example/bootstrap.json',
    })).bootstrapUrl,
    'https://mirror.example/bootstrap.json',
  );
  assert.equal(
    v.parseV2CommunityConfig(makeV2Config({ coordinatorUrl: 'https://coord.example///' })).coordinatorUrl,
    'https://coord.example',
  );

  // Unknown top-level and nested key guards
  assert.throws(
    () => v.parseV2CommunityConfig(makeV2Config({ extraKey: true })),
    /Unknown v2 community config key: extraKey/,
  );
  assert.throws(
    () => v.parseV2CommunityConfig(makeV2Config({
      anchor: { ...makeV2Config().anchor, rogueField: 1 },
    })),
    /Unknown v2 anchor key: rogueField/,
  );
  assert.throws(
    () => v.parseV2CommunityConfig(makeV2Config({
      theme: { mode: 'dark', surprise: 'value' },
    })),
    /Unknown theme key: surprise/,
  );

  // Genesis & verifying_key_digests binding
  const otherGenesis = structuredClone(fixtureGenesis);
  otherGenesis.deployment_id = 'other-community';
  assert.throws(
    () => v.parseV2CommunityConfig(makeV2Config({ genesis: otherGenesis })),
    /genesis\.deployment_id differs from deploymentId/,
  );

  const gWithVk = {
    ...structuredClone(fixtureGenesis),
    verifying_key_digests: ['aa'.repeat(32), 'bb'.repeat(32), 'cc'.repeat(32), 'dd'.repeat(32)],
  };
  assert.throws(
    () => v.parseV2CommunityConfig(makeV2Config({
      genesis: gWithVk,
      verifying_key_digests: ['aa'.repeat(32), 'bb'.repeat(32), 'cc'.repeat(32), 'ee'.repeat(32)],
    })),
    /verifying_key_digests differs from genesis pin/,
  );
  for (const wrongLen of [
    ['aa'.repeat(32), 'bb'.repeat(32), 'cc'.repeat(32)],
    ['aa'.repeat(32), 'bb'.repeat(32), 'cc'.repeat(32), 'dd'.repeat(32), 'ee'.repeat(32)],
  ]) {
    assert.throws(
      () => v.parseV2CommunityConfig(makeV2Config({
        genesis: gWithVk,
        verifying_key_digests: wrongLen,
      })),
      /Expected four verifying_key_digests/,
    );
  }

  // Unknown or omitted proof_system must fail closed
  const badProofSystemGenesis = { ...structuredClone(fixtureGenesis), proof_system: 'unknown-curve' };
  assert.throws(
    () => v.parseV2CommunityConfig(makeV2Config({ genesis: badProofSystemGenesis })),
    /Unsupported proof_system/,
  );
  const missingProofSystemGenesis = structuredClone(fixtureGenesis);
  delete missingProofSystemGenesis.proof_system;
  assert.throws(
    () => v.parseV2CommunityConfig(makeV2Config({ genesis: missingProofSystemGenesis })),
    /Unsupported proof_system/,
  );

  // Artifact manifest lockdown: no path overrides and no non-default digest overrides
  assert.throws(
    () => v.parseV2CommunityConfig(makeV2Config({
      artifactManifest: {
        ...v.DEFAULT_ARTIFACT_MANIFEST,
        join_gate: { wasm: '11'.repeat(32), zkey: v.DEFAULT_ARTIFACT_MANIFEST.join_gate.zkey },
      },
    })),
    /Artifact digest differs from pinned bundle manifest/,
  );
  assert.throws(
    () => v.parseV2CommunityConfig(makeV2Config({
      artifactManifest: {
        ...v.DEFAULT_ARTIFACT_MANIFEST,
        join_gate: {
          ...v.DEFAULT_ARTIFACT_MANIFEST.join_gate,
          zkey: 'zz'.repeat(32),
        },
      },
    })),
    /Expected lowercase hex/,
  );
  assert.throws(
    () => v.parseV2CommunityConfig(makeV2Config({
      artifactManifest: {
        ...v.DEFAULT_ARTIFACT_MANIFEST,
        join_gate: {
          ...v.DEFAULT_ARTIFACT_MANIFEST.join_gate,
          wasmPath: './evil/join_gate.wasm',
        },
      },
    })),
    /Unknown artifactManifest\.join_gate key: wasmPath/,
  );

  // V2 onboarding_mode & transport schema guards
  assert.throws(
    () => v.parseV2CommunityConfig(makeV2Config({ onboarding_mode: 'open' })),
    /Invalid onboarding_mode/,
  );
  assert.throws(
    () => v.parseV2CommunityConfig(makeV2Config({ transport: 'CarrierPigeon' })),
    /Invalid transport mode/,
  );
  assert.throws(
    () => v.parseV2CommunityConfig(makeV2Config({ motd: 'x'.repeat(4097) })),
    /Invalid motd length/,
  );
});

test('detectProtocolVersion strictly requires numeric protocolVersion === 2 without v1 fallback', () => {
  assert.equal(v.detectProtocolVersion({ protocolVersion: 2 }), v.ProtocolVersion.V2);
  assert.throws(() => v.detectProtocolVersion({}), /Unsupported protocolVersion/);
  assert.throws(() => v.detectProtocolVersion({ protocolVersion: 1 }), /Unsupported protocolVersion/);
  assert.throws(() => v.detectProtocolVersion({ protocolVersion: '2' }), /Unsupported protocolVersion/);
  assert.throws(() => v.detectProtocolVersion({ protocolVersion: 3 }), /Unsupported protocolVersion/);
  assert.equal(v.parseV2CommunityConfig(makeV2Config()).protocolVersion, 2);
});
