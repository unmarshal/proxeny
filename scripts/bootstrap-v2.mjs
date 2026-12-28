#!/usr/bin/env node
/**
 * Production bootstrap CLI for Proxeny v2 deployments.
 *
 * Subcommands:
 *   init     Generate coord.seed, verifying keys, genesis.json, community.json, and admin.phrase
 *   activate Open & activate Epoch 1 against a running `serve-v2` Coordinator and write bootstrap.json
 */
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import * as sdk from '../sdk/v2/index.mjs';
import { deriveAdminSigningKeypairs } from '../pwa/v2/admin.mjs';
import { generateRecoveryMnemonic, parseRecoveryMnemonic } from '../pwa/v2/vault.mjs';

const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)));

function parseFlags(argv) {
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (!arg.startsWith('--')) {
      throw new Error(`Unexpected positional argument: ${arg}`);
    }
    const key = arg.slice(2);
    const val = argv[i + 1];
    if (val === undefined || val.startsWith('--')) {
      flags[key] = true;
    } else {
      flags[key] = val;
      i += 1;
    }
  }
  return flags;
}

function requireFlag(flags, name) {
  const val = flags[name];
  if (typeof val !== 'string' || !val.trim()) {
    throw new Error(`Missing required flag --${name}`);
  }
  return val.trim();
}

async function initWasm() {
  const pkgDir = process.env.PROXENY_WASM_PKG_DIR
    ? resolve(process.env.PROXENY_WASM_PKG_DIR)
    : resolve(ROOT, 'target/wasm-pkg');
  const wasmBytes = readFileSync(resolve(pkgDir, 'proxeny_core_wasm_bg.wasm'));
  const bindings = await import(new URL(`file://${resolve(pkgDir, 'proxeny_core_wasm.js')}`).href);
  sdk.initWasmCore(bindings, wasmBytes, { allowReinit: true });
}

export async function runInit(flags) {
  const outDir = resolve(requireFlag(flags, 'out'));
  const deploymentId = sdk.deployment(requireFlag(flags, 'deployment'));
  const origin = requireFlag(flags, 'origin');
  const communityName = requireFlag(flags, 'name');
  const coordinatorUrl = requireFlag(flags, 'coordinator-url').replace(/\/+$/u, '');
  const tagline = typeof flags.tagline === 'string' && flags.tagline.trim() ? flags.tagline.trim() : undefined;
  const onboardingMode = typeof flags['onboarding-mode'] === 'string'
    ? flags['onboarding-mode'].trim()
    : sdk.V2OnboardingMode.InviteAndQr;
  const categories = typeof flags.categories === 'string' && flags.categories.trim()
    ? flags.categories.split(',').map(s => s.trim()).filter(Boolean)
    : ['General', 'Announcements', 'Discussion'];

  if (existsSync(join(outDir, 'genesis.json')) && !flags.force) {
    throw new Error(`Refusing to overwrite existing ${join(outDir, 'genesis.json')} without --force`);
  }

  mkdirSync(outDir, { recursive: true });
  const vkeysDir = join(outDir, 'vkeys');
  mkdirSync(vkeysDir, { recursive: true });
  for (const name of ['join_gate', 'claim_gate', 'ban_chunk_gate', 'member_gate']) {
    writeFileSync(join(vkeysDir, `${name}_vkey.json`), JSON.stringify(sdk.DEFAULT_V2_VERIFYING_KEYS[name]));
  }

  let adminMnemonic;
  let adminEntropy;
  if (typeof flags['admin-phrase-file'] === 'string') {
    const parsed = parseRecoveryMnemonic(readFileSync(resolve(flags['admin-phrase-file']), 'utf8'));
    adminMnemonic = parsed.mnemonic;
    adminEntropy = parsed.entropy;
  } else {
    const generated = generateRecoveryMnemonic();
    adminMnemonic = generated.mnemonic;
    adminEntropy = generated.entropy;
    writeFileSync(join(outDir, 'admin.phrase'), `${adminMnemonic}\n`, { mode: 0o600 });
  }

  const coordSeed = randomBytes(32);
  const coordPkHex = bytesToHex(ed25519.getPublicKey(coordSeed));
  const adminSigning = deriveAdminSigningKeypairs(adminEntropy, deploymentId);
  const adminKem = sdk.deriveAdminKemKeypair(adminEntropy, deploymentId);
  const adminDirId = String(sdk.deriveDirectoryId(
    sdk.deploymentHash(deploymentId),
    sdk.deriveRootSecretS(adminEntropy, deploymentId),
  ));

  const genesis = {
    deployment_id: deploymentId,
    origin,
    proof_system: sdk.ProofSystem.Bn254Groth16,
    coord_checkpoint_pk: coordPkHex,
    admin_set: {
      members: [{
        signing: {
          ed25519: adminSigning.ed25519PkHex,
          mldsa65: adminSigning.mldsa65PkHex,
        },
        admin_kem_pub: sdk.encodeBase64(adminKem.publicKey),
      }],
      threshold_m: '1',
      admin_notes_key_version: '1',
      admin_notes_key_hash: '00'.repeat(32),
    },
    witnesses: { threshold_k: '0', witnesses: [] },
    transport_mode: sdk.V2TransportMode.Direct,
    recovery_root_pk: null,
    policy: {
      mod_ban_cap: '5',
      mod_hide_cap: '20',
      mod_mute_cap: '10',
      mod_badge_cap: '5',
      pow_bits_default: '18',
      recovery_lock_secs: '1209600',
      open_epoch_lead_secs_min: String(flags['lead-min'] ?? '0'),
      open_epoch_lead_secs_max: String(flags['lead-max'] ?? '604800'),
    },
    initial_epoch: '1',
    directory: [adminDirId],
    bans: [],
    verifying_key_digests: [
      sdk.hashValue(sdk.DEFAULT_V2_VERIFYING_KEYS.join_gate),
      sdk.hashValue(sdk.DEFAULT_V2_VERIFYING_KEYS.claim_gate),
      sdk.hashValue(sdk.DEFAULT_V2_VERIFYING_KEYS.ban_chunk_gate),
      sdk.hashValue(sdk.DEFAULT_V2_VERIFYING_KEYS.member_gate),
    ],
  };

  const communityJson = {
    protocolVersion: 2,
    deploymentId,
    communityName,
    ...(tagline ? { tagline } : {}),
    coordinatorUrl,
    bootstrapUrl: './bootstrap.json',
    onboardingMode,
    unlockMethods: ['passkey', 'password'],
    links: sdk.LinkPolicy.Plain,
    categories,
    genesis,
    anchor: {
      origin: genesis.origin,
      coord_checkpoint_pk: genesis.coord_checkpoint_pk,
      witnesses: [],
      threshold_k: '0',
      trust_mode: sdk.WitnessTrustMode.UnwitnessedStatic,
      relation: sdk.AnchorGenesisRelation.Initial,
    },
  };

  // Validate against strict v2 config parser before writing to disk.
  sdk.parseV2CommunityConfig(communityJson);

  writeFileSync(join(outDir, 'coord.seed'), `${bytesToHex(coordSeed)}\n`, { mode: 0o600 });
  writeFileSync(join(outDir, 'genesis.json'), `${JSON.stringify(genesis, null, 2)}\n`);
  writeFileSync(join(outDir, 'community.json'), `${JSON.stringify(communityJson, null, 2)}\n`);

  return {
    outDir,
    deploymentId,
    origin,
    coordPkHex,
    adminDirId,
    adminPhrasePath: flags['admin-phrase-file'] ? resolve(flags['admin-phrase-file']) : join(outDir, 'admin.phrase'),
  };
}

export async function runActivate(flags) {
  const dir = resolve(requireFlag(flags, 'dir'));
  const genesis = JSON.parse(readFileSync(join(dir, 'genesis.json'), 'utf8'));
  const community = JSON.parse(readFileSync(join(dir, 'community.json'), 'utf8'));
  const coordSeed = hexToBytes(readFileSync(join(dir, 'coord.seed'), 'utf8').trim());
  const phraseFile = typeof flags['admin-phrase-file'] === 'string'
    ? resolve(flags['admin-phrase-file'])
    : join(dir, 'admin.phrase');
  const { entropy: adminEntropy } = parseRecoveryMnemonic(readFileSync(phraseFile, 'utf8'));
  const coordinatorUrl = (typeof flags['coordinator-url'] === 'string'
    ? flags['coordinator-url']
    : community.coordinatorUrl).replace(/\/+$/u, '');
  const leadSecs = Number(flags['lead-secs'] ?? 1);
  const nextOpenDays = Number(flags['next-open-days'] ?? 30);

  const deploymentId = genesis.deployment_id;
  const epoch = BigInt(genesis.initial_epoch ?? 1);
  const adminSigning = deriveAdminSigningKeypairs(adminEntropy, deploymentId);
  const adminMldsaSeed = sdk.deriveHkdf(adminEntropy, ['proxeny-admin-mldsa65-v2', deploymentId], 32);
  const adminMldsa = ml_dsa65.keygen(adminMldsaSeed);
  const adminActor = { index: 0, ed25519: adminSigning.ed25519Seed, mldsa65: adminMldsa.secretKey };

  const transport = sdk.createDirectTransport({ baseUrl: coordinatorUrl, deploymentId });
  const anchor = {
    origin: genesis.origin,
    coordPk: ed25519.getPublicKey(coordSeed),
    witnesses: [],
    thresholdK: 0,
  };
  const boardKey = randomBytes(32);
  const readToken = { kind: 'read-token', token: sdk.deriveReadToken(boardKey, deploymentId, epoch) };

  let session = await sdk.bootstrapAndSync({
    transport,
    genesis,
    verifyingKeys: sdk.DEFAULT_V2_VERIFYING_KEYS,
    anchor,
    blobCredential: readToken,
  });

  if (session.state.latestEpoch == null) {
    const nowSec = Math.floor(Date.now() / 1000);
    await sdk.openEpoch({
      transport,
      state: session.state,
      epoch,
      admins: [adminActor],
      opensAtSecs: nowSec + Math.max(0, leadSecs),
      nextOpenDeadlineSecs: nowSec + Math.max(1, nextOpenDays) * 86_400,
      boardKey,
    });
    if (leadSecs > 0) {
      await new Promise(resolveWait => setTimeout(resolveWait, (leadSecs + 1) * 1000));
    }
    session = await sdk.syncStateLog({
      ...session,
      transport,
      anchor,
      blobCredential: readToken,
      verifyingKeys: sdk.DEFAULT_V2_VERIFYING_KEYS,
    });
    await sdk.activateEpoch({ transport, state: session.state, epoch, operatorSeed: coordSeed });
  }

  const head = await transport.checkpointHead();
  writeFileSync(join(dir, 'bootstrap.json'), `${JSON.stringify({ signed_checkpoint: head.raw }, null, 2)}\n`);
  return { dir, epoch: String(epoch), bootstrapPath: join(dir, 'bootstrap.json') };
}

async function main() {
  const [subcommand, ...rest] = process.argv.slice(2);
  if (!subcommand || subcommand === '--help' || subcommand === '-h') {
    console.log([
      'Usage:',
      '  node scripts/bootstrap-v2.mjs init --out <dir> --deployment <id> --origin <origin> --name <name> --coordinator-url <url>',
      '  node scripts/bootstrap-v2.mjs activate --dir <dir> [--coordinator-url <url>]',
    ].join('\n'));
    return;
  }
  await initWasm();
  const flags = parseFlags(rest);
  if (subcommand === 'init') {
    const res = await runInit(flags);
    console.log(JSON.stringify(res, null, 2));
  } else if (subcommand === 'activate') {
    const res = await runActivate(flags);
    console.log(JSON.stringify(res, null, 2));
  } else {
    throw new Error(`Unknown subcommand: ${subcommand}`);
  }
}

if (import.meta.main) {
  main().catch(err => {
    console.error(err?.message || err);
    process.exit(1);
  });
}
