#!/usr/bin/env node
/**
 * Local end-to-end v2 dev stack (persistent across restarts in `.demo-data/v2-dev/`):
 *   1. Starts real Rust `proxeny-coordinator serve-v2` on 127.0.0.1:8787
 *   2. On first run (or `--fresh`), opens & activates Epoch 1 with a dev Admin;
 *      on subsequent restarts, reopens the same genesis/DB so browser pins stay valid!
 *   3. Rebuilds & serves the real SW-pinned v2 PWA (with local Groth16 circuits) on 127.0.0.1:8788
 *   4. Auto-seals pending enrollments every 3s
 *   5. Interactive prompt: paste a browser's Directory ID to mint a signed Invite Bundle + link
 */
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import * as sdk from '../sdk/v2/index.mjs';
import { deriveAdminSigningKeypairs } from '../pwa/v2/admin.mjs';
import { encodeInviteBundleFragment, generateRecoveryMnemonic, parseRecoveryMnemonic } from '../pwa/v2/vault.mjs';
import { startPwa } from '../pwa/serve.mjs';
import { spawnWatched } from '../tests/v2/cdp.mjs';
import { build } from './build.mjs';

const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)));
const COORD_PORT = Number(process.env.PROXENY_DEV_COORD_PORT ?? 8787);
const PWA_PORT = Number(process.env.PROXENY_DEV_PWA_PORT ?? 8788);
const COORD_BIN = process.env.PROXENY_COORDINATOR_BIN ?? resolve(ROOT, 'target/debug/proxeny-coordinator');
const STATE_DIR = process.env.PROXENY_DEV_STATE_DIR ?? resolve(ROOT, '.demo-data/v2-dev');
const FRESH = process.argv.includes('--fresh');

const delay = ms => new Promise(resolveDelay => setTimeout(resolveDelay, ms));

async function initLocalWasm() {
  const pkgDir = resolve(ROOT, 'target/wasm-pkg');
  const wasmBytes = readFileSync(resolve(pkgDir, 'proxeny_core_wasm_bg.wasm'));
  const bindings = await import(new URL('../target/wasm-pkg/proxeny_core_wasm.js', import.meta.url).href);
  sdk.initWasmCore(bindings, wasmBytes, { allowReinit: true });
}

function waitCoordinatorReady(child, timeoutMs = 15_000) {
  return new Promise((resolveReady, rejectReady) => {
    let buffer = '';
    const timer = setTimeout(() => rejectReady(new Error('Coordinator startup timed out')), timeoutMs);
    const onData = chunk => {
      buffer += chunk.toString('utf8');
      for (const line of buffer.split('\n')) {
        const match = /^Coordinator ready at (http:\/\/127\.0\.0\.1:\d+)$/u.exec(line.trim());
        if (match) {
          clearTimeout(timer);
          child.stdout.off('data', onData);
          resolveReady(match[1]);
          return;
        }
      }
    };
    child.stdout.on('data', onData);
    child.once('exit', code => {
      clearTimeout(timer);
      rejectReady(new Error(`Coordinator exited early (${code})`));
    });
  });
}

async function main() {
  if (!existsSync(COORD_BIN)) {
    throw new Error(`Coordinator binary missing at ${COORD_BIN}. Run \`just build\` first.`);
  }
  await initLocalWasm();

  if (FRESH) {
    console.log(`[dev] --fresh requested: wiping ${STATE_DIR}`);
    rmSync(STATE_DIR, { recursive: true, force: true });
  }
  mkdirSync(STATE_DIR, { recursive: true });

  const pwaDir = join(STATE_DIR, 'dist');
  const vkeysDir = join(STATE_DIR, 'vkeys');
  const dataDir = join(STATE_DIR, 'data');
  const genesisFile = join(STATE_DIR, 'genesis.json');
  const seedFile = join(STATE_DIR, 'coord.seed');
  const metaFile = join(STATE_DIR, 'dev-meta.json');

  let pwaServer = null;
  let killCoord = null;
  let sealTimer = null;
  let rl = null;

  const cleanup = async () => {
    if (sealTimer) clearInterval(sealTimer);
    rl?.close();
    if (pwaServer) {
      pwaServer.closeAllConnections?.();
      await new Promise(r => pwaServer.close(r));
    }
    killCoord?.('SIGTERM');
  };
  process.on('SIGINT', () => { void cleanup().finally(() => process.exit(0)); });
  process.on('SIGTERM', () => { void cleanup().finally(() => process.exit(0)); });

  console.log('[dev] Building pinned v2 PWA with local Groth16 circuits...');
  rmSync(pwaDir, { recursive: true, force: true });
  await build({ pwaDir });

  const pwaUrl = `http://127.0.0.1:${PWA_PORT}`;

  mkdirSync(vkeysDir, { recursive: true });
  for (const name of ['join_gate', 'claim_gate', 'ban_chunk_gate', 'member_gate']) {
    writeFileSync(join(vkeysDir, `${name}_vkey.json`), JSON.stringify(sdk.DEFAULT_V2_VERIFYING_KEYS[name]));
  }

  const deploymentId = 'proxeny-local-dev-v2';
  const epoch = 1n;
  const isReopen = existsSync(metaFile) && existsSync(genesisFile) && existsSync(seedFile) && existsSync(dataDir);

  let coordSeed;
  let adminEdSeed;
  let adminMldsaSeed;
  let adminMnemonic = null;
  let boardKey;
  let liveGenesis;

  if (isReopen) {
    console.log(`[dev] Reopening existing local community in ${STATE_DIR} (use \`just dev-fresh\` to wipe)`);
    const meta = JSON.parse(readFileSync(metaFile, 'utf8'));
    liveGenesis = JSON.parse(readFileSync(genesisFile, 'utf8'));
    coordSeed = hexToBytes(readFileSync(seedFile, 'utf8').trim());
    adminEdSeed = hexToBytes(meta.adminEdSeedHex);
    adminMldsaSeed = hexToBytes(meta.adminMldsaSeedHex);
    adminMnemonic = meta.adminMnemonic ?? null;
    boardKey = hexToBytes(meta.boardKeyHex);
  } else {
    coordSeed = randomBytes(32);
    const coordPkHex = bytesToHex(ed25519.getPublicKey(coordSeed));
    const generatedAdmin = generateRecoveryMnemonic();
    adminMnemonic = generatedAdmin.mnemonic;
    const adminEntropy = generatedAdmin.entropy;
    const adminSigning = deriveAdminSigningKeypairs(adminEntropy, deploymentId);
    adminEdSeed = adminSigning.ed25519Seed;
    adminMldsaSeed = sdk.deriveHkdf(adminEntropy, ['proxeny-admin-mldsa65-v2', deploymentId], 32);
    boardKey = randomBytes(32);
    const adminKem = sdk.deriveAdminKemKeypair(adminEntropy, deploymentId);
    const adminDirId = String(sdk.deriveDirectoryId(
      sdk.deploymentHash(deploymentId),
      sdk.deriveRootSecretS(adminEntropy, deploymentId),
    ));

    liveGenesis = {
      deployment_id: deploymentId,
      origin: `proxeny.local/dev/${bytesToHex(randomBytes(4))}`,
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
        recovery_lock_secs: '86400',
        open_epoch_lead_secs_min: '0',
        open_epoch_lead_secs_max: '60',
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

    writeFileSync(genesisFile, JSON.stringify(liveGenesis));
    writeFileSync(seedFile, bytesToHex(coordSeed), { mode: 0o600 });
    writeFileSync(metaFile, JSON.stringify({
      adminMnemonic,
      adminEdSeedHex: bytesToHex(adminEdSeed),
      adminMldsaSeedHex: bytesToHex(adminMldsaSeed),
      boardKeyHex: bytesToHex(boardKey),
    }), { mode: 0o600 });
  }

  const adminMldsaKeys = ml_dsa65.keygen(adminMldsaSeed);
  const adminActor = { index: 0, ed25519: adminEdSeed, mldsa65: adminMldsaKeys.secretKey };

  const coordArgs = [
    'serve-v2',
    '--origin', liveGenesis.origin,
    '--client-origin', pwaUrl,
    '--bind', `127.0.0.1:${COORD_PORT}`,
    '--data-dir', dataDir,
    '--vkeys-dir', vkeysDir,
    '--coord-seed-file', seedFile,
    '--pow-escalation-threshold', '1000',
    ...(isReopen ? ['--deployment', deploymentId] : ['--genesis-file', genesisFile]),
  ];

  const watched = spawnWatched(
    COORD_BIN,
    coordArgs,
    { stdio: ['ignore', 'pipe', 'inherit'] },
  );
  killCoord = watched.killGroup;
  const coordUrl = await waitCoordinatorReady(watched.child);

  const adminTransport = sdk.createDirectTransport({
    baseUrl: coordUrl,
    deploymentId,
    fetchImpl: (url, init = {}) => globalThis.fetch(url, {
      ...init,
      headers: { ...(init.headers ?? {}), connection: 'close' },
    }),
  });
  const anchor = { origin: liveGenesis.origin, coordPk: ed25519.getPublicKey(coordSeed), witnesses: [], thresholdK: 0 };
  const readToken = { kind: 'read-token', token: sdk.deriveReadToken(boardKey, deploymentId, epoch) };

  let session = await sdk.bootstrapAndSync({
    transport: adminTransport,
    genesis: liveGenesis,
    verifyingKeys: sdk.DEFAULT_V2_VERIFYING_KEYS,
    anchor,
    blobCredential: readToken,
  });

  if (!isReopen) {
    const nowSec = Math.floor(Date.now() / 1000);
    const opensAtSecs = nowSec + 1;
    await sdk.openEpoch({
      transport: adminTransport,
      state: session.state,
      epoch,
      admins: [adminActor],
      opensAtSecs,
      nextOpenDeadlineSecs: nowSec + 86_400,
      boardKey,
    });
    await delay(1200);
    await sdk.activateEpoch({ transport: adminTransport, state: session.state, epoch, operatorSeed: coordSeed });
  }

  const boardKeysByEpoch = new Map([[String(epoch), boardKey]]);
  const adminEntropyBytes = adminMnemonic ? parseRecoveryMnemonic(adminMnemonic).entropy : null;

  async function currentActiveEpoch() {
    return session.state.liveEpoch ?? session.state.latestEpoch ?? epoch;
  }

  async function resolveDevBoardKey(targetEp) {
    const keyStr = String(targetEp);
    if (boardKeysByEpoch.has(keyStr)) return boardKeysByEpoch.get(keyStr);
    if (adminEntropyBytes) {
      const unwrapped = await sdk.unwrapAdminEpochKey({
        state: session.state,
        epoch: targetEp,
        entropy: adminEntropyBytes,
      });
      boardKeysByEpoch.set(keyStr, unwrapped);
      return unwrapped;
    }
    return boardKey;
  }

  async function refreshBootstrapJson() {
    const activeEp = await currentActiveEpoch();
    const activeBk = await resolveDevBoardKey(activeEp).catch(() => boardKey);
    const activeReadToken = { kind: 'read-token', token: sdk.deriveReadToken(activeBk, deploymentId, activeEp) };
    session = await sdk.syncStateLog({
      ...session,
      transport: adminTransport,
      anchor,
      blobCredential: activeReadToken,
      verifyingKeys: sdk.DEFAULT_V2_VERIFYING_KEYS,
    });
    const head = await adminTransport.checkpointHead();
    writeFileSync(join(pwaDir, 'bootstrap.json'), JSON.stringify({ signed_checkpoint: head.raw }));
    return head.raw;
  }

  writeFileSync(join(pwaDir, 'community.json'), JSON.stringify({
    protocolVersion: 2,
    deploymentId,
    communityName: process.env.PROXENY_DEV_COMMUNITY_NAME ?? 'Proxeny Local Dev (v2)',
    tagline: process.env.PROXENY_DEV_TAGLINE ?? 'Operator-blind local sandbox',
    coordinatorUrl: coordUrl,
    bootstrapUrl: './bootstrap.json',
    genesis: liveGenesis,
    anchor: {
      origin: liveGenesis.origin,
      coord_checkpoint_pk: liveGenesis.coord_checkpoint_pk,
      witnesses: [],
      threshold_k: '0',
      trust_mode: sdk.WitnessTrustMode.UnwitnessedStatic,
      relation: sdk.AnchorGenesisRelation.Initial,
    },
    categories: ['General', 'Announcements', 'Discussion'],
    ...(process.env.PROXENY_DEV_JOBS === '0' ? {} : { features: { jobs: true } }),
  }));
  await refreshBootstrapJson();

  const startedPwa = await startPwa({ port: PWA_PORT, dist: pwaDir });
  pwaServer = startedPwa.server;

  let rlClosed = false;
  const safePrompt = () => { if (!rlClosed) rl?.prompt(true); };
  const adminWrappedClaims = new Set();

  async function autoWrapConfirmedClaims() {
    const headRaw = await refreshBootstrapJson();
    const activeEp = await currentActiveEpoch();
    const activeBk = await resolveDevBoardKey(activeEp);
    const activeReadToken = { kind: 'read-token', token: sdk.deriveReadToken(activeBk, deploymentId, activeEp) };
    const pendingClaimSeqs = [];
    for (const [seq, claim] of session.state.claims.entries()) {
      const key = `${String(activeEp)}:${String(seq)}`;
      if (claim.epoch === activeEp && claim.slot === sdk.PersonaSlot.Primary && !adminWrappedClaims.has(key)) {
        pendingClaimSeqs.push(seq);
      }
    }
    if (pendingClaimSeqs.length === 0) return;
    const batchSeqs = pendingClaimSeqs.slice(0, 16);
    await sdk.uploadAdminWrapBatch({
      transport: adminTransport,
      state: session.state,
      epoch: activeEp,
      admin: adminActor,
      claimSeqs: batchSeqs,
      boardKey: activeBk,
      rawCheckpoint: headRaw,
      credential: activeReadToken,
    });
    for (const seq of batchSeqs) adminWrappedClaims.add(`${String(activeEp)}:${String(seq)}`);
    console.log(`\n[dev] Uploaded admin board-key wrap for Term ${String(activeEp)} claim(s): ${batchSeqs.map(String).join(', ')}`);
    safePrompt();
  }

  // Auto-seal pending joins and upload admin board-key wraps for newly confirmed primary claims
  // across ALL active epochs (Term 1, Term 2, ...) every 3 seconds.
  sealTimer = setInterval(() => {
    void (async () => {
      try {
        await refreshBootstrapJson();
        const activeEp = await currentActiveEpoch();
        const candidateEpochs = new Set([activeEp]);
        if (session.state.latestEpoch != null) candidateEpochs.add(session.state.latestEpoch);
        for (const epToSeal of candidateEpochs) {
          try {
            await sdk.sealEpoch({ transport: adminTransport, state: session.state, epoch: epToSeal, operatorSeed: coordSeed });
            await refreshBootstrapJson();
            console.log(`\n[dev] Sealed pending Term ${String(epToSeal)} enrollment batch!`);
            safePrompt();
          } catch (sealErr) {
            const msg = String(sealErr?.message || sealErr || '');
            if (!msg.includes('No pending enrollments')) {
              console.error(`\n[dev] Seal Term ${String(epToSeal)} error:`, msg);
              safePrompt();
            }
          }
        }
      } catch (err) {
        console.error('\n[dev] Refresh bootstrap error:', err?.message || err);
        safePrompt();
      }
      try {
        await autoWrapConfirmedClaims();
      } catch (err) {
        // Ignore transient or already-wrapped cases; log unexpected errors.
        if (err?.status !== 409) {
          console.error('\n[dev] Admin wrap upload error:', err?.message || err);
          safePrompt();
        }
      }
    })();
  }, 3000);
  sealTimer.unref?.();

  console.log('');
  console.log('======================================================================');
  console.log(`  Proxeny v2 PWA:         ${pwaUrl}/`);
  console.log(`  Proxeny v2 Coordinator: ${coordUrl}`);
  console.log(`  Origin:                 ${liveGenesis.origin}`);
  if (adminMnemonic) {
    console.log(`  Admin 12-word phrase:   ${adminMnemonic}`);
  }
  console.log('======================================================================');
  console.log('  1. Open the PWA URL above in your browser.');
  console.log('  2. Generate a 12-word key, confirm backup, and copy your Directory ID.');
  console.log('  3. Paste that Directory ID below to mint a signed Invite Bundle!');
  console.log('  (State persists across restarts; run `just dev-fresh` to wipe DB.)');
  console.log('');

  rl = readline.createInterface({ input: process.stdin, output: process.stdout, prompt: 'directory_id> ' });
  rl.on('close', () => { rlClosed = true; });
  safePrompt();
  rl.on('line', line => {
    const dirId = line.trim();
    if (!dirId) {
      safePrompt();
      return;
    }
    if (!/^(?:0|[1-9]\d*)$/u.test(dirId)) {
      console.log('  Expected canonical decimal directory_id (digits only).');
      safePrompt();
      return;
    }
    void (async () => {
      try {
        await refreshBootstrapJson();
        const activeEp = await currentActiveEpoch();
        const activeBk = await resolveDevBoardKey(activeEp);
        const invite = await sdk.createInvite({
          transport: adminTransport,
          deploymentId,
          epoch: activeEp,
          admin: adminActor,
          directoryId: BigInt(dirId),
          boardKey: activeBk,
          validEpochs: 2,
        });
        const bundle = { code: invite.code, cert: invite.cert };
        const frag = encodeInviteBundleFragment(bundle);
        console.log('\n  Invite JSON (paste into "Invite bundle or link"):');
        console.log(`  ${JSON.stringify(bundle)}\n`);
        console.log('  Or open one-click link:');
        console.log(`  ${pwaUrl}/#invite=${frag}\n`);
      } catch (err) {
        console.error('  Failed to mint invite:', err?.message || err);
      }
      safePrompt();
    })();
  });
}

main().catch(err => {
  console.error(err);
  process.exit(1);
});
