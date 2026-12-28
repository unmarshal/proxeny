// Real-browser end-to-end test against the live `proxeny-coordinator serve-v2` binary
// replaying real Groth16 proof leaves (EnrollmentSeal + PersonaClaim) with bundled vkeys and live BlobFetch PoW.
// Uses committed proof vectors (no circuits/build required).
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { ed25519 } from '@noble/curves/ed25519.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import * as sdk from '../sdk/v2/index.mjs';
import { build } from '../scripts/build.mjs';
import { startPwa } from '../pwa/serve.mjs';
import { findChromiumBinary, openCdpBrowser, spawnWatched } from './v2/cdp.mjs';
import { admin, boardKey, coord, d, e, fill, genesis as fixtureGenesis, inputs, vectors } from './v2/fixtures.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const proofs = JSON.parse(
  readFileSync(
    process.env.PROXENY_REPLAY_FIXTURE
      ?? resolve(root, 'crates/proxeny-coordinator/src/v2/service/tests/proofs.json'),
    'utf8',
  ),
);

async function waitCoordinatorReady(child) {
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

async function waitCheckpointSize(transport, targetSize) {
  const deadline = Date.now() + 20_000;
  do {
    const head = await transport.checkpointHead();
    if (sdk.CheckpointBody.parseBody(sdk.parseSignedNote(head.raw).body).treeSize >= targetSize) {
      return head.raw;
    }
    await delay(200);
  } while (Date.now() < deadline);
  throw new Error('Timed out waiting for serve-v2 checkpoint treeSize ' + targetSize);
}

async function main() {
  const chromiumBin = findChromiumBinary();
  if (!chromiumBin) {
    if (process.env.PROXENY_ALLOW_SKIP_BROWSER === '1') {
      console.log('Skipping real-browser serve-v2 proof test (no Chromium in pure sandbox)');
      return;
    }
    throw new Error('Chromium binary is required for tests/v2_serve_browser.test.mjs (set PROXENY_CHROMIUM_BIN)');
  }

  const work = mkdtempSync(join(tmpdir(), 'proxeny-v2-serve-browser-'));
  const pwaDir = join(work, 'dist');
  const vkeysDir = join(work, 'vkeys');
  const profileDir = join(work, 'chrome-profile');
  let coordChild = null;
  let killCoord = null;
  let pwaServer = null;
  let cdp = null;

  try {
    const pinnedCoreSha = sdk.parsePinnedWasmSha256(
      readFileSync(resolve(root, 'nix/wasm-core.sha256'), 'utf8'),
      { hostSystem: sdk.resolveHostNixSystem(process) },
    );
    const buildResult = await build({ pwaDir, v2CircuitsDir: join(work, 'no-circuits') });

    // Start PWA first so we know its exact origin for serve-v2 --client-origin CORS allowlist.
    // Write a placeholder community.json before startPwa, then replace with live v2 community.json.
    const startedPwa = await startPwa({ port: 0, dist: pwaDir });
    pwaServer = startedPwa.server;
    const pwaUrl = startedPwa.url;

    mkdirSync(vkeysDir, { recursive: true });
    for (const name of ['join_gate', 'claim_gate', 'ban_chunk_gate', 'member_gate']) {
      writeFileSync(join(vkeysDir, `${name}_vkey.json`), JSON.stringify(sdk.DEFAULT_V2_VERIFYING_KEYS[name]));
    }

    const liveGenesis = structuredClone(fixtureGenesis);
    const genesisFile = join(work, 'genesis.json');
    const seedFile = join(work, 'seed.hex');
    writeFileSync(genesisFile, JSON.stringify(liveGenesis));
    writeFileSync(seedFile, bytesToHex(coord), { mode: 0o600 });

    const watchedCoord = spawnWatched(
      process.env.PROXENY_COORDINATOR_BIN ?? resolve(root, 'target/debug/proxeny-coordinator'),
      [
        'serve-v2',
        '--origin',
        liveGenesis.origin,
        '--client-origin',
        pwaUrl,
        '--bind',
        '127.0.0.1:0',
        '--data-dir',
        join(work, 'data'),
        '--vkeys-dir',
        vkeysDir,
        '--genesis-file',
        genesisFile,
        '--coord-seed-file',
        seedFile,
      ],
      { stdio: ['ignore', 'pipe', 'inherit'] },
    );
    coordChild = watchedCoord.child;
    killCoord = watchedCoord.killGroup;
    const coordUrl = await waitCoordinatorReady(coordChild);

    // Populate live serve-v2 Coordinator with OpenEpoch, EpochActivate, EnrollmentSeal (5 real join_gate proofs),
    // and PersonaClaim (real claim_gate proof).
    // Use `Connection: close` on the test harness transport so sequential Groth16 proof POSTs
    // never reuse an aging HTTP/1.1 keep-alive socket across serve-v2's 25s connection timeout under heavy CI load.
    const adminTransport = sdk.createDirectTransport({
      baseUrl: coordUrl,
      deploymentId: d,
      fetchImpl: (url, init = {}) => globalThis.fetch(url, {
        ...init,
        headers: { ...(init.headers ?? {}), connection: 'close' },
      }),
    });
    const anchor = { origin: liveGenesis.origin, coordPk: liveGenesis.coord_checkpoint_pk, witnesses: [], thresholdK: 0 };
    const adminActor = { index: 0, ed25519: admin.secret.ed25519, mldsa65: admin.secret.mldsa65 };
    let session = await sdk.bootstrapAndSync({
      transport: adminTransport,
      genesis: liveGenesis,
      verifyingKeys: sdk.DEFAULT_V2_VERIFYING_KEYS,
      anchor,
    });

    const nowSec = Math.floor(Date.now() / 1000);
    const opensAtSecs = nowSec + 2;
    await sdk.openEpoch({
      transport: adminTransport,
      state: session.state,
      epoch: e,
      admins: [adminActor],
      opensAtSecs,
      nextOpenDeadlineSecs: nowSec + 86_400,
      boardKey,
    });
    await delay(Math.max(0, opensAtSecs * 1000 - Date.now() + 100));
    await sdk.activateEpoch({ transport: adminTransport, state: session.state, epoch: e, operatorSeed: coord });

    const standardJoin = vectors.blobDigests.enrollmentSeal.value[0];
    const extraJoin = ({ c, r, l, proof, chunk }) => ({
      ...standardJoin,
      commitment_c: c,
      r_root: r,
      link_tag_l: l,
      proof,
      ban_chunks: [{ ...standardJoin.ban_chunks[0], proof: chunk }],
    });
    const joins = proofs.extra.map(extraJoin);
    joins.splice(3, 0, standardJoin);

    const readToken = { kind: 'read-token', token: sdk.deriveReadToken(boardKey, d, e) };
    let expectedTreeSize = 2n;
    for (const joinBody of joins) {
      const cred = await sdk.solveRoutePow({
        transport: adminTransport,
        deploymentId: d,
        epoch: e,
        scope: sdk.PowScope.ProofSubmit,
        linkTag: joinBody.link_tag_l,
      });
      await adminTransport.joinEpoch(e, joinBody, cred);
      session = await sdk.syncStateLog({
        ...session,
        transport: adminTransport,
        anchor,
        blobCredential: readToken,
        verifyingKeys: sdk.DEFAULT_V2_VERIFYING_KEYS,
      });
      await sdk.sealEpoch({ transport: adminTransport, state: session.state, epoch: e, operatorSeed: coord });
      expectedTreeSize += 1n;
      await waitCheckpointSize(adminTransport, expectedTreeSize);
    }

    // Submit the real committed claim_gate Groth16 proof.
    const claimBody = vectors.blobDigests.personaClaimProof.value;
    const ci = claimBody.claim_gate_inputs;
    const personaSeed = sdk.wireHex(inputs.personaSeed);
    const personaPk = ed25519.getPublicKey(personaSeed);
    const claimSigPreimage = sdk.personaClaimSigPreimage(
      d,
      e,
      Number(ci.slot),
      BigInt(ci.link_tag_l),
      BigInt(ci.nullifier),
      BigInt(ci.persona_tag),
      BigInt(ci.tag_nonce),
      BigInt(ci.persona_pk_field),
      BigInt(ci.kem_pub_field),
      BigInt(ci.merkle_root_e),
    );
    const claimAuth = {
      slot: Number(ci.slot),
      key: personaPk,
      signature: bytesToHex(ed25519.sign(sdk.canonical(claimSigPreimage), personaSeed)),
    };
    const claimCred = await sdk.solveRoutePow({
      transport: adminTransport,
      deploymentId: d,
      epoch: e,
      scope: sdk.PowScope.ProofSubmit,
      linkTag: ci.link_tag_l,
    });
    await adminTransport.claimPersona(e, claimBody, claimCred, claimAuth);

    const finalTreeSize = expectedTreeSize + 1n;
    const finalCheckpoint = await waitCheckpointSize(adminTransport, finalTreeSize);
    session = await sdk.syncStateLog({
      ...session,
      transport: adminTransport,
      anchor,
      blobCredential: readToken,
      verifyingKeys: sdk.DEFAULT_V2_VERIFYING_KEYS,
    });
    assert.equal(session.state.treeSize, finalTreeSize);
    assert.equal(session.state.epochRecord(e).enrollmentMembers.length, 5);
    assert.ok(session.state.claims.size >= 1, 'Expected verified PersonaClaim leaf in serve-v2 state');

    // Confirm serve-v2 rejects unauthenticated blob fetch (403) so the browser MUST use BlobFetch PoW.
    const claimLeaf = session.newLeaves.find(leaf => leaf.class === sdk.StateLeafClass.PersonaClaim);
    assert.ok(claimLeaf, 'Expected PersonaClaim leaf in newLeaves');
    await assert.rejects(
      () => adminTransport.blob(bytesToHex(claimLeaf.claimProofDigest)),
      err => err instanceof sdk.V2HttpError && err.status === 403,
    );

    // Write live v2 community.json + static bootstrap.json for the built PWA and restart startPwa to expose bootstrap.json.
    writeFileSync(join(pwaDir, 'community.json'), JSON.stringify({
      protocolVersion: 2,
      deploymentId: d,
      communityName: 'Live Serve-V2 Proof Sync',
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
      categories: ['General'],
    }));
    writeFileSync(join(pwaDir, 'bootstrap.json'), JSON.stringify({
      signed_checkpoint: finalCheckpoint,
    }));

    // Restart startPwa on the same port so bootstrap.json is registered in static types.
    const pwaPort = pwaServer.address().port;
    pwaServer.closeAllConnections?.();
    await new Promise(res => pwaServer.close(res));
    const restartedPwa = await startPwa({ port: pwaPort, dist: pwaDir });
    pwaServer = restartedPwa.server;

    // Boot real headless Chrome against real built PWA + real serve-v2 Coordinator.
    cdp = await openCdpBrowser(chromiumBin, profileDir);
    await cdp.navigate(pwaUrl + '/?v2=1');
    const result = await cdp.evaluate(`(async () => {
      const deadline = Date.now() + 45000;
      while (!window.__proxenyV2Runtime && Date.now() < deadline) {
        await new Promise(r => setTimeout(r, 50));
      }
      if (!window.__proxenyV2Runtime) {
        throw new Error('Timed out waiting for __proxenyV2Runtime; badge=' + (document.getElementById('badge')?.textContent ?? '') + '; msg=' + (document.getElementById('message')?.textContent ?? ''));
      }
      await navigator.serviceWorker.ready;
      return {
        gate: window.__proxenyV2Runtime.gate,
        wasmSha256: window.__proxenyV2Runtime.wasmSha256,
        posture: window.__proxenyV2Runtime.getPosture(),
        treeSize: window.__proxenyV2Runtime.getTreeSize(),
        badgeText: document.getElementById('badge')?.textContent ?? '',
        badgeWarn: Boolean(document.getElementById('badge')?.classList.contains('warn')),
        authHidden: document.getElementById('auth-screen') === null || Boolean(document.getElementById('auth-screen')?.hidden),
      };
    })()`);

    assert.equal(result.gate, 'enabled');
    assert.equal(result.wasmSha256, pinnedCoreSha);
    assert.equal(result.posture?.gate, 'ready', JSON.stringify(result));
    assert.equal(result.treeSize, String(finalTreeSize));
    assert.equal(result.badgeText, 'v2 Verified');
    assert.equal(result.badgeWarn, false);
    assert.equal(result.authHidden, true);

    // Reload under active SW controller and verify warm reopen stays Ready at finalTreeSize.
    await cdp.navigate(pwaUrl + '/?v2=1');
    const reloaded = await cdp.evaluate(`(async () => {
      const deadline = Date.now() + 45000;
      while (!window.__proxenyV2Runtime && Date.now() < deadline) {
        await new Promise(r => setTimeout(r, 50));
      }
      if (!window.__proxenyV2Runtime) {
        throw new Error('Timed out waiting for reloaded __proxenyV2Runtime; badge=' + (document.getElementById('badge')?.textContent ?? '') + '; msg=' + (document.getElementById('message')?.textContent ?? ''));
      }
      return {
        controlled: Boolean(navigator.serviceWorker?.controller),
        posture: window.__proxenyV2Runtime.getPosture(),
        gate: window.__proxenyV2Runtime.getPosture()?.gate,
        treeSize: window.__proxenyV2Runtime.getTreeSize(),
        badgeText: document.getElementById('badge')?.textContent ?? '',
      };
    })()`);
    assert.equal(reloaded.controlled, true);
    assert.equal(reloaded.gate, 'ready', JSON.stringify(reloaded));
    assert.equal(reloaded.treeSize, String(finalTreeSize));
    assert.equal(reloaded.badgeText, 'v2 Verified');
    assert.deepEqual(cdp.pageErrors, [], 'Unexpected browser page errors: ' + cdp.pageErrors.join('; '));
    console.log(`Verified real-browser PWA sync against live serve-v2 (${finalTreeSize} leaves incl. 5 join_gate + 1 claim_gate Groth16 proofs, SW ${buildResult.shellName})`);
  } finally {
    if (cdp) await cdp.close();
    if (pwaServer) {
      pwaServer.closeAllConnections?.();
      await new Promise(res => pwaServer.close(res));
    }
    if (coordChild?.pid && coordChild.exitCode === null && coordChild.signalCode === null) {
      const closed = once(coordChild, 'close');
      killCoord?.('SIGKILL');
      await closed;
    }
    rmSync(work, { recursive: true, force: true, maxRetries: 5 });
  }
}

await main();
