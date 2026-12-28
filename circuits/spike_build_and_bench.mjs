import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import { mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';

import { sha512 } from '@noble/hashes/sha2.js';
import { utf8ToBytes } from '@noble/hashes/utils.js';
import { LeanIMT } from '@zk-kit/lean-imt';
import { poseidon2 } from 'poseidon-lite/poseidon2';
import { poseidon3 } from 'poseidon-lite/poseidon3';
import { poseidon4 } from 'poseidon-lite/poseidon4';
import { poseidon5 } from 'poseidon-lite/poseidon5';
import * as snarkjs from 'snarkjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const BUILD_DIR = path.join(__dirname, 'build');
const PTAU_DIR = path.join(__dirname, '.ptau');
const LEGACY_PTAU_PATH = path.join(PTAU_DIR, 'powersOfTau28_hez_final_14.ptau');
const PTAU_PATH = path.join(PTAU_DIR, 'ppot_0080_14.ptau');
const PTAU_URL = 'https://pse-trusted-setup-ppot.s3.eu-central-1.amazonaws.com/pot28_0080/ppot_0080_14.ptau';
const PTAU_SHA256 = '3ca1149e9349b22b0ee0649399cfb787677129b7b1189d1899fc0d615d9583db';
const PHASE2_BEACON_HEX = '0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20';
const SNARKJS_CLI = path.join(ROOT, 'node_modules/snarkjs/build/cli.cjs');

const POT14_LIMIT = 16384;
const BN254_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

const TAG_DIR_ID = 1n;
const TAG_TERM_SK = 2n;
const TAG_BAN_TAG = 3n;
const TAG_LINK_TAG = 4n;
const TAG_CLAIM_NULLIFIER = 5n;
const TAG_EPOCH_COMM = 6n;
const TAG_NULLIFIER = 7n;

const canonical = value => utf8ToBytes(JSON.stringify(value));

function bytesToBigIntBE(bytes) {
  let acc = 0n;
  for (const byte of bytes) {
    acc = (acc << 8n) | BigInt(byte);
  }
  return acc;
}

function fieldHash(domainArray) {
  return bytesToBigIntBE(sha512(canonical(domainArray))) % BN254_R;
}

function sha256File(filePath) {
  return createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

function compileCircuit(circomPath, outDir) {
  fs.mkdirSync(outDir, { recursive: true });
  execFileSync(
    'circom',
    [
      circomPath,
      '--r1cs',
      '--wasm',
      '--sym',
      '--O2',
      '-l',
      path.join(ROOT, 'node_modules'),
      '-l',
      path.join(ROOT, 'node_modules/circomlib/circuits'),
      '-o',
      outDir,
    ],
    { cwd: ROOT, stdio: 'pipe' },
  );
  const base = path.basename(circomPath, '.circom');
  const r1csPath = path.join(outDir, `${base}.r1cs`);
  const infoText = execFileSync(process.execPath, [SNARKJS_CLI, 'r1cs', 'info', r1csPath], {
    cwd: ROOT,
    encoding: 'utf8',
  });
  const parseMetric = label => {
    const match = infoText.match(new RegExp(`# of ${label}:\\s+(\\d+)`));
    assert(match, `Missing ${label} in r1cs info for ${base}:\n${infoText}`);
    return Number(match[1]);
  };
  return {
    name: base,
    r1csPath,
    wasmPath: path.join(outDir, `${base}_js`, `${base}.wasm`),
    constraints: parseMetric('Constraints'),
    publicInputs: parseMetric('Public Inputs'),
    privateInputs: parseMetric('Private Inputs'),
    wires: parseMetric('Wires'),
  };
}

function checkCircomVersion() {
  const versionOutput = execFileSync('circom', ['--version'], { cwd: ROOT, encoding: 'utf8' }).trim();
  const match = versionOutput.match(/(\d+)\.(\d+)\.(\d+)/);
  assert(match, `Could not parse circom --version output: ${versionOutput}`);
  const [major, minor, patch] = match.slice(1).map(Number);
  const ok = major > 2 || (major === 2 && (minor > 1 || (minor === 1 && patch >= 5)));
  assert(ok, `circom >= 2.1.5 required, found ${versionOutput}`);
  return `${major}.${minor}.${patch}`;
}

function ensurePtau() {
  fs.mkdirSync(PTAU_DIR, { recursive: true });
  if (!fs.existsSync(PTAU_PATH) && fs.existsSync(LEGACY_PTAU_PATH)) {
    assert.equal(sha256File(LEGACY_PTAU_PATH), PTAU_SHA256, 'Legacy ptau file digest mismatch');
    fs.renameSync(LEGACY_PTAU_PATH, PTAU_PATH);
  }
  if (!fs.existsSync(PTAU_PATH)) {
    console.log(`Downloading PSE pot14 ptau from ${PTAU_URL}...`);
    const tmpPath = path.join(PTAU_DIR, `ppot_0080_14.ptau.tmp-${process.pid}`);
    try {
      execFileSync('curl', ['-fsSL', '-o', tmpPath, PTAU_URL], { stdio: 'inherit' });
      const actual = sha256File(tmpPath);
      assert.equal(actual, PTAU_SHA256, `Downloaded ptau sha256 mismatch: ${actual}`);
      fs.renameSync(tmpPath, PTAU_PATH);
    } finally {
      rmSync(tmpPath, { force: true });
    }
  }
  const sha256 = sha256File(PTAU_PATH);
  assert.equal(sha256, PTAU_SHA256, `Pinned ptau sha256 mismatch: ${sha256}`);
  const size = fs.statSync(PTAU_PATH).size;
  return { size, sha256 };
}

function setupZkey(circuit) {
  const zkey0Path = path.join(BUILD_DIR, `${circuit.name}.0000.zkey`);
  const zkey1Path = path.join(BUILD_DIR, `${circuit.name}.0001.zkey`);
  const zkeyPath = path.join(BUILD_DIR, `${circuit.name}.zkey`);
  const vkeyPath = path.join(BUILD_DIR, `${circuit.name}_vkey.json`);
  try {
    execFileSync(
      process.execPath,
      [SNARKJS_CLI, 'groth16', 'setup', circuit.r1csPath, PTAU_PATH, zkey0Path],
      { cwd: ROOT, stdio: 'pipe' },
    );
    execFileSync(
      process.execPath,
      [
        SNARKJS_CLI, 'zkey', 'contribute', zkey0Path, zkey1Path,
        '--name=proxeny-dev-c1', `-e=proxeny-v2-phase2-c1-${circuit.name}`,
      ],
      { cwd: ROOT, stdio: 'pipe' },
    );
    execFileSync(
      process.execPath,
      [
        SNARKJS_CLI, 'zkey', 'beacon', zkey1Path, zkeyPath,
        PHASE2_BEACON_HEX, '10', '--name=proxeny-dev-beacon',
      ],
      { cwd: ROOT, stdio: 'pipe' },
    );
    execFileSync(
      process.execPath,
      [SNARKJS_CLI, 'zkey', 'verify', circuit.r1csPath, PTAU_PATH, zkeyPath],
      { cwd: ROOT, stdio: 'pipe' },
    );
    execFileSync(
      process.execPath,
      [SNARKJS_CLI, 'zkey', 'export', 'verificationkey', zkeyPath, vkeyPath],
      { cwd: ROOT, stdio: 'pipe' },
    );
  } finally {
    rmSync(zkey0Path, { force: true });
    rmSync(zkey1Path, { force: true });
  }
  const vkey = JSON.parse(fs.readFileSync(vkeyPath, 'utf8'));
  assert.notEqual(
    JSON.stringify(vkey.vk_delta_2),
    JSON.stringify(vkey.vk_gamma_2),
    `${circuit.name} has degenerate delta_2 == gamma_2`,
  );
  const wasmBytes = fs.readFileSync(circuit.wasmPath);
  const zkeyBytes = fs.readFileSync(zkeyPath);
  return {
    zkeyPath,
    vkey,
    wasmRaw: wasmBytes.length,
    wasmGzip: gzipSync(wasmBytes).length,
    zkeyRaw: zkeyBytes.length,
    zkeyGzip: gzipSync(zkeyBytes).length,
  };
}

function measureChunk0AtCapacity(spec, bans, tmpDir) {
  const origText = fs.readFileSync(path.join(__dirname, spec.file), 'utf8');
  const patched = origText
    .replace('./lib/proxeny_v2.circom', path.join(__dirname, 'lib/proxeny_v2.circom'))
    .replace(spec.orig, `${spec.template}(16, ${bans});`);
  const probePath = path.join(tmpDir, `${spec.name}_b${bans}.circom`);
  fs.writeFileSync(probePath, patched);
  const info = compileCircuit(probePath, tmpDir);
  const totalRows = info.constraints + info.publicInputs;
  return { ...info, totalRows, fitsPot14: totalRows <= POT14_LIMIT };
}

function probeHeadroom() {
  const tmp = mkdtempSync(path.join(os.tmpdir(), 'proxeny-pot14-'));
  try {
    const specs = [
      { name: 'join_gate', file: 'join_gate.circom', template: 'JoinGate', orig: 'JoinGate(16, 16);' },
      { name: 'claim_gate', file: 'claim_gate.circom', template: 'ClaimGate', orig: 'ClaimGate(16, 16);' },
    ];
    const results = [];
    for (const s of specs) {
      let lo = 16;
      let hi = 48;
      let best = null;
      while (lo <= hi) {
        const mid = Math.floor((lo + hi) / 2);
        const m = measureChunk0AtCapacity(s, mid, tmp);
        if (m.fitsPot14) {
          best = { name: `${s.name}_max`, bans: mid, ...m };
          lo = mid + 1;
        } else {
          hi = mid - 1;
        }
      }
      assert(best, `No fitting ban capacity found for ${s.name}`);
      results.push(best);
      for (const bans of [20, 24]) {
        const m = measureChunk0AtCapacity(s, bans, tmp);
        results.push({ name: `${s.name}_b${bans}`, bans, ...m });
      }
    }
    return results;
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

function deriveEpochSecretAndCommitment(DHash, s, e) {
  const skE = poseidon4([TAG_TERM_SK, DHash, s, e]);
  const Ce = poseidon2([TAG_EPOCH_COMM, skE]);
  return { skE, Ce };
}

function padProofInputs(proof, maxDepth = 16) {
  const depth = proof.siblings.length;
  const siblings = [...proof.siblings];
  while (siblings.length < maxDepth) {
    siblings.push(0n);
  }
  return { depth: BigInt(depth), index: BigInt(proof.index), siblings };
}

function buildBanChunk(DHash, slots, entries) {
  const BAN_SENTINEL = fieldHash(['proxeny-empty-ban-slot-v2']);
  const packed_tag_nonce = new Array(slots).fill(0n);
  const banned_tag = new Array(slots).fill(BAN_SENTINEL);
  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i];
    if (entry) {
      packed_tag_nonce[i] = entry.nonce;
      banned_tag[i] = poseidon4([TAG_BAN_TAG, DHash, entry.secret, entry.nonce]);
    }
  }
  return { packed_tag_nonce, banned_tag };
}

async function expectConstraintReject(label, fn) {
  let rejected = false;
  try {
    await fn();
  } catch (err) {
    const msg = String(err?.message ?? err);
    assert(
      /Assert Failed|Constraint doesn't match|Error in template/i.test(msg),
      `Unexpected non-constraint error for ${label}: ${msg}`,
    );
    rejected = true;
  }
  assert(rejected, `Expected circuit constraint rejection for: ${label}`);
}

async function expectVerifyFalse(label, fn) {
  const res = await fn();
  assert.equal(res, false, `Expected verifier false for: ${label}`);
}

async function testHandEditedWitness(circuit, input) {
  const tmp = mkdtempSync(path.join(os.tmpdir(), 'proxeny-wtns-'));
  try {
    const validWtnsPath = path.join(tmp, 'valid.wtns');
    const tamperedWtnsPath = path.join(tmp, 'tampered.wtns');
    await snarkjs.wtns.calculate(input, circuit.wasmPath, validWtnsPath);
    execFileSync(
      process.execPath,
      [SNARKJS_CLI, 'wtns', 'check', circuit.r1csPath, validWtnsPath],
      { cwd: ROOT, stdio: 'pipe' },
    );
    const wtns = Buffer.from(fs.readFileSync(validWtnsPath));
    // Mutate a witness word in the second section (offset near end of file inside witness values).
    wtns[wtns.length - 64] ^= 0x01;
    fs.writeFileSync(tamperedWtnsPath, wtns);
    let failed = false;
    try {
      execFileSync(
        process.execPath,
        [SNARKJS_CLI, 'wtns', 'check', circuit.r1csPath, tamperedWtnsPath],
        { cwd: ROOT, stdio: 'pipe' },
      );
    } catch {
      failed = true;
    }
    assert(failed, `Hand-edited witness unexpectedly passed wtns check for ${circuit.name}`);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

async function medianMs(runs, fn) {
  const samples = [];
  for (let i = 0; i < runs; i += 1) {
    const t0 = performance.now();
    await fn();
    samples.push(performance.now() - t0);
  }
  samples.sort((a, b) => a - b);
  return samples[Math.floor(samples.length / 2)];
}

async function main() {
  const circomVersion = checkCircomVersion();
  console.log(`circom version: ${circomVersion}`);
  fs.mkdirSync(BUILD_DIR, { recursive: true });
  const ptau = ensurePtau();
  console.log(`pot14 ptau ready (${(ptau.size / (1024 * 1024)).toFixed(2)} MiB, sha256=${ptau.sha256.slice(0, 16)}...)`);

  const circuitFiles = [
    path.join(__dirname, 'join_gate.circom'),
    path.join(__dirname, 'claim_gate.circom'),
    path.join(__dirname, 'ban_chunk_gate.circom'),
    path.join(__dirname, 'member_gate.circom'),
  ];
  const artifacts = {};
  for (const file of circuitFiles) {
    const info = compileCircuit(file, BUILD_DIR);
    const totalRows = info.constraints + info.publicInputs;
    assert(
      totalRows <= POT14_LIMIT,
      `${info.name} has ${totalRows} rows (${info.constraints} + ${info.publicInputs}) > ${POT14_LIMIT}`,
    );
    const setup = setupZkey(info);
    artifacts[info.name] = { ...info, totalRows, ...setup };
  }

  const headroom = probeHeadroom();

  // --- Positive & Negative Soundness Suite ---
  const DHash = fieldHash(['proxeny-deployment-v2', 'spike.proxeny.example']);
  const s = 123456789012345678901234567890n;
  const bannedS = 987654321098765432109876543210n;
  const e = 7n;
  const linkNonce = 444555666n;
  const L = poseidon4([TAG_LINK_TAG, DHash, s, linkNonce]);
  const dirId = poseidon3([TAG_DIR_ID, DHash, s]);
  const { skE, Ce } = deriveEpochSecretAndCommitment(DHash, s, e);

  // Build LeanIMT R_e at sizes 1, 2, and 10
  for (const treeSize of [1, 2, 10]) {
    const rTree = new LeanIMT((a, b) => poseidon2([a, b]));
    rTree.insert(dirId);
    for (let i = 1; i < treeSize; i += 1) {
      rTree.insert(poseidon3([TAG_DIR_ID, DHash, BigInt(1000 + i)]));
    }
    const rProof = padProofInputs(rTree.generateProof(0));
    const chunk0 = buildBanChunk(DHash, 16, [
      { secret: bannedS, nonce: 111n },
      null, // tombstone slot
      { secret: bannedS + 1n, nonce: 222n },
    ]);
    const joinInput = {
      D_hash: DHash,
      e,
      R_e: rTree.root,
      C_e: Ce,
      L,
      packed_tag_nonce: chunk0.packed_tag_nonce,
      banned_tag: chunk0.banned_tag,
      s,
      link_nonce: linkNonce,
      r_depth: rProof.depth,
      r_index: rProof.index,
      r_siblings: rProof.siblings,
    };
    const { proof, publicSignals } = await snarkjs.groth16.fullProve(
      joinInput,
      artifacts.join_gate.wasmPath,
      artifacts.join_gate.zkeyPath,
    );
    assert(
      await snarkjs.groth16.verify(artifacts.join_gate.vkey, publicSignals, proof),
      `join_gate failed valid proof at treeSize=${treeSize}`,
    );

    if (treeSize === 10) {
      // Negative join_gate tests
      const bannedDir = poseidon3([TAG_DIR_ID, DHash, bannedS]);
      const bannedRTree = new LeanIMT((a, b) => poseidon2([a, b]));
      bannedRTree.insert(bannedDir);
      const bannedRProof = padProofInputs(bannedRTree.generateProof(0));
      const bannedComm = deriveEpochSecretAndCommitment(DHash, bannedS, e);
      const bannedL = poseidon4([TAG_LINK_TAG, DHash, bannedS, linkNonce]);
      await expectConstraintReject('join_gate banned secret slot 0', () =>
        snarkjs.groth16.fullProve(
          {
            ...joinInput,
            R_e: bannedRTree.root,
            C_e: bannedComm.Ce,
            L: bannedL,
            s: bannedS,
            r_depth: bannedRProof.depth,
            r_index: bannedRProof.index,
            r_siblings: bannedRProof.siblings,
          },
          artifacts.join_gate.wasmPath,
          artifacts.join_gate.zkeyPath,
        ),
      );
      const chunkSlot15 = buildBanChunk(
        DHash,
        16,
        Array.from({ length: 16 }, (_, idx) => (idx === 15 ? { secret: bannedS, nonce: 777n } : null)),
      );
      await expectConstraintReject('join_gate banned secret slot 15', () =>
        snarkjs.groth16.fullProve(
          {
            ...joinInput,
            R_e: bannedRTree.root,
            C_e: bannedComm.Ce,
            L: bannedL,
            s: bannedS,
            r_depth: bannedRProof.depth,
            r_index: bannedRProof.index,
            r_siblings: bannedRProof.siblings,
            ...chunkSlot15,
          },
          artifacts.join_gate.wasmPath,
          artifacts.join_gate.zkeyPath,
        ),
      );
      await expectConstraintReject('join_gate non-member directory_id', () =>
        snarkjs.groth16.fullProve(
          { ...joinInput, R_e: 99999999999n },
          artifacts.join_gate.wasmPath,
          artifacts.join_gate.zkeyPath,
        ),
      );
      await expectConstraintReject('join_gate wrong C_e', () =>
        snarkjs.groth16.fullProve(
          { ...joinInput, C_e: Ce + 1n },
          artifacts.join_gate.wasmPath,
          artifacts.join_gate.zkeyPath,
        ),
      );
      await expectConstraintReject('join_gate zero link_nonce', () =>
        snarkjs.groth16.fullProve(
          {
            ...joinInput,
            link_nonce: 0n,
            L: poseidon4([TAG_LINK_TAG, DHash, s, 0n]),
          },
          artifacts.join_gate.wasmPath,
          artifacts.join_gate.zkeyPath,
        ),
      );
      await expectConstraintReject('join_gate depth=17 root=0 exploit blocked', () =>
        snarkjs.groth16.fullProve(
          {
            ...joinInput,
            s: 0xdeadbeefn,
            R_e: 0n,
            C_e: deriveEpochSecretAndCommitment(DHash, 0xdeadbeefn, e).Ce,
            L: poseidon4([TAG_LINK_TAG, DHash, 0xdeadbeefn, linkNonce]),
            r_depth: 17n,
            r_index: 0n,
            r_siblings: Array(16).fill(0n),
          },
          artifacts.join_gate.wasmPath,
          artifacts.join_gate.zkeyPath,
        ),
      );
      await testHandEditedWitness(artifacts.join_gate, joinInput);
    }
  }

  // claim_gate tests (slot = 0 with kem_pub_field != 0, and slot = 1 with kem_pub_field == 0)
  const cTree = new LeanIMT((a, b) => poseidon2([a, b]));
  const cLeaves = [Ce];
  for (let i = 1; i < 8; i += 1) {
    cLeaves.push(deriveEpochSecretAndCommitment(DHash, BigInt(2000 + i), e).Ce);
  }
  cTree.insertMany(cLeaves);
  const cProof = padProofInputs(cTree.generateProof(0));
  const chunkClaim0 = buildBanChunk(DHash, 16, [{ secret: bannedS, nonce: 111n }, null]);
  const tagNonce = 909090n;
  const personaTag = poseidon4([TAG_BAN_TAG, DHash, s, tagNonce]);
  const personaPkField = fieldHash(['persona-pk-spike']) || 17n;
  const kemPubField = fieldHash(['kem-pub-spike']) || 19n;
  const null0 = poseidon5([TAG_CLAIM_NULLIFIER, DHash, s, e, 0n]);
  const claimInput0 = {
    D_hash: DHash,
    e,
    slot: 0n,
    merkle_root_e: cTree.root,
    tag_nonce: tagNonce,
    persona_tag: personaTag,
    persona_pk_field: personaPkField,
    kem_pub_field: kemPubField,
    nullifier: null0,
    L,
    packed_tag_nonce: chunkClaim0.packed_tag_nonce,
    banned_tag: chunkClaim0.banned_tag,
    s,
    link_nonce: linkNonce,
    c_depth: cProof.depth,
    c_index: cProof.index,
    c_siblings: cProof.siblings,
  };
  const claimRes0 = await snarkjs.groth16.fullProve(
    claimInput0,
    artifacts.claim_gate.wasmPath,
    artifacts.claim_gate.zkeyPath,
  );
  assert(
    await snarkjs.groth16.verify(artifacts.claim_gate.vkey, claimRes0.publicSignals, claimRes0.proof),
    'claim_gate slot=0 failed valid proof',
  );

  // Tamper public persona_pk_field (index 6 in publicSignals) & kem_pub_field (index 7)
  const tamperedPk = [...claimRes0.publicSignals];
  tamperedPk[6] = (BigInt(tamperedPk[6]) + 1n).toString();
  await expectVerifyFalse('claim_gate tampered persona_pk_field public signal', () =>
    snarkjs.groth16.verify(artifacts.claim_gate.vkey, tamperedPk, claimRes0.proof),
  );
  const tamperedKem = [...claimRes0.publicSignals];
  tamperedKem[7] = (BigInt(tamperedKem[7]) + 1n).toString();
  await expectVerifyFalse('claim_gate tampered kem_pub_field public signal', () =>
    snarkjs.groth16.verify(artifacts.claim_gate.vkey, tamperedKem, claimRes0.proof),
  );

  const null1 = poseidon5([TAG_CLAIM_NULLIFIER, DHash, s, e, 1n]);
  const claimInput1 = {
    ...claimInput0,
    slot: 1n,
    kem_pub_field: 0n,
    nullifier: null1,
  };
  const claimRes1 = await snarkjs.groth16.fullProve(
    claimInput1,
    artifacts.claim_gate.wasmPath,
    artifacts.claim_gate.zkeyPath,
  );
  assert(
    await snarkjs.groth16.verify(artifacts.claim_gate.vkey, claimRes1.publicSignals, claimRes1.proof),
    'claim_gate slot=1 failed valid proof',
  );

  await expectConstraintReject('claim_gate slot=2 rejected', () =>
    snarkjs.groth16.fullProve(
      {
        ...claimInput1,
        slot: 2n,
        nullifier: poseidon5([TAG_CLAIM_NULLIFIER, DHash, s, e, 2n]),
      },
      artifacts.claim_gate.wasmPath,
      artifacts.claim_gate.zkeyPath,
    ),
  );
  await expectConstraintReject('claim_gate slot=1 nonzero kem_pub_field rejected', () =>
    snarkjs.groth16.fullProve(
      { ...claimInput1, kem_pub_field: kemPubField },
      artifacts.claim_gate.wasmPath,
      artifacts.claim_gate.zkeyPath,
    ),
  );
  await expectConstraintReject('claim_gate zero tag_nonce rejected', () =>
    snarkjs.groth16.fullProve(
      {
        ...claimInput0,
        tag_nonce: 0n,
        persona_tag: poseidon4([TAG_BAN_TAG, DHash, s, 0n]),
      },
      artifacts.claim_gate.wasmPath,
      artifacts.claim_gate.zkeyPath,
    ),
  );
  await expectConstraintReject('claim_gate wrong nullifier rejected', () =>
    snarkjs.groth16.fullProve(
      { ...claimInput0, nullifier: null0 + 1n },
      artifacts.claim_gate.wasmPath,
      artifacts.claim_gate.zkeyPath,
    ),
  );
  await expectConstraintReject('claim_gate depth=17 root=0 exploit blocked', () =>
    snarkjs.groth16.fullProve(
      {
        ...claimInput0,
        s: 0xdeadbeefn,
        merkle_root_e: 0n,
        persona_tag: poseidon4([TAG_BAN_TAG, DHash, 0xdeadbeefn, tagNonce]),
        nullifier: poseidon5([TAG_CLAIM_NULLIFIER, DHash, 0xdeadbeefn, e, 0n]),
        L: poseidon4([TAG_LINK_TAG, DHash, 0xdeadbeefn, linkNonce]),
        c_depth: 17n,
        c_index: 0n,
        c_siblings: Array(16).fill(0n),
      },
      artifacts.claim_gate.wasmPath,
      artifacts.claim_gate.zkeyPath,
    ),
  );
  await testHandEditedWitness(artifacts.claim_gate, claimInput0);

  // ban_chunk_gate tests (32 slots sharing link tag L)
  const chunk32 = buildBanChunk(DHash, 32, [
    { secret: bannedS, nonce: 111n },
    null,
    ...Array.from({ length: 29 }, () => null),
    { secret: bannedS, nonce: 999n },
  ]);
  const banInput = {
    D_hash: DHash,
    L,
    packed_tag_nonce: chunk32.packed_tag_nonce,
    banned_tag: chunk32.banned_tag,
    s,
    link_nonce: linkNonce,
  };
  const banRes = await snarkjs.groth16.fullProve(
    banInput,
    artifacts.ban_chunk_gate.wasmPath,
    artifacts.ban_chunk_gate.zkeyPath,
  );
  assert(
    await snarkjs.groth16.verify(artifacts.ban_chunk_gate.vkey, banRes.publicSignals, banRes.proof),
    'ban_chunk_gate valid proof failed',
  );
  await expectConstraintReject('ban_chunk_gate banned secret in slot 31 rejected', () =>
    snarkjs.groth16.fullProve(
      {
        ...banInput,
        s: bannedS,
        L: poseidon4([TAG_LINK_TAG, DHash, bannedS, linkNonce]),
      },
      artifacts.ban_chunk_gate.wasmPath,
      artifacts.ban_chunk_gate.zkeyPath,
    ),
  );
  await expectConstraintReject('ban_chunk_gate mismatched L rejected', () =>
    snarkjs.groth16.fullProve(
      { ...banInput, L: L + 1n },
      artifacts.ban_chunk_gate.wasmPath,
      artifacts.ban_chunk_gate.zkeyPath,
    ),
  );
  await testHandEditedWitness(artifacts.ban_chunk_gate, banInput);

  // Verify forged proofs using vk_alpha_1 / vk_beta_2 fail against all contributed Phase-2 keys
  for (const [name, pubSignals] of [
    ['join_gate', joinRes0PublicSignals(DHash, e, cTree.root, Ce, L, chunkClaim0)],
    ['claim_gate', claimRes0.publicSignals],
    ['ban_chunk_gate', banRes.publicSignals],
  ]) {
    const vk = artifacts[name].vkey;
    const forgedProof = {
      pi_a: vk.vk_alpha_1,
      pi_b: vk.vk_beta_2,
      pi_c: ['1', '2', '1'],
      protocol: 'groth16',
      curve: 'bn128',
    };
    await expectVerifyFalse(`${name} forged degenerate proof rejected`, () =>
      snarkjs.groth16.verify(vk, pubSignals, forgedProof),
    );
  }

  // --- Hash-Only MemberGate Soundness & Interop ---
  const memberProof = padProofInputs(cTree.generateProof(0));
  const memberMsg = fieldHash(['proxeny-v2-message']);
  const memberScope = fieldHash(['proxeny-v2-scope']);
  const memberNullifier = poseidon3([TAG_NULLIFIER, memberScope, skE]);
  const memberInput = {
    merkle_tree_root: cTree.root,
    nullifier: memberNullifier,
    message: memberMsg,
    scope: memberScope,
    sk_e: skE,
    depth: memberProof.depth,
    index: memberProof.index,
    siblings: memberProof.siblings,
  };
  const memberRes = await snarkjs.groth16.fullProve(
    memberInput,
    artifacts.member_gate.wasmPath,
    artifacts.member_gate.zkeyPath,
  );
  assert(
    await snarkjs.groth16.verify(artifacts.member_gate.vkey, memberRes.publicSignals, memberRes.proof),
    'member_gate valid proof failed',
  );
  await expectVerifyFalse('member_gate tampered message rejected', () =>
    snarkjs.groth16.verify(
      artifacts.member_gate.vkey,
      [String(cTree.root), String(memberNullifier), String(memberMsg + 1n), String(memberScope)],
      memberRes.proof,
    ),
  );
  await expectConstraintReject('member_gate wrong nullifier rejected', () =>
    snarkjs.groth16.fullProve(
      { ...memberInput, nullifier: memberNullifier + 1n },
      artifacts.member_gate.wasmPath,
      artifacts.member_gate.zkeyPath,
    ),
  );
  await expectConstraintReject('member_gate wrong root rejected', () =>
    snarkjs.groth16.fullProve(
      { ...memberInput, merkle_tree_root: cTree.root + 1n },
      artifacts.member_gate.wasmPath,
      artifacts.member_gate.zkeyPath,
    ),
  );
  await expectConstraintReject('member_gate wrong sk_e rejected', () =>
    snarkjs.groth16.fullProve(
      { ...memberInput, sk_e: skE + 1n },
      artifacts.member_gate.wasmPath,
      artifacts.member_gate.zkeyPath,
    ),
  );
  await expectConstraintReject('member_gate tampered sibling rejected', () => {
    const badSiblings = [...memberInput.siblings];
    badSiblings[0] = badSiblings[0] + 1n;
    return snarkjs.groth16.fullProve(
      { ...memberInput, siblings: badSiblings },
      artifacts.member_gate.wasmPath,
      artifacts.member_gate.zkeyPath,
    );
  });
  await expectConstraintReject('member_gate depth=17 root=0 exploit blocked', () =>
    snarkjs.groth16.fullProve(
      {
        ...memberInput,
        merkle_tree_root: 0n,
        depth: 17n,
        index: 0n,
        siblings: Array(16).fill(0n),
      },
      artifacts.member_gate.wasmPath,
      artifacts.member_gate.zkeyPath,
    ),
  );
  await testHandEditedWitness(artifacts.member_gate, memberInput);
  await expectVerifyFalse('member_gate forged degenerate proof rejected', () =>
    snarkjs.groth16.verify(artifacts.member_gate.vkey, memberRes.publicSignals, {
      pi_a: artifacts.member_gate.vkey.vk_alpha_1,
      pi_b: artifacts.member_gate.vkey.vk_beta_2,
      pi_c: ['1', '2', '1'],
      protocol: 'groth16',
      curve: 'bn128',
    }),
  );
  console.log('Hash-only member_gate soundness & interop: PASS');

  // --- Latency Benchmark (median of 5 runs) ---
  const bench = {};
  const benchInputs = {
    join_gate: (() => {
      const rTree = new LeanIMT((a, b) => poseidon2([a, b]));
      rTree.insertMany(Array.from({ length: 16 }, (_, i) => (i === 0 ? dirId : poseidon3([TAG_DIR_ID, DHash, BigInt(100 + i)]))));
      const p = padProofInputs(rTree.generateProof(0));
      const ch = buildBanChunk(DHash, 16, []);
      return { D_hash: DHash, e, R_e: rTree.root, C_e: Ce, L, ...ch, s, link_nonce: linkNonce, r_depth: p.depth, r_index: p.index, r_siblings: p.siblings };
    })(),
    claim_gate: claimInput0,
    ban_chunk_gate: banInput,
    member_gate: memberInput,
  };

  const circuitNames = ['join_gate', 'claim_gate', 'ban_chunk_gate', 'member_gate'];
  for (const name of circuitNames) {
    const a = artifacts[name];
    let latest;
    const proveMs = await medianMs(5, async () => {
      latest = await snarkjs.groth16.fullProve(benchInputs[name], a.wasmPath, a.zkeyPath);
    });
    const verifyMs = await medianMs(5, async () => {
      assert(await snarkjs.groth16.verify(a.vkey, latest.publicSignals, latest.proof));
    });
    bench[name] = { proveMs, verifyMs };
  }

  console.log('\n### 4-Circuit Hash-Only Measurements (`pot14`, limit 16,384)\n');
  console.log('| Circuit | Public | Private | Constraints | Limit Margin | WASM gzip | zkey gzip | Prove (median) | Verify (median) |');
  console.log('|---|---:|---:|---:|---:|---:|---:|---:|---:|');
  let totalGzip = 0;
  for (const name of circuitNames) {
    const a = artifacts[name];
    const b = bench[name];
    totalGzip += a.wasmGzip + a.zkeyGzip;
    console.log(
      `| \`${name}\` | ${a.publicInputs} | ${a.privateInputs} | ${a.constraints} | ${POT14_LIMIT - a.constraints} | ${(a.wasmGzip / 1024).toFixed(1)} KiB | ${(a.zkeyGzip / (1024 * 1024)).toFixed(2)} MiB | ${b.proveMs.toFixed(1)} ms | ${b.verifyMs.toFixed(1)} ms |`,
    );
  }
  console.log(`\nTotal 4-circuit prover bundle (gzipped WASM + zkey): ${(totalGzip / (1024 * 1024)).toFixed(2)} MiB`);

  console.log('\n### Chunk-0 Ban Capacity Headroom Probes (`pot14`, limit 16,384)\n');
  for (const h of headroom) {
    console.log(`- ${h.name} (bans=${h.bans}): ${h.constraints} constraints + ${h.publicInputs} public = ${h.totalRows} rows (fits=${h.fitsPot14}, delta=${POT14_LIMIT - h.totalRows})`);
  }

  const report = {
    circomVersion,
    ptau: { filename: 'ppot_0080_14.ptau', sizeBytes: ptau.size, sha256: ptau.sha256 },
    totalGzipBytes: totalGzip,
    circuits: Object.fromEntries(
      circuitNames.map(name => {
        const a = artifacts[name];
        const b = bench[name];
        return [name, {
          constraints: a.constraints,
          publicInputs: a.publicInputs,
          privateInputs: a.privateInputs,
          totalRows: a.totalRows,
          margin: POT14_LIMIT - a.totalRows,
          wasmGzipBytes: a.wasmGzip,
          zkeyGzipBytes: a.zkeyGzip,
          wasmSha256: sha256File(a.wasmPath),
          zkeySha256: sha256File(a.zkeyPath),
          proveMedianMs: Number(b.proveMs.toFixed(1)),
          verifyMedianMs: Number(b.verifyMs.toFixed(1)),
          vkeySha256: createHash('sha256').update(JSON.stringify(a.vkey)).digest('hex'),
        }];
      }),
    ),
    headroom: headroom.map(({ name, bans, constraints, publicInputs, totalRows, fitsPot14 }) => ({
      name, bans, constraints, publicInputs, totalRows, fitsPot14,
    })),
  };
  fs.writeFileSync(path.join(__dirname, 'spike_report.json'), JSON.stringify(report, null, 2) + '\n');
}

function joinRes0PublicSignals(DHash, e, root, Ce, L, chunk0) {
  return [DHash, e, root, Ce, L, ...chunk0.packed_tag_nonce, ...chunk0.banned_tag].map(String);
}

await main();
process.exit(0);
