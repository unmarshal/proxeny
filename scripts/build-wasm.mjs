import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { gzipSync } from 'node:zlib';

const MAX_GZIP_BYTES = 550 * 1024;
const ROOT = resolve(new URL('..', import.meta.url).pathname);
const TARGET_DIR = process.env.CARGO_TARGET_DIR
  ? resolve(ROOT, process.env.CARGO_TARGET_DIR)
  : resolve(ROOT, 'target');
const OUT_DIR = resolve(TARGET_DIR, 'wasm-pkg');
const RAW_WASM = resolve(
  TARGET_DIR,
  'wasm32-unknown-unknown/wasm-release/proxeny_core_wasm.wasm',
);
const PKG_WASM = resolve(OUT_DIR, 'proxeny_core_wasm_bg.wasm');

const cargoHome = process.env.CARGO_HOME
  ? resolve(process.env.CARGO_HOME)
  : resolve(homedir(), '.cargo');
const sysroot = execFileSync('rustc', ['--print', 'sysroot'], { encoding: 'utf8' }).trim();
// rustc applies the last matching --remap-path-prefix, so list least-specific prefixes first
// and ROOT last so checkouts anywhere under $HOME always remap identically to /proxeny.
const remapFlags = [
  `--remap-path-prefix=${homedir()}=/home`,
  `--remap-path-prefix=${cargoHome}=/cargo`,
];
const registrySrc = join(cargoHome, 'registry', 'src');
if (existsSync(registrySrc)) {
  for (const entry of readdirSync(registrySrc, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      remapFlags.push(`--remap-path-prefix=${join(registrySrc, entry.name)}=/cargo-vendor`);
    }
  }
}
remapFlags.push(`--remap-path-prefix=${sysroot}=/rustc-sysroot`);
remapFlags.push(`--remap-path-prefix=${ROOT}=/proxeny`);
const rustflags = [process.env.RUSTFLAGS, ...remapFlags].filter(Boolean).join(' ');

// Remove stale artifacts first so a failed build cannot leave yesterday's .wasm behind.
rmSync(RAW_WASM, { force: true });
rmSync(OUT_DIR, { recursive: true, force: true });
mkdirSync(OUT_DIR, { recursive: true });

execFileSync(
  'cargo',
  [
    'build',
    '--locked',
    '--profile',
    'wasm-release',
    '--target',
    'wasm32-unknown-unknown',
    '-p',
    'proxeny-core-wasm',
  ],
  { cwd: ROOT, stdio: 'inherit', env: { ...process.env, RUSTFLAGS: rustflags } },
);

execFileSync(
  'wasm-bindgen',
  ['--target', 'web', '--out-dir', OUT_DIR, RAW_WASM],
  { cwd: ROOT, stdio: 'inherit' },
);

execFileSync(
  'wasm-opt',
  [
    '-Oz',
    '--enable-bulk-memory',
    '--enable-nontrapping-float-to-int',
    '--enable-sign-ext',
    '--enable-mutable-globals',
    '--enable-reference-types',
    '--enable-multivalue',
    '-o',
    PKG_WASM,
    PKG_WASM,
  ],
  { cwd: ROOT, stdio: 'inherit' },
);

const optimized = readFileSync(PKG_WASM);
const gzipped = gzipSync(optimized, { level: 9 });
const sha256 = createHash('sha256').update(optimized).digest('hex');

console.log(
  JSON.stringify({
    path: PKG_WASM,
    rawBytes: optimized.length,
    gzipBytes: gzipped.length,
    sha256,
  }),
);

if (gzipped.length > MAX_GZIP_BYTES) {
  throw new Error(
    `WASM gzip size ${gzipped.length} exceeds 550 KiB cap (${MAX_GZIP_BYTES} bytes)`,
  );
}

const PIN_PATH = resolve(ROOT, 'nix/wasm-core.sha256');
if (process.env.PROXENY_ALLOW_UNPINNED_WASM !== '1') {
  const expectedSha256 = (
    process.env.PROXENY_EXPECTED_WASM_SHA256 ?? readFileSync(PIN_PATH, 'utf8')
  ).trim();
  if (!/^[0-9a-f]{64}$/.test(expectedSha256)) {
    throw new Error(`Invalid pinned WASM SHA-256 in ${PIN_PATH}: ${expectedSha256}`);
  }
  if (sha256 !== expectedSha256) {
    throw new Error(`WASM SHA-256 mismatch: expected ${expectedSha256}, got ${sha256}`);
  }
}
