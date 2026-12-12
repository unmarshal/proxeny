import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, posix, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ArtifactKind, contentAddressedArtifactPath, parseV2CommunityConfig } from '../sdk/v2/config.mjs';
import { DEFAULT_ARTIFACT_MANIFEST } from '../sdk/v2/prover.mjs';
import { parsePinnedWasmSha256, resolveHostNixSystem } from '../sdk/v2/wasm_pin.mjs';
import { renderServiceWorker, validateThemeAssetPath, validateThemeCss } from './theme.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const staticFiles = ['index.html', 'style.css', 'community.json', 'manifest.webmanifest', 'icon-192.png', 'icon-512.png'];
const sha256Hex = bytes => createHash('sha256').update(bytes).digest('hex');

const SHELL_CONTENT_TYPES = new Map([
  ['index.html', 'text/html; charset=utf-8'],
  ['style.css', 'text/css; charset=utf-8'],
  ['member.js', 'text/javascript; charset=utf-8'],
  ['manifest.webmanifest', 'application/manifest+json'],
  ['icon-192.png', 'image/png'],
  ['icon-512.png', 'image/png'],
  ['.js', 'text/javascript; charset=utf-8'],
  ['.wasm', 'application/wasm'],
  ['.svg', 'image/svg+xml'],
  ['.png', 'image/png'],
  ['.ico', 'image/x-icon'],
  ['.webp', 'image/webp'],
  ['.jpg', 'image/jpeg'],
  ['.jpeg', 'image/jpeg'],
]);

function shellContentType(relPath, themeMimeByPath) {
  if (themeMimeByPath.has(relPath)) return themeMimeByPath.get(relPath);
  if (SHELL_CONTENT_TYPES.has(relPath)) return SHELL_CONTENT_TYPES.get(relPath);
  const dot = relPath.lastIndexOf('.');
  if (dot >= 0 && SHELL_CONTENT_TYPES.has(relPath.slice(dot).toLowerCase())) {
    return SHELL_CONTENT_TYPES.get(relPath.slice(dot).toLowerCase());
  }
  throw new Error('Unknown Content-Type for shell asset: ' + relPath);
}

const SHA256_HEX_RE = /^[0-9a-f]{64}$/u;

function resolveWasmCoreArtifacts({ wasmPkgDir, expectedWasmSha256, pwaDir }) {
  const targetDir = process.env.CARGO_TARGET_DIR
    ? resolve(root, process.env.CARGO_TARGET_DIR)
    : resolve(root, 'target');
  const pkgDir = wasmPkgDir
    ?? (process.env.PROXENY_WASM_PKG_DIR ? resolve(process.env.PROXENY_WASM_PKG_DIR) : resolve(targetDir, 'wasm-pkg'));
  const expected = (
    expectedWasmSha256
    ?? process.env.PROXENY_EXPECTED_WASM_SHA256
    ?? parsePinnedWasmSha256(readFileSync(resolve(root, 'nix/wasm-core.sha256'), 'utf8'), {
      hostSystem: resolveHostNixSystem(process),
    })
  ).trim();
  if (!SHA256_HEX_RE.test(expected)) {
    throw new Error('Invalid pinned WASM core SHA-256: ' + expected);
  }
  const wasmSource = resolve(pkgDir, 'proxeny_core_wasm_bg.wasm');
  const glueSource = resolve(pkgDir, 'proxeny_core_wasm.js');
  if (!existsSync(wasmSource) || !existsSync(glueSource)) {
    throw new Error('Missing proxeny-core-wasm artifacts in ' + pkgDir + '; run just wasm-build');
  }
  const wasmBytes = readFileSync(wasmSource);
  const actualSha256 = sha256Hex(wasmBytes);
  if (actualSha256 !== expected) {
    throw new Error(`WASM core SHA-256 mismatch: expected ${expected}, got ${actualSha256}`);
  }
  for (const entry of readdirSync(pwaDir, { withFileTypes: true })) {
    if (entry.isFile() && /^proxeny-core-wasm-[0-9a-f]{16}\.(?:wasm|js)$/u.test(entry.name)) {
      rmSync(resolve(pwaDir, entry.name), { force: true });
    }
  }
  const wasmRel = `proxeny-core-wasm-${expected.slice(0, 16)}.wasm`;
  writeFileSync(resolve(pwaDir, wasmRel), wasmBytes);
  return {
    wasmRel,
    wasmSha256: expected,
    wasmUrl: './' + wasmRel,
    glueSource,
  };
}

function findV2CircuitFile(dir, circuit, kind) {
  const candidates = kind === 'wasm'
    ? [resolve(dir, circuit + '_js', circuit + '.wasm'), resolve(dir, circuit + '.wasm')]
    : [resolve(dir, circuit + '.zkey')];
  return candidates.find(candidate => existsSync(candidate));
}

async function resolveSemaphoreArtifacts({ artifactDirectory, pwaDir, zkEntries }) {
  for (const kind of ['wasm', 'zkey']) {
    const sourceFile = `semaphore-16.${kind}`;
    // Always verify against the immutable SDK-pinned DEFAULT_ARTIFACT_MANIFEST.
    const expected = DEFAULT_ARTIFACT_MANIFEST['semaphore-16'][kind];
    const cached = resolve(artifactDirectory ?? resolve(root, 'pwa/artifacts'), sourceFile);
    let bytes;
    if (artifactDirectory !== undefined || existsSync(cached)) {
      bytes = readFileSync(cached);
    } else {
      const response = await fetch('https://snark-artifacts.pse.dev/semaphore/4.13.0/' + sourceFile);
      if (!response.ok) throw new Error('Artifact download failed for ' + sourceFile);
      bytes = new Uint8Array(await response.arrayBuffer());
    }
    if (sha256Hex(bytes) !== expected) throw new Error('Artifact SHA-256 mismatch for ' + sourceFile);
    if (artifactDirectory === undefined && !existsSync(cached)) {
      mkdirSync(resolve(root, 'pwa/artifacts'), { recursive: true });
      writeFileSync(cached, bytes);
    }
    const contentType = kind === 'wasm' ? 'application/wasm' : 'application/octet-stream';

    const pinnedRel = contentAddressedArtifactPath(
      'semaphore-16',
      kind === 'wasm' ? ArtifactKind.Wasm : ArtifactKind.Zkey,
      expected,
    );
    const pinnedDest = resolve(pwaDir, pinnedRel.slice(2));
    mkdirSync(dirname(pinnedDest), { recursive: true });
    writeFileSync(pinnedDest, bytes);
    zkEntries[pinnedRel] = { sha256: expected, contentType };
  }
}

function stageV2Circuits({ v2CircuitsDir, pwaDir, required, zkEntries }) {
  for (const circuit of ['join_gate', 'claim_gate', 'ban_chunk_gate']) {
    for (const kind of ['wasm', 'zkey']) {
      // Always verify against the immutable SDK-pinned DEFAULT_ARTIFACT_MANIFEST.
      const expected = DEFAULT_ARTIFACT_MANIFEST[circuit][kind];
      const source = v2CircuitsDir ? findV2CircuitFile(v2CircuitsDir, circuit, kind) : undefined;
      if (!source) {
        if (required) {
          throw new Error(`Missing required v2 circuit artifact ${circuit}.${kind} in ${v2CircuitsDir ?? 'unset'}`);
        }
        continue;
      }
      const bytes = readFileSync(source);
      if (sha256Hex(bytes) !== expected) {
        throw new Error(`Artifact SHA-256 mismatch for ${circuit}.${kind}`);
      }
      const pinnedRel = contentAddressedArtifactPath(
        circuit,
        kind === 'wasm' ? ArtifactKind.Wasm : ArtifactKind.Zkey,
        expected,
      );
      const dest = resolve(pwaDir, pinnedRel.slice(2));
      mkdirSync(dirname(dest), { recursive: true });
      writeFileSync(dest, bytes);
      zkEntries[pinnedRel] = {
        sha256: expected,
        contentType: kind === 'wasm' ? 'application/wasm' : 'application/octet-stream',
      };
    }
  }
}

function escapeHtml(value) {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

/** Rewrite static shell chrome metadata (<title>, iOS web-app title, manifest) for the configured community. */
export function applyBrandingToChrome({ indexHtml, manifestText, communityName }) {
  const escapedName = escapeHtml(communityName);
  const nextIndexHtml = indexHtml
    .replace(/<title>[^<]*<\/title>/u, '<title>' + escapedName + '</title>')
    .replace(
      /<meta name="apple-mobile-web-app-title" content="[^"]*">/u,
      '<meta name="apple-mobile-web-app-title" content="' + escapedName + '">',
    );
  const webManifest = JSON.parse(manifestText);
  webManifest.name = communityName;
  webManifest.short_name = communityName.slice(0, 24);
  return {
    indexHtml: nextIndexHtml,
    manifestText: JSON.stringify(webManifest, null, 2) + '\n',
  };
}

const REQUIRED_APP_FILES = Object.freeze(['index.html', 'style.css', 'browser.mjs']);

function resolveAppSource(appDir) {
  const defaultRoot = resolve(root, 'pwa');
  if (appDir == null || appDir === '') {
    return {
      sourceRoot: defaultRoot,
      browserEntryPath: resolve(defaultRoot, 'browser.mjs'),
    };
  }
  if (!existsSync(appDir)) {
    throw new Error('App directory does not exist: ' + appDir);
  }
  const realAppDir = realpathSync(appDir);
  for (const requiredFile of REQUIRED_APP_FILES) {
    if (!existsSync(resolve(realAppDir, requiredFile))) {
      throw new Error(`App directory missing required file: ${requiredFile}`);
    }
  }
  return {
    sourceRoot: realAppDir,
    browserEntryPath: resolve(realAppDir, 'browser.mjs'),
  };
}

function bundle(args) {
  const candidates = [...new Set([
    process.env.ROLLDOWN_BIN ?? 'rolldown', 'rolldown', resolve(root, 'node_modules/.bin/rolldown'),
  ])];
  for (const [index, binary] of candidates.entries()) {
    try {
      execFileSync(binary, args, { cwd: root, stdio: 'inherit' });
      return;
    } catch (error) {
      // Only a missing executable permits fallback; compilation failures must surface.
      if (error.code !== 'ENOENT') throw error;
      if (index === candidates.length - 1) throw error;
    }
  }
}

function collectThemeFiles(themeRoot) {
  if (!existsSync(themeRoot)) {
    throw new Error('Theme directory does not exist: ' + themeRoot);
  }
  const realRoot = realpathSync(themeRoot);
  const files = [];
  function walk(currentDir, relativeDir) {
    const entries = readdirSync(currentDir, { withFileTypes: true })
      .sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const fullPath = resolve(currentDir, entry.name);
      const realEntry = realpathSync(fullPath);
      if (realEntry !== realRoot && !realEntry.startsWith(realRoot + '/')) {
        throw new Error('Theme path escapes theme directory: ' + fullPath);
      }
      const relativePath = relativeDir ? posix.join(relativeDir, entry.name) : entry.name;
      if (entry.isDirectory()) {
        walk(fullPath, relativePath);
      } else if (entry.isFile() || entry.isSymbolicLink()) {
        const validated = validateThemeAssetPath(relativePath);
        files.push({ fullPath: realEntry, ...validated });
      }
    }
  }
  walk(realRoot, '');
  if (!files.some(file => file.path === 'tokens.css')) {
    throw new Error('Theme directory must contain tokens.css at its root: ' + themeRoot);
  }
  return files;
}

function parseCliArgs(argv) {
  const options = {};
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    const value = argv[i + 1];
    if (flag === '--app' && value) {
      options.appDir = resolve(value);
      i += 1;
    } else if (flag === '--theme' && value) {
      options.themeDir = resolve(value);
      i += 1;
    } else if (flag === '--out' && value) {
      options.pwaDir = resolve(value);
      i += 1;
    } else if (flag === '--community' && value) {
      options.communityJsonPath = resolve(value);
      i += 1;
    } else if (flag === '--enable-v2') {
      options.enableV2Pwa = true;
    } else if (flag === '--disable-v2') {
      options.enableV2Pwa = false;
    } else {
      throw new Error('Unknown or incomplete argument: ' + flag);
    }
  }
  return options;
}

export async function build({
  pwaDir = resolve(root, 'pwa/dist'),
  appDir = process.env.PROXENY_APP_DIR ?? null,
  themeDir = process.env.PROXENY_THEME_DIR ?? resolve(root, 'pwa/theme'),
  communityJsonPath = process.env.PROXENY_COMMUNITY_JSON,
  v2CircuitsDir = process.env.PROXENY_V2_CIRCUITS ?? resolve(root, 'circuits/build'),
  requireV2Circuits = Boolean(communityJsonPath),
  wasmPkgDir,
  expectedWasmSha256,
  enableV2Pwa = process.env.PROXENY_ENABLE_V2_PWA !== '0',
} = {}) {
  const appSource = resolveAppSource(appDir);
  mkdirSync(pwaDir, { recursive: true });
  mkdirSync(resolve(pwaDir, 'artifacts'), { recursive: true });
  const artifactDirectory = process.env.PROXENY_ZK_ARTIFACTS;
  const wasmCore = resolveWasmCoreArtifacts({ wasmPkgDir, expectedWasmSha256, pwaDir });
  for (const file of staticFiles) {
    const destination = resolve(pwaDir, file);
    if (file === 'community.json' && communityJsonPath) {
      writeFileSync(destination, readFileSync(communityJsonPath));
    } else if (file !== 'community.json' || !existsSync(destination)) {
      const appCandidate = resolve(appSource.sourceRoot, file);
      const sourceFile = existsSync(appCandidate) ? appCandidate : resolve(root, 'pwa', file);
      // Generated files must remain writable even when the source is in the Nix store.
      writeFileSync(destination, readFileSync(sourceFile));
    }
  }
  const config = parseV2CommunityConfig(JSON.parse(readFileSync(resolve(pwaDir, 'community.json'), 'utf8')));
  const { communityName, branding } = config;
  const zkEntries = {};
  await resolveSemaphoreArtifacts({
    artifactDirectory,
    pwaDir,
    zkEntries,
  });
  stageV2Circuits({
    v2CircuitsDir,
    pwaDir,
    required: requireV2Circuits,
    zkEntries,
  });
  const indexPath = resolve(pwaDir, 'index.html');
  const manifestPath = resolve(pwaDir, 'manifest.webmanifest');
  const brandedChrome = applyBrandingToChrome({
    indexHtml: readFileSync(indexPath, 'utf8'),
    manifestText: readFileSync(manifestPath, 'utf8'),
    communityName,
  });
  writeFileSync(indexPath, brandedChrome.indexHtml);
  writeFileSync(manifestPath, brandedChrome.manifestText);

  const brandingRoot = communityJsonPath ? dirname(communityJsonPath) : resolve(root, 'pwa');
  const brandingShellFiles = [];
  for (const file of new Set([branding.favicon, branding.image].filter(Boolean))) {
    const candidate = resolve(brandingRoot, file);
    const source = existsSync(candidate) ? candidate : resolve(root, 'pwa', file);
    const destination = resolve(pwaDir, file);
    // Operators may supply branding directly in an existing deployment directory.
    if (!existsSync(source) && !existsSync(destination)) continue;
    if (existsSync(source)) {
      mkdirSync(dirname(destination), { recursive: true });
      writeFileSync(destination, readFileSync(source));
    }
    if (existsSync(destination)) brandingShellFiles.push(file.slice(2));
  }

  const themeOutputDir = resolve(pwaDir, 'theme');
  rmSync(themeOutputDir, { recursive: true, force: true });
  const themeFiles = collectThemeFiles(themeDir);
  const themeMimeByPath = new Map();
  for (const file of themeFiles) {
    const bytes = readFileSync(file.fullPath);
    if (file.path.endsWith('.css')) {
      validateThemeCss(bytes.toString('utf8'));
    }
    const rel = 'theme/' + file.path;
    themeMimeByPath.set(rel, file.mimeType);
    const destination = resolve(themeOutputDir, file.path);
    mkdirSync(dirname(destination), { recursive: true });
    writeFileSync(destination, bytes);
  }

  const entryDir = mkdtempSync(join(tmpdir(), 'proxeny-pwa-entry-'));
  try {
    const entryFile = join(entryDir, 'entry.mjs');
    const configFile = join(entryDir, 'rolldown.config.mjs');
    // Bundle wasm-bindgen glue statically into member.js so first-load browsers never fetch unverified glue JS.
    writeFileSync(
      entryFile,
      [
        `import * as bundledWasmBindings from ${JSON.stringify(wasmCore.glueSource)};`,
        `import { startPwa } from ${JSON.stringify(appSource.browserEntryPath)};`,
        'await startPwa({ bundledWasmBindings });',
        '',
      ].join('\n'),
    );
    writeFileSync(
      configFile,
      `export default ${JSON.stringify({
        input: entryFile,
        platform: 'browser',
        resolve: {
          alias: {
            '@proxeny/sdk': resolve(root, 'sdk'),
            '@proxeny/pwa': resolve(root, 'pwa'),
          },
          modules: ['node_modules', resolve(root, 'node_modules')],
        },
        transform: {
          define: {
            __PROXENY_WASM_URL__: JSON.stringify(wasmCore.wasmUrl),
            __PROXENY_WASM_SHA256__: JSON.stringify(wasmCore.wasmSha256),
            __PROXENY_V2_PWA_ENABLED__: JSON.stringify(Boolean(enableV2Pwa)),
          },
        },
        output: {
          file: resolve(pwaDir, 'member.js'),
          format: 'esm',
          minify: true,
          codeSplitting: false,
        },
      }, null, 2)};\n`,
    );
    bundle(['-c', configFile]);
  } finally {
    rmSync(entryDir, { recursive: true, force: true });
  }

  // Derive the service worker cache name and verified asset map from the built bytes.
  const shellHash = createHash('sha256');
  const shellFilePaths = [
    'index.html',
    'member.js',
    wasmCore.wasmRel,
    'style.css',
    'manifest.webmanifest',
    'icon-192.png',
    'icon-512.png',
    ...brandingShellFiles,
    ...themeFiles.map(file => 'theme/' + file.path),
  ].sort();
  const shellEntries = {};
  const shellDigests = {};
  for (const relPath of shellFilePaths) {
    const bytes = readFileSync(resolve(pwaDir, relPath));
    const sha256 = sha256Hex(bytes);
    const contentType = shellContentType(relPath, themeMimeByPath);
    shellHash.update(relPath + '\0');
    shellHash.update(bytes);
    shellEntries['./' + relPath] = { sha256, contentType };
    shellDigests['./' + relPath] = sha256;
  }
  shellEntries['./'] = shellEntries['./index.html'];
  shellDigests['./'] = shellDigests['./index.html'];
  const zkDigests = Object.fromEntries(Object.entries(zkEntries).map(([k, v]) => [k, v.sha256]));
  const shellName = 'proxeny-shell-' + shellHash.digest('hex').slice(0, 8);
  const swTemplate = readFileSync(resolve(root, 'pwa/sw.js'), 'utf8');
  const swRendered = renderServiceWorker(swTemplate, {
    shellName,
    shellEntries,
    zkEntries,
  });
  writeFileSync(resolve(pwaDir, 'sw.js'), swRendered);

  return { pwaDir, shellName, shellEntries, zkEntries, shellDigests, zkDigests, wasmCore };
}
if (import.meta.main) await build(parseCliArgs(process.argv.slice(2)));
