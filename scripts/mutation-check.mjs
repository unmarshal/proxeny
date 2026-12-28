import { spawn, spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import vm from 'node:vm';

const root = fileURLToPath(new URL('../', import.meta.url));
const reporterUrl = pathToFileURL(resolve(root, 'scripts/mutation-reporter.mjs')).href;

const MUTANTS = [
  // --- pwa/sw.js ---
  {
    id: 'SW01',
    file: 'pwa/sw.js',
    suite: 'tests/v2/sw.mjs',
    target: '    const verified = await verifyResponse(response, entry.sha256, entry.contentType);\n    await cache.put(cacheKeyUrl, verified.clone());\n    return verified;',
    replacement: '    await cache.put(cacheKeyUrl, response.clone());\n    const verified = await verifyResponse(response, entry.sha256, entry.contentType);\n    return verified;',
    description: 'cache.put before sha256 verification on fetch miss',
  },
  {
    id: 'SW02',
    file: 'pwa/sw.js',
    suite: 'tests/v2/sw.mjs',
    target: '  if (actual !== expectedSha256) {',
    replacement: '  if (false) {',
    description: 'accept network bytes on digest mismatch',
  },
  {
    id: 'SW03',
    file: 'pwa/sw.js',
    suite: 'tests/v2/sw.mjs',
    target: '      if (await sha256Hex(buffer) === entry.sha256) {',
    replacement: '      if (true) {',
    description: 'serve cached entry without re-verifying SHA-256',
  },
  {
    id: 'SW04',
    file: 'pwa/sw.js',
    suite: 'tests/v2/sw.mjs',
    target: '      entries.filter(req => !zkEntries.has(req.url)).map(req => zkCache.delete(req)),',
    replacement: '      entries.filter(() => false).map(req => zkCache.delete(req)),',
    description: 'skip stale ZK artifact cache pruning on activate',
  },
  {
    id: 'SW05',
    file: 'pwa/sw.js',
    suite: 'tests/v2/sw.mjs',
    target: '      cacheNames.filter(name => !KEEP_CACHES.has(name)).map(name => caches.delete(name)),',
    replacement: '      cacheNames.filter(() => false).map(name => caches.delete(name)),',
    description: 'skip stale shell cache deletion on activate',
  },
  {
    id: 'SW06',
    file: 'pwa/sw.js',
    suite: 'tests/v2/sw.mjs',
    target: '      const verified = await verifyResponse(response, entry.sha256, entry.contentType);\n      await cache.put(url, verified);',
    replacement: '      await cache.put(url, response);',
    description: 'install caches shell response without verifyResponse',
  },
  {
    id: 'SW07',
    file: 'pwa/sw.js',
    suite: 'tests/v2/sw.mjs',
    target: '  } catch {\n    return failClosedResponse();\n  }',
    replacement: '  } catch {\n    const cached = await caches.match(cacheKeyUrl);\n    if (cached) return cached;\n    return failClosedResponse();\n  }',
    description: 'fall back to stale cache copy on fetch failure',
  },
  {
    id: 'SW08',
    file: 'pwa/sw.js',
    suite: 'tests/v2/sw.mjs',
    target: '      await cache.delete(cacheKeyUrl);\n    }\n    const response = await fetch(cacheKeyUrl, fetchOptions);',
    replacement: '    }\n    const response = await fetch(cacheKeyUrl, fetchOptions);',
    description: 'keep corrupted cached entry instead of evicting',
  },
  {
    id: 'SW09',
    file: 'pwa/sw.js',
    suite: 'tests/v2/sw.mjs',
    target: "  if (!response || !response.ok || response.status !== 200 || response.redirected || response.type === 'opaque') {",
    replacement: '  if (!response) {',
    description: 'accept non-200 / redirected / opaque response if body hash matches',
  },
  {
    id: 'SW10',
    file: 'pwa/sw.js',
    suite: 'tests/v2/sw.mjs',
    target: "  if (request.mode === 'navigate') {",
    replacement: '  if (false) {',
    description: 'navigation requests with fragments/queries/unknown paths bypass pinned shell',
  },
  {
    id: 'SW11',
    file: 'pwa/sw.js',
    suite: 'tests/v2/sw.mjs',
    target: '  // Deny by default for every unpinned in-scope resource (e.g. ./ARTIFACTS/*, ./%61rtifacts/*, /deep/member.js).\n  event.respondWith(failClosedResponse());',
    replacement: '  return;',
    description: 'unpinned in-scope resources bypass deny-by-default 503',
  },
  {
    id: 'SW12',
    file: 'pwa/sw.js',
    suite: 'tests/v2/sw.mjs',
    target: '  if (shellEntries.has(pathOnlyHref)) {\n    if (cleanUrl.search || hasRangeHeader) {',
    replacement: '  if (shellEntries.has(pathOnlyHref)) {\n    if (false) {',
    description: 'allow query string / Range header on shell assets',
  },
  {
    id: 'SW14',
    file: 'pwa/sw.js',
    suite: 'tests/v2/sw.mjs',
    target: '  if (zkEntries.has(pathOnlyHref)) {\n    if (cleanUrl.search || hasRangeHeader) {',
    replacement: '  if (zkEntries.has(pathOnlyHref)) {\n    if (false) {',
    description: 'allow query string / Range header on ZK artifacts (F-SW-artrange)',
  },
  {
    id: 'SW15',
    file: 'pwa/sw.js',
    suite: 'tests/v2/sw.mjs',
    target: '  if (pathOnlyHref === communityJsonUrl || pathOnlyHref === bootstrapJsonUrl) {\n    if (cleanUrl.search || hasRangeHeader) {',
    replacement: '  if (pathOnlyHref === communityJsonUrl || pathOnlyHref === bootstrapJsonUrl) {\n    if (false) {',
    description: 'allow query string / Range header on dynamic community/bootstrap JSON',
  },
  {
    id: 'SW16',
    file: 'pwa/sw.js',
    suite: 'tests/v2/sw.mjs',
    target: "    if (request.method !== 'GET') {\n      event.respondWith(\n        new Response('Method Not Allowed', {",
    replacement: "    if (false) {\n      event.respondWith(\n        new Response('Method Not Allowed', {",
    description: 'POST navigation bypasses 405 Method Not Allowed',
  },
  {
    id: 'SW17',
    file: 'pwa/sw.js',
    suite: 'tests/v2/sw.mjs',
    target: "    if (relativePath.includes('/')) {",
    replacement: '    if (false) {',
    description: 'nested navigation path serves 200 instead of 302 redirect to root',
  },
  {
    id: 'SW18',
    file: 'pwa/sw.js',
    suite: 'tests/v2/sw.mjs',
    target: '  if (reqUrl.origin !== scopeUrl.origin || !reqUrl.pathname.startsWith(scopeUrl.pathname)) {',
    replacement: '  if (reqUrl.origin !== scopeUrl.origin) {',
    description: 'drop SW registration scope pathname prefix check (F-SW-scope)',
  },
  {
    id: 'SW19',
    file: 'pwa/sw.js',
    suite: 'tests/v2/sw.mjs',
    target: '    event.respondWith(serveVerifiedCacheFirst(ZK_CACHE, pathOnlyHref, zkEntries.get(pathOnlyHref)));',
    replacement: '    event.respondWith(serveVerifiedCacheFirst(ZK_CACHE, reqUrl.href, zkEntries.get(pathOnlyHref)));',
    description: 'key ZK artifact cache by raw URL including fragment (F-SW-cachekey)',
  },
  {
    id: 'SW20',
    file: 'pwa/sw.js',
    suite: 'tests/v2/sw.mjs',
    target: "  if (!response || !response.ok || response.status !== 200 || response.redirected || response.type === 'opaque') {",
    replacement: '  if (!response || !response.ok || response.status !== 200 || response.redirected) {',
    description: 'accept opaque response when ok===true and status===200 (O-SW09o)',
  },
  {
    id: 'SW21',
    file: 'pwa/index.html',
    suite: 'tests/v2/sw.mjs',
    target: "worker-src 'self' blob: data:; ",
    replacement: '',
    description: 'drop worker-src directive from pwa/index.html CSP blocking prover workers',
  },
  {
    id: 'SW22',
    file: 'pwa/sw.js',
    suite: 'tests/v2/sw.mjs',
    target: "  if (path.endsWith('.wasm') && entry.contentType !== 'application/wasm') {",
    replacement: '  if (false) {',
    description: 'allow non-application/wasm Content-Type for pinned .wasm shell entries',
  },
  {
    id: 'SW13',
    file: 'pwa/sw.js',
    suite: 'tests/v2/sw.mjs',
    target: "function pinnedResponse(buffer, contentType) {\n  return new Response(buffer, {\n    status: 200,\n    statusText: 'OK',\n    headers: {\n      'Content-Type': contentType,\n      'X-Content-Type-Options': 'nosniff',\n      'Referrer-Policy': 'no-referrer',\n    },\n  });\n}",
    replacement: "function pinnedResponse(buffer, contentType) {\n  return new Response(buffer, {\n    status: 200,\n    statusText: 'OK',\n    headers: { 'Content-Type': contentType, Refresh: '0;url=/evil.html' },\n  });\n}",
    description: 'fail to enforce fixed response headers / strip Refresh',
  },

  // --- scripts/theme.mjs ---
  {
    id: 'TH01',
    file: 'scripts/theme.mjs',
    suite: 'tests/v2/sw.mjs',
    target: '  if (!rendered.includes(shellMarker)) {\n    throw new Error(\'Service worker template is missing SHELL_ENTRIES marker\');\n  }',
    replacement: '  if (false) {}',
    description: 'silently allow missing SHELL_ENTRIES marker',
  },
  {
    id: 'TH02',
    file: 'scripts/theme.mjs',
    suite: 'tests/v2/sw.mjs',
    target: '  if (!rendered.includes(zkMarker)) {\n    throw new Error(\'Service worker template is missing ZK_ENTRIES marker\');\n  }',
    replacement: '  if (false) {}',
    description: 'silently allow missing ZK_ENTRIES marker',
  },
  {
    id: 'TH03',
    file: 'scripts/theme.mjs',
    suite: 'tests/v2/sw.mjs',
    target: '  if (FORBIDDEN_SHELL_PATHS.has(assetPath)) {',
    replacement: '  if (false) {',
    description: 'allow pinning community.json / bootstrap.json / sw.js',
  },
  {
    id: 'TH04',
    file: 'scripts/theme.mjs',
    suite: 'tests/v2/sw.mjs',
    target: "  if (/[\\x00-\\x1f\\x7f'\\\\\"]/u.test(assetPath) || !assetPath.startsWith('./') || assetPath.includes('..')) {",
    replacement: '  if (false) {',
    description: 'allow unsafe shell asset paths',
  },
  {
    id: 'TH05',
    file: 'scripts/theme.mjs',
    suite: 'tests/v2/sw.mjs',
    target: '  if (!/^\\.\\/artifacts\\/[a-z0-9_.-]+\\.(?:wasm|zkey)$/u.test(assetPath)) {',
    replacement: '  if (false) {',
    description: 'allow arbitrary non-artifacts ZK path',
  },
  {
    id: 'TH06',
    file: 'scripts/theme.mjs',
    suite: 'tests/v2/sw.mjs',
    target: '    if (!SHA256_RE.test(entry.sha256)) {',
    replacement: '    if (false) {',
    description: 'allow invalid SHA-256 digest in SW entry map',
  },
  {
    id: 'TH07',
    file: 'scripts/theme.mjs',
    suite: 'tests/v2/sw.mjs',
    target: "    if (ch === '\\\\') {\n      throw new Error('Theme CSS cannot contain escape sequences');\n    }",
    replacement: '    if (false) {}',
    description: 'allow CSS backslash escape bypass in validateThemeCss',
  },
  {
    id: 'TH08',
    file: 'scripts/theme.mjs',
    suite: 'tests/v2/sw.mjs',
    target: '  if (/@import\\b/iu.test(uncommented)) {',
    replacement: '  if (false) {',
    description: 'allow @import in validateThemeCss',
  },
  {
    id: 'TH09',
    file: 'scripts/theme.mjs',
    suite: 'tests/v2/sw.mjs',
    target: "  if (state !== 'normal') {\n    throw new Error('Theme CSS contains unclosed comment or string');\n  }",
    replacement: '  if (false) {}',
    description: 'allow unclosed string/comment in validateThemeCss',
  },
  {
    id: 'TH10',
    file: 'scripts/theme.mjs',
    suite: 'tests/v2/sw.mjs',
    target: '  const funcStartPattern = /(?:url|src|-webkit-image-set|image-set)\\(/giu;',
    replacement: '  const funcStartPattern = /url\\(/giu;',
    description: 'ignore image-set/-webkit-image-set in validateThemeCss',
  },
  {
    id: 'TH11',
    file: 'scripts/theme.mjs',
    suite: 'tests/v2/sw.mjs',
    target: '  for (const str of quotedStrings) {',
    replacement: '  for (const str of []) {',
    description: 'skip checking quoted CSS strings for external URLs',
  },

  // --- scripts/build.mjs ---
  {
    id: 'BU01',
    file: 'scripts/build.mjs',
    suite: 'tests/v2/sw.mjs',
    target: "  for (const circuit of ['join_gate', 'claim_gate', 'ban_chunk_gate', 'member_gate']) {",
    replacement: "  for (const circuit of ['join_gate', 'claim_gate', 'ban_chunk_gate']) {",
    description: 'omit member_gate from SW zkEntries and build staging',
  },
  {
    id: 'BU02',
    file: 'scripts/build.mjs',
    suite: 'tests/v2/sw.mjs',
    target: '        if (required) {\n          throw new Error(`Missing required v2 circuit artifact ${circuit}.${kind} in ${v2CircuitsDir ?? \'unset\'}`);\n        }',
    replacement: '        if (false) {}',
    description: 'v2 build silently ignores missing v2 circuits',
  },
  {
    id: 'BU03',
    file: 'scripts/build.mjs',
    suite: 'tests/v2/sw.mjs',
    target: "  shellEntries['./'] = shellEntries['./index.html'];",
    replacement: '',
    description: 'scope root ./ omitted from SW shellEntries',
  },
  {
    id: 'BU04',
    file: 'scripts/build.mjs',
    suite: 'tests/v2/sw.mjs',
    target: '    const sha256 = sha256Hex(bytes);',
    replacement: '    const sha256 = sha256Hex(Buffer.from(relPath));',
    description: 'shell entry digests computed over filename instead of file bytes',
  },
  {
    id: 'BU05',
    file: 'scripts/build.mjs',
    suite: 'tests/v2/sw.mjs',
    target: '      if (sha256Hex(bytes) !== expected) {\n        throw new Error(`Artifact SHA-256 mismatch for ${circuit}.${kind}`);\n      }',
    replacement: '      if (false) {}',
    description: 'skip v2 circuit SHA-256 verification at build time (O-BU02)',
  },
  {
    id: 'BU06',
    file: 'scripts/build.mjs',
    suite: 'tests/v2/sw.mjs',
    target: '      zkEntries[pinnedRel] = { sha256: expected, contentType };',
    replacement: '',
    description: 'omit circuit artifacts from SW zkEntries (O-BU04)',
  },
  {
    id: 'BU07',
    file: 'scripts/build.mjs',
    suite: 'tests/v2/sw.mjs',
    target: '    if (existsSync(destination)) brandingShellFiles.push(file.slice(2));',
    replacement: '',
    description: 'ship branding files without pinning in SW shellEntries (O-BU06)',
  },
  {
    id: 'BU08',
    file: 'scripts/build.mjs',
    suite: 'tests/v2/sw.mjs',
    target: "  const shellFilePaths = [\n    'index.html',\n    'member.js',",
    replacement: "  const shellFilePaths = [\n    'index.html',",
    description: 'omit member.js from SW shellEntries (F-BU-memberjs)',
  },
  {
    id: 'BU09',
    file: 'scripts/build.mjs',
    suite: 'tests/v2/sw.mjs',
    target: "    ...themeFiles.map(file => 'theme/' + file.path),",
    replacement: '',
    description: 'omit theme files from SW shellEntries (F-BU-themepin)',
  },
  {
    id: 'BU10',
    file: 'scripts/build.mjs',
    suite: 'tests/v2/sw.mjs',
    target: "      validateThemeCss(bytes.toString('utf8'));",
    replacement: '',
    description: 'skip theme CSS validation during build (F-BU-css)',
  },
  {
    id: 'BU11',
    file: 'scripts/build.mjs',
    suite: 'tests/v2/sw.mjs',
    target: '  if (actualSha256 !== expected) {\n    throw new Error(`WASM core SHA-256 mismatch: expected ${expected}, got ${actualSha256}`);\n  }',
    replacement: '  if (false) {}',
    description: 'skip proxeny-core-wasm SHA-256 verification during PWA build',
  },
  {
    id: 'BU12',
    file: 'scripts/build.mjs',
    suite: 'tests/v2/sw.mjs',
    target: "  const shellFilePaths = [\n    'index.html',\n    'member.js',\n    wasmCore.wasmRel,",
    replacement: "  const shellFilePaths = [\n    'index.html',\n    'member.js',",
    description: 'omit proxeny-core-wasm .wasm binary from SW shellEntries',
  },

  // --- sdk/v2/prover.mjs ---
  {
    id: 'PR01',
    file: 'sdk/v2/prover.mjs',
    suite: 'tests/v2/prover.mjs',
    target: "  if (typeof pin !== 'string' || !/^[0-9a-f]{64}$/iu.test(pin)) throw new Error('Missing pinned artifact sha256 digest');",
    replacement: '',
    description: 'allow artifact loading without valid SHA-256 pin',
  },
  {
    id: 'PR02',
    file: 'sdk/v2/prover.mjs',
    suite: 'tests/v2/prover.mjs',
    target: "  if (sha256 !== expected) {\n    throw new Error('Artifact digest differs from pinned SDK manifest');\n  }",
    replacement: '  if (false) {}',
    description: 'allow caller/config SHA-256 digest override of pinned SDK manifest',
  },
  {
    id: 'PR03',
    file: 'sdk/v2/prover.mjs',
    suite: 'tests/v2/prover.mjs',
    target: "  if (cryptoV2.digest(data) !== sha256) throw new Error('Artifact digest mismatch');",
    replacement: '',
    description: 'skip artifact byte SHA-256 check on load',
  },

  // --- sdk/v2/config.mjs ---
  {
    id: 'CF01',
    file: 'sdk/v2/config.mjs',
    suite: 'tests/v2/config.mjs',
    target: 'export function isParsedV2Config(value) {\n  return Boolean(value && typeof value === \'object\' && parsedV2Configs.has(value));\n}',
    replacement: 'export function isParsedV2Config(value) {\n  return Boolean(value && typeof value === \'object\' && value.protocolVersion === 2);\n}',
    description: 'weaken isParsedV2Config brand check to duck typing',
  },
  {
    id: 'CF02',
    file: 'sdk/v2/config.mjs',
    suite: 'tests/v2/config.mjs',
    target: "      throw new Error('Unknown ' + label + ' key: ' + key);",
    replacement: "      if (label === 'v2 community config') throw new Error('Unknown ' + label + ' key: ' + key);",
    description: 'accept unknown keys inside nested anchor/theme/artifactManifest',
  },
  {
    id: 'CF03',
    file: 'sdk/v2/config.mjs',
    suite: 'tests/v2/config.mjs',
    target: '  if (!Array.isArray(rawAnchor.witnesses) || rawAnchor.witnesses.length > 64 || thresholdK > rawAnchor.witnesses.length) {',
    replacement: '  if (!Array.isArray(rawAnchor.witnesses)) {',
    description: 'allow threshold_k > witnesses.length',
  },
  {
    id: 'CF04',
    file: 'sdk/v2/config.mjs',
    suite: 'tests/v2/config.mjs',
    target: '    if (seenNames.has(entry.name) || seenKeys.has(pubHex)) {',
    replacement: '    if (false) {',
    description: 'allow duplicate anchor witness name or pubkey',
  },
  {
    id: 'CF05',
    file: 'sdk/v2/config.mjs',
    suite: 'tests/v2/config.mjs',
    target: "    if (!isValidV2Ed25519PubKey(pubBytes)) {\n      throw new Error('Invalid anchor witness public key');",
    replacement: "    if (false) {\n      throw new Error('Invalid anchor witness public key');",
    description: 'accept invalid witness public key in config anchor',
  },
  {
    id: 'CF06',
    file: 'sdk/v2/config.mjs',
    suite: 'tests/v2/config.mjs',
    target: '  if (!isValidV2Ed25519PubKey(coordPkBytes)) {',
    replacement: '  if (false) {',
    description: 'accept invalid coordinator checkpoint key in config anchor',
  },
  {
    id: 'CF07',
    file: 'sdk/v2/config.mjs',
    suite: 'tests/v2/config.mjs',
    target: '  if (thresholdK === 0 && rawAnchor.trust_mode !== WitnessTrustMode.UnwitnessedStatic) {',
    replacement: '  if (false) {',
    description: 'allow silent k=0 with trust_mode != unwitnessed_static',
  },
  {
    id: 'CF08',
    file: 'sdk/v2/config.mjs',
    suite: 'tests/v2/config.mjs',
    target: '  if (thresholdK >= 1 && rawAnchor.trust_mode !== WitnessTrustMode.Witnessed) {',
    replacement: '  if (false) {',
    description: 'allow k >= 1 with trust_mode = unwitnessed_static',
  },
  {
    id: 'CF09',
    file: 'sdk/v2/config.mjs',
    suite: 'tests/v2/config.mjs',
    target: '  if (relation === AnchorGenesisRelation.Initial && !sameCheckpointIdentity) {',
    replacement: '  if (false) {',
    description: 'allow anchor != genesis without relation = migrated',
  },
  {
    id: 'CF10',
    file: 'sdk/v2/config.mjs',
    suite: 'tests/v2/config.mjs',
    target: '  if (parsed.username || parsed.password || parsed.search || parsed.hash) {',
    replacement: '  if (false) {',
    description: 'accept credentials/query/fragment in coordinatorUrl/bootstrapUrl',
  },
  {
    id: 'CF11',
    file: 'sdk/v2/config.mjs',
    suite: 'tests/v2/config.mjs',
    target: "  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && loopback)) {",
    replacement: '  if (false) {',
    description: 'accept plaintext non-loopback http URL',
  },
  {
    id: 'CF12',
    file: 'sdk/v2/config.mjs',
    suite: 'tests/v2/config.mjs',
    target: '      if (entry.wasm !== DEFAULT_ARTIFACT_MANIFEST[name].wasm || entry.zkey !== DEFAULT_ARTIFACT_MANIFEST[name].zkey) {',
    replacement: '      if (false) {',
    description: 'allow community.json artifactManifest to override pinned bundle digests',
  },
  {
    id: 'CF13',
    file: 'sdk/v2/config.mjs',
    suite: 'tests/v2/config.mjs',
    target: '  if (raw.genesis.deployment_id !== deploymentId) {',
    replacement: '  if (false) {',
    description: 'ignore deploymentId mismatch vs genesis.deployment_id',
  },
  {
    id: 'CF14',
    file: 'sdk/v2/config.mjs',
    suite: 'tests/v2/config.mjs',
    target: '  if (raw.protocolVersion === 2) {\n    return ProtocolVersion.V2;\n  }',
    replacement: "  if (raw.protocolVersion === 2 || raw.protocolVersion === '2') {\n    return ProtocolVersion.V2;\n  }",
    description: 'accept string protocolVersion="2" instead of requiring strict numeric 2',
  },
  {
    id: 'CF15',
    file: 'sdk/v2/config.mjs',
    suite: 'tests/v2/config.mjs',
    target: "    if (verifyingKeyDigests && JSON.stringify(raw.verifying_key_digests) !== JSON.stringify(verifyingKeyDigests)) {",
    replacement: '    if (false) {',
    description: 'skip cross-check of config verifying_key_digests against genesis',
  },
  {
    id: 'CF16',
    file: 'sdk/v2/config.mjs',
    suite: 'tests/v2/config.mjs',
    target: '  if (sharesCoordinatorHost(bootstrapUrl, coordinatorUrl, pageOrigin)) {',
    replacement: '  if (false) {',
    description: 'allow bootstrapUrl to share host/origin with coordinatorUrl',
  },
  {
    id: 'CF17',
    file: 'sdk/v2/config.mjs',
    suite: 'tests/v2/config.mjs',
    target: "    if (raw !== './bootstrap.json') {\n      throw new Error('Unsafe relative ' + label + ': only ./bootstrap.json is permitted');\n    }",
    replacement: '    if (false) {}',
    description: 'allow relative bootstrapUrl other than ./bootstrap.json that SW blocks with 503',
  },
  {
    id: 'CF19',
    file: 'sdk/v2/config.mjs',
    suite: 'tests/v2/config.mjs',
    target: "  if (!Object.values(ProofSystem).includes(raw.genesis?.proof_system)) {\n    throw new Error('Unsupported proof_system: ' + raw.genesis?.proof_system);\n  }",
    replacement: '  if (false) {}',
    description: 'accept missing or unknown proof_system in genesis config',
  },
  {
    id: 'CF18',
    file: 'sdk/v2/config.mjs',
    suite: 'tests/v2/config.mjs',
    target: "  if (stripWww && host.startsWith('www.')) {\n    host = host.slice(4);\n  }\n  if (host === 'localhost' || host === '::1' || host === '0:0:0:0:0:0:0:1' || /^127(?:\\.\\d{1,3}){3}$/u.test(host)) {\n    return '__loopback__';\n  }",
    replacement: '',
    description: 'skip www/loopback host canonicalization between bootstrapUrl and coordinatorUrl',
  },

  // --- sdk/v2/sync.mjs (4A carry-overs) ---
  {
    id: 'CO01',
    file: 'sdk/v2/sync.mjs',
    suite: 'tests/v2/sync.mjs',
    target: '    if (!equalBytes(working.rootWithSuffix(entries.map(e => e.rawLeaf)), checkpoint.rootHash)) {',
    replacement: '    if (false) {',
    description: 'skip rootWithSuffix checkpoint-root check before replaying companions',
  },
  {
    id: 'CO02',
    file: 'sdk/v2/sync.mjs',
    suite: 'tests/v2/sync.mjs',
    target: '    const updatedDto = state._verifySyncReplay(pinStr, rawCheckpoint, anchorStr, nowStr, bootstrapSth);\n    return pinDtoToJs(updatedDto);',
    replacement: '    return pinDtoToJs(state._pinJson());',
    description: 'skip verifyClientSync WASM audit verification',
  },
  {
    id: 'CO03',
    file: 'sdk/v2/sync.mjs',
    suite: 'tests/v2/sync.mjs',
    target: '  if (!identityChanged && !rotation && checkpoint.treeSize === state.treeSize) {\n    if (!equalBytes(state.rootHash, checkpoint.rootHash)) {',
    replacement: '  if (!identityChanged && !rotation && checkpoint.treeSize === state.treeSize) {\n    if (false) {',
    description: 'skip same-size no-op poll rootHash check in syncStateLog',
  },

  // --- sdk/v2/wasm.mjs (WASM boundary facade guards) ---
  {
    id: 'WF01',
    file: 'sdk/v2/wasm.mjs',
    suite: 'tests/v2/wasm_parity.mjs',
    target: '  if (typeof value !== \'string\') {\n    throw new TypeError(`Expected ${label} string`);',
    replacement: '  if (false) {\n    throw new TypeError(`Expected ${label} string`);',
    description: 'bypass typeof string guard in assertWasmString (exposes wasm-bindgen hang on Number/BigInt)',
  },
  {
    id: 'WF02',
    file: 'sdk/v2/wasm.mjs',
    suite: 'tests/v2/wasm_parity.mjs',
    target: '  if (encodedLength > maxBytes) {\n    throw new RangeError(`${label} exceeds ${maxBytes} byte cap`);',
    replacement: '  if (false) {\n    throw new RangeError(`${label} exceeds ${maxBytes} byte cap`);',
    description: 'bypass UTF-8 byte cap check in assertWasmString',
  },
  {
    id: 'WF03',
    file: 'sdk/v2/wasm.mjs',
    suite: 'tests/v2/wasm_parity.mjs',
    target: '    if (parsed && parsed.kind === \'alarm\') {\n      throw new V2AuditAlarm(parsed.alarm, parsed.evidence ?? {}, parsed.message || parsed.alarm);',
    replacement: '    if (false && parsed && parsed.kind === \'alarm\') {\n      throw new V2AuditAlarm(parsed.alarm, parsed.evidence ?? {}, parsed.message || parsed.alarm);',
    description: 'misclassify BridgeError alarm as plain Error instead of V2AuditAlarm',
  },
  {
    id: 'WF04',
    file: 'sdk/v2/wasm.mjs',
    suite: 'tests/v2/wasm_parity.mjs',
    target: '  if (typeof WebAssembly !== \'undefined\' && err instanceof WebAssembly.RuntimeError) {\n    recoverFromTrap();',
    replacement: '  if (typeof WebAssembly !== \'undefined\' && err instanceof WebAssembly.RuntimeError) {',
    description: 'skip WASM instance recovery after WebAssembly.RuntimeError trap',
  },
  {
    id: 'WF05',
    file: 'sdk/v2/wasm.mjs',
    suite: 'tests/v2/wasm_parity.mjs',
    target: 'export function getOrPrepareVkeysHandle(vkeysObj) {\n  if (vkeysObj === null || vkeysObj === undefined) return null;',
    replacement: 'export function getOrPrepareVkeysHandle(vkeysObj) {\n  if (!vkeysObj) return null;',
    description: 'silently ignore falsy non-nullish verifyingKeys in getOrPrepareVkeysHandle',
  },
  {
    id: 'WF06',
    file: 'sdk/v2/wasm.mjs',
    suite: 'tests/v2/wasm_parity.mjs',
    target: '        if (suppliedVkHandle) {\n          next.bind_replay_verifying_keys(suppliedVkHandle);',
    replacement: '        if (false && suppliedVkHandle) {\n          next.bind_replay_verifying_keys(suppliedVkHandle);',
    description: 'ignore conflicting verifyingKeys passed to applyLeaf after genesis bind',
  },
  {
    id: 'WF07',
    file: 'sdk/v2/wasm.mjs',
    suite: 'tests/v2/wasm_parity.mjs',
    target: '  if (!(value instanceof Uint8Array)) {\n    throw new TypeError(`Expected ${label} Uint8Array`);',
    replacement: '  if (false) {\n    throw new TypeError(`Expected ${label} Uint8Array`);',
    description: 'bypass instanceof Uint8Array check in assertWasmBytes',
  },
  {
    id: 'WF08',
    file: 'sdk/v2/wasm.mjs',
    suite: 'tests/v2/wasm_parity.mjs',
    target: '  if (value.byteLength > maxBytes) {\n    throw new RangeError(`${label} exceeds ${maxBytes} byte cap`);',
    replacement: '  if (false) {\n    throw new RangeError(`${label} exceeds ${maxBytes} byte cap`);',
    description: 'bypass byteLength cap check in assertWasmBytes',
  },
  {
    id: 'WF09',
    file: 'sdk/v2/wasm.mjs',
    suite: 'tests/v2/wasm_parity.mjs',
    target: '  if (value === null || value === \'\') {\n    throw new TypeError(`Expected non-empty ${label} string or undefined`);',
    replacement: '  if (false) {\n    throw new TypeError(`Expected non-empty ${label} string or undefined`);',
    description: 'bypass null/empty check in assertWasmOptionalString',
  },
  {
    id: 'WF10',
    file: 'sdk/v2/wasm.mjs',
    suite: 'tests/v2/wasm_parity.mjs',
    target: '  if (!CANONICAL_DECIMAL_RE.test(text) || BigInt(text) > U64_MAX) {\n    throw new RangeError(`${label} must be a canonical u64 decimal string`);',
    replacement: '  if (false) {\n    throw new RangeError(`${label} must be a canonical u64 decimal string`);',
    description: 'bypass canonical decimal and u64 range check in toWasmDecimalString',
  },
  {
    id: 'WF11',
    file: 'sdk/v2/wasm.mjs',
    suite: 'tests/v2/wasm_parity.mjs',
    target: '    if (imp.module !== \'./proxeny_core_wasm_bg.js\' || !ALLOWED_WASM_IMPORTS.some(re => re.test(imp.name))) {\n      throw new Error(`Forbidden ambient WASM import: ${imp.module}.${imp.name}`);',
    replacement: '    if (false) {\n      throw new Error(`Forbidden ambient WASM import: ${imp.module}.${imp.name}`);',
    description: 'bypass forbidden ambient import check in verifyWasmImports',
  },
  {
    id: 'WF12',
    file: 'sdk/v2/wasm.mjs',
    suite: 'tests/v2/wasm_parity.mjs',
    target: '  const cacheKey = `${joinStr}\\n${claimStr}\\n${banStr}\\n${memberStr}`;',
    replacement: '  const cacheKey = \'fixed-collision\';',
    description: 'collapse vkeyCache key so conflicting verifyingKeys reuse cached handle',
  },
  {
    id: 'WF12B',
    file: 'sdk/v2/wasm.mjs',
    suite: 'tests/v2/wasm_parity.mjs',
    target: '  const cacheKey = `${joinStr}\\n${claimStr}\\n${banStr}\\n${memberStr}`;',
    replacement: '  const cacheKey = `${joinStr}\\n${claimStr}\\n${banStr}`;',
    description: 'drop member_gate from vkeyCache key so altered member_gate reuses cached handle',
  },
  {
    id: 'WF13',
    file: 'sdk/v2/wasm.mjs',
    suite: 'tests/v2/wasm_parity.mjs',
    target: '    if (totalBlobBytes > WASM_BYTE_CAPS.leafBlobs) {\n      throw new RangeError(`companion blobs exceed ${WASM_BYTE_CAPS.leafBlobs} byte cap`);',
    replacement: '    if (false) {\n      throw new RangeError(`companion blobs exceed ${WASM_BYTE_CAPS.leafBlobs} byte cap`);',
    description: 'bypass cumulative leafBlobs byte cap check in collectBlobEntries',
  },
  {
    id: 'WF14',
    file: 'sdk/v2/wasm.mjs',
    suite: 'tests/v2/wasm_parity.mjs',
    target: '  if (actual !== expected) {\n    throw new Error(`Pinned WASM SHA-256 mismatch: expected ${expected}, got ${actual}`);',
    replacement: '  if (false) {\n    throw new Error(`Pinned WASM SHA-256 mismatch: expected ${expected}, got ${actual}`);',
    description: 'bypass pinned WASM SHA-256 verification in verifyPinnedWasmSha256',
  },
  {
    id: 'WF15',
    file: 'sdk/v2/wasm.mjs',
    suite: 'tests/v2/wasm_parity.mjs',
    target: '      throw new V2AuditAlarm(parsed.alarm, parsed.evidence ?? {}, parsed.message || parsed.alarm);',
    replacement: '      throw new V2AuditAlarm(parsed.alarm, {}, parsed.message || parsed.alarm);',
    description: 'drop structured alarm.evidence payload in translateBridgeError',
  },
  {
    id: 'WF16',
    file: 'sdk/v2/wasm.mjs',
    suite: 'tests/v2/wasm_parity.mjs',
    target: '  if (isWasmCoreInitialized() && !allowReinit) {\n    throw new Error(\'WASM core already initialized\');',
    replacement: '  if (false) {\n    throw new Error(\'WASM core already initialized\');',
    description: 'allow hot-swapping initWasmCore without allowReinit',
  },
  {
    id: 'WF17',
    file: 'sdk/v2/wasm.mjs',
    suite: 'tests/v2/wasm_parity.mjs',
    target: '    if (this.#gen !== generation) {\n      throw new WasmTrapResetError(\'WASM instance reset after trap; re-sync from persisted pin\');',
    replacement: '    if (false) {\n      throw new WasmTrapResetError(\'WASM instance reset after trap; re-sync from persisted pin\');',
    description: 'allow stale pre-trap protocol state handle to run after trap reset',
  },
  {
    id: 'WF18',
    file: 'sdk/v2/wasm.mjs',
    suite: 'tests/v2/wasm_parity.mjs',
    target: '    if (!this.#handle) {\n      throw new Error(\'Protocol state handle was freed\');',
    replacement: '    if (false) {\n      throw new Error(\'Protocol state handle was freed\');',
    description: 'bypass freed-handle check in ManagedProtocolState.#ensureLiveHandle',
  },
  {
    id: 'WF19',
    file: 'sdk/v2/wasm.mjs',
    suite: 'tests/v2/wasm_parity.mjs',
    target: '  if (totalSize > WASM_BYTE_CAPS.leafBlobs) {\n    throw new RangeError(`blobs_bin exceeds ${WASM_BYTE_CAPS.leafBlobs} byte cap`);',
    replacement: '  if (false) {\n    throw new RangeError(`blobs_bin exceeds ${WASM_BYTE_CAPS.leafBlobs} byte cap`);',
    description: 'bypass framing-inclusive blobs_bin byte cap check in encodeBlobsBinary',
  },
  {
    id: 'WF20',
    file: 'sdk/v2/wasm.mjs',
    suite: 'tests/v2/wasm_parity.mjs',
    target: '  if (items.length > MAX_BATCH_LEAVES) {\n    throw new RangeError(`Batch leaf count exceeds ${MAX_BATCH_LEAVES}`);',
    replacement: '  if (false) {\n    throw new RangeError(`Batch leaf count exceeds ${MAX_BATCH_LEAVES}`);',
    description: 'bypass MAX_BATCH_LEAVES leaf count cap in encodeBatchBinary',
  },
  {
    id: 'WF21',
    file: 'sdk/v2/wasm.mjs',
    suite: 'tests/v2/wasm_parity.mjs',
    target: '    if (totalSize > WASM_BYTE_CAPS.batch) {\n      throw new RangeError(`batch_bin exceeds ${WASM_BYTE_CAPS.batch} byte cap`);',
    replacement: '    if (false) {\n      throw new RangeError(`batch_bin exceeds ${WASM_BYTE_CAPS.batch} byte cap`);',
    description: 'bypass cumulative batch_bin byte cap in encodeBatchBinary',
  },
  {
    id: 'WF22',
    file: 'sdk/v2/wasm.mjs',
    suite: 'tests/v2/wasm_parity.mjs',
    target: '  if (rawEntries.length > MAX_BLOBS_PER_LEAF) {\n    throw new RangeError(`Companion blob count exceeds ${MAX_BLOBS_PER_LEAF}`);',
    replacement: '  if (false) {\n    throw new RangeError(`Companion blob count exceeds ${MAX_BLOBS_PER_LEAF}`);',
    description: 'bypass MAX_BLOBS_PER_LEAF count cap in collectBlobEntries',
  },
  {
    id: 'WF23',
    file: 'sdk/v2/wasm.mjs',
    suite: 'tests/v2/wasm_parity.mjs',
    target: '  if (!SHA256_HEX_RE.test(s)) {\n    throw new RangeError(`Invalid ${label} hex`);',
    replacement: '  if (false) {\n    throw new RangeError(`Invalid ${label} hex`);',
    description: 'bypass SHA-256 hex validation in digestHexTo32Bytes',
  },
  {
    id: 'WF24',
    file: 'sdk/v2/wasm.mjs',
    suite: 'tests/v2/wasm_parity.mjs',
    target: '      if (suppliedVkHandle) {\n        handle.bind_replay_verifying_keys(suppliedVkHandle);\n      }\n      handle.apply_leaf_bin(raw, auxStr, blobsBin);',
    replacement: '      if (false && suppliedVkHandle) {\n        handle.bind_replay_verifying_keys(suppliedVkHandle);\n      }\n      handle.apply_leaf_bin(raw, auxStr, blobsBin);',
    description: 'skip bind_replay_verifying_keys in applyLeafInPlace',
  },
  {
    id: 'WF25',
    file: 'sdk/v2/wasm.mjs',
    suite: 'tests/v2/wasm_parity.mjs',
    target: '      if (suppliedVkHandle) {\n        handle.bind_replay_verifying_keys(suppliedVkHandle);\n      }\n      handle.apply_leaves_batch_bin(batchBin);',
    replacement: '      if (false && suppliedVkHandle) {\n        handle.bind_replay_verifying_keys(suppliedVkHandle);\n      }\n      handle.apply_leaves_batch_bin(batchBin);',
    description: 'skip bind_replay_verifying_keys in applyLeavesBatchInPlace',
  },
  {
    id: 'WF26',
    file: 'sdk/v2/wasm.mjs',
    suite: 'tests/v2/wasm_parity.mjs',
    target: '    if (totalSize > WASM_BYTE_CAPS.handleCiphertexts) {\n      throw new RangeError(`ciphertexts exceed ${WASM_BYTE_CAPS.handleCiphertexts} byte cap`);',
    replacement: '    if (false) {\n      throw new RangeError(`ciphertexts exceed ${WASM_BYTE_CAPS.handleCiphertexts} byte cap`);',
    description: 'bypass handleCiphertexts byte cap in encodeCiphertextsBinary',
  },
  {
    id: 'WF27',
    file: 'sdk/v2/wasm.mjs',
    suite: 'tests/v2/wasm_parity.mjs',
    target: '  if (!SHA256_HEX_RE.test(expected)) {\n    throw new RangeError(\'Invalid pinned WASM SHA-256 format\');',
    replacement: '  if (false) {\n    throw new RangeError(\'Invalid pinned WASM SHA-256 format\');',
    description: 'bypass SHA-256 format validation in verifyPinnedWasmSha256',
  },
  {
    id: 'WF28',
    file: 'sdk/v2/wasm.mjs',
    suite: 'tests/v2/wasm_parity.mjs',
    target: '      if (Number.isInteger(parsed.status)) {\n        rejErr.status = parsed.status;\n      }',
    replacement: '      if (false) {\n        rejErr.status = parsed.status;\n      }',
    description: 'drop HTTP status code from rejected BridgeError in translateBridgeError',
  },
  {
    id: 'WF29',
    file: 'sdk/v2/wasm.mjs',
    suite: 'tests/v2/wasm_parity.mjs',
    target: '  if (imports.length < 1 || imports.length > 3) {\n    throw new Error(`Unexpected WASM import count: ${imports.length}`);',
    replacement: '  if (false) {\n    throw new Error(`Unexpected WASM import count: ${imports.length}`);',
    description: 'bypass WASM import count bounds check in verifyWasmImports',
  },

  // --- pwa/v2/alarm.mjs ---
  {
    id: 'AL01',
    file: 'pwa/v2/alarm.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  if (pinStatus === PinPersistenceStatus.Unavailable || pinStatus === PinPersistenceStatus.Retry) {',
    replacement: '  if (false) {',
    description: 'ignore strict pin Unavailable/Retry status',
  },
  {
    id: 'AL02',
    file: 'pwa/v2/alarm.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: "  const isUnwitnessed = config?.anchor?.thresholdK === 0\n    || config?.anchor?.trustMode === WitnessTrustMode.UnwitnessedStatic;",
    replacement: '  const isUnwitnessed = false;',
    description: 'suppress k=0 unwitnessed disclosure banner',
  },
  {
    id: 'AL03',
    file: 'pwa/v2/alarm.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  if (transportMismatch) {\n    gate = SessionGate.HaltedTransportPolicy;',
    replacement: '  if (false) {\n    gate = SessionGate.HaltedTransportPolicy;',
    description: 'ignore transport mismatch instead of halting',
  },
  {
    id: 'AL04',
    file: 'pwa/v2/alarm.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      gate = SessionGate.HaltedTrustFailure;\n      banners.unshift({\n        kind: UiBannerKind.TrustFailure,',
    replacement: '      gate = SessionGate.Ready;\n      banners.unshift({\n        kind: UiBannerKind.ServerRefused,',
    description: 'misclassify trust failure as Ready + ServerRefused warning',
  },
  {
    id: 'AL05',
    file: 'pwa/v2/alarm.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  return error instanceof V2HttpError && (error.status === 0 || error.status >= 500);',
    replacement: '  return error instanceof V2HttpError;',
    description: 'misclassify 4xx V2HttpError as NetworkOffline instead of ServerRefused (O-S-http5xx)',
  },

  // --- pwa/v2/rollover.mjs ---
  {
    id: 'RL01',
    file: 'pwa/v2/rollover.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '        if (p.joinedEpoch === epochStr && p.joinSessionId === sessionId) {',
    replacement: '        if (false) {',
    description: 'allow join_gate and claim_gate in same session',
  },
  {
    id: 'RL02',
    file: 'pwa/v2/rollover.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '        if (p.sealObservedEpoch === epochStr && p.sealObservedSessionId === sessionId) {',
    replacement: '        if (false) {',
    description: 'allow claim_gate in same open where EnrollmentSeal was observed',
  },
  {
    id: 'RL03',
    file: 'pwa/v2/rollover.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      if (sameOpenOtherSlot) {\n        throw new Error(\'Multi-Handle Separation: slot 0 and slot 1 claims require separate app-opens\');\n      }',
    replacement: '      if (false) {}',
    description: 'bypass Multi-Handle Separation between slot 0 and slot 1',
  },
  {
    id: 'RL04',
    file: 'pwa/v2/rollover.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  const emergencyOverride = mode === RolloverMode.EmergencyZeroLead && isZeroLeadEpoch;',
    replacement: '  const emergencyOverride = mode === RolloverMode.EmergencyZeroLead;',
    description: 'allow EmergencyZeroLead override on non-zero-lead epoch',
  },
  {
    id: 'RL05',
    file: 'pwa/v2/rollover.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '    if (!tick || p.completedTicks.includes(tick.tickId)) {',
    replacement: '    if (!tick) {',
    description: 're-fetch wraps even when tick already completed',
  },
  {
    id: 'RL06',
    file: 'pwa/v2/rollover.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      if (current + peerWrapCount > MAX_WRAPS_PER_OPEN) {',
    replacement: '      if (false) {',
    description: 'bypass MAX_WRAPS_PER_OPEN peer wrap cap',
  },
  {
    id: 'RL07',
    file: 'pwa/v2/rollover.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: "        if (p.joinStatus === JoinStatus.Confirmed) {\n          throw new Error('Rollover join already recorded for target epoch');\n        }",
    replacement: '        if (false) {}',
    description: 'allow re-joining the same confirmed epoch (O-PW02a)',
  },
  {
    id: 'RL08',
    file: 'pwa/v2/rollover.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  if (enrollmentStatus === EnrollmentStatus.NotEnrolled) {\n    if (p.joinedEpoch === epochStr && p.joinStatus !== JoinStatus.Rejected) {',
    replacement: '  if (enrollmentStatus === EnrollmentStatus.NotEnrolled) {\n    if (false) {',
    description: 'planner re-joins while NotEnrolled after join recorded (O-PW02b)',
  },
  {
    id: 'RL09',
    file: 'pwa/v2/rollover.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '        if (existing.status === ClaimSlotStatus.Confirmed) {\n          throw new Error(`Slot ${slotStr} already claimed in epoch ${epochStr}`);\n        }',
    replacement: '        if (false) {\n          throw new Error(`Slot ${slotStr} already claimed in epoch ${epochStr}`);\n        }',
    description: 'allow duplicate claim of the same confirmed epoch/slot (O-S-claimedslot)',
  },
  {
    id: 'RL10',
    file: 'pwa/v2/rollover.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      if (!sameOpenAllowed && claimUsedThisOpen) {',
    replacement: '      if (false) {',
    description: 'allow join_gate in the same app-open after claim_gate (symmetric Rollover Separation)',
  },
  {
    id: 'RL11',
    file: 'pwa/v2/rollover.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '        if (existing.status === ClaimSlotStatus.Posting || existing.status === ClaimSlotStatus.Unknown) {\n          const sameDeterministicKey = typeof expectedPersonaPkHex === \'string\'',
    replacement: '        if (existing.status === ClaimSlotStatus.Unknown) {\n          const sameDeterministicKey = typeof expectedPersonaPkHex === \'string\'',
    description: 'Posting status no longer blocks a mismatched re-claim of the same slot',
  },
  {
    id: 'RL12',
    file: 'pwa/v2/rollover.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  if (entry.personaPkHex !== null && typeof claim?.pk === \'string\' && claim.pk.toLowerCase() === entry.personaPkHex) {\n    return true;\n  }\n  return false;',
    replacement: '  if (entry.personaPkHex !== null && typeof claim?.pk === \'string\') {\n    return true;\n  }\n  return false;',
    description: 'reconcileClaimSlotsFromState ignores personaPkHex and falsely confirms another member claim',
  },
  {
    id: 'RL13',
    file: 'pwa/v2/rollover.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '    if (entry.status === ClaimSlotStatus.Confirmed) {\n      continue;\n    }',
    replacement: '    if (entry.status === ClaimSlotStatus.Confirmed || entry.status === ClaimSlotStatus.Rejected) {\n      continue;\n    }',
    description: 'reconcileClaimSlotsFromState fails to heal a Rejected claim that actually landed on the log',
  },
  {
    id: 'RL14',
    file: 'pwa/v2/rollover.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  if (p.joinedEpoch === null || p.joinStatus === JoinStatus.Confirmed) {\n    return { progress: p, changed: false };\n  }',
    replacement: '  if (p.joinedEpoch === null || p.joinStatus === JoinStatus.Confirmed || p.joinStatus === JoinStatus.Rejected) {\n    return { progress: p, changed: false };\n  }',
    description: 'reconcileJoinFromState fails to heal a Rejected join whose commitment landed in enrollmentMembers',
  },
  {
    id: 'RL15',
    file: 'pwa/v2/rollover.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: "  if (code === 'work_token_consumed' || code === 'constraint_conflict') {\n    return SubmitOutcome.NotLanded;\n  }",
    replacement: "  if (code === 'work_token_consumed' || code === 'constraint_conflict') {\n    return SubmitOutcome.Ambiguous;\n  }",
    description: 'classifyClaimPostOutcome misclassifies 409 work_token_consumed/constraint_conflict as Ambiguous (M11)',
  },
  {
    id: 'RL16',
    file: 'pwa/v2/rollover.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: "  if (code === 'claim_nullifier_spent' || msg === 'Repeated claim nullifier') {\n    return SubmitOutcome.Landed;\n  }",
    replacement: '  if (false) {\n    return SubmitOutcome.Landed;\n  }',
    description: 'classifyClaimPostOutcome misclassifies 400 claim_nullifier_spent as Rejected instead of Landed',
  },
  {
    id: 'RL17',
    file: 'pwa/v2/rollover.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '    if (slotEntry && (slotEntry.status === ClaimSlotStatus.Posting || slotEntry.status === ClaimSlotStatus.Unknown)) {\n      return {\n        step: RolloverStep.RetryPendingClaim,',
    replacement: '    if (false) {\n      return {\n        step: RolloverStep.RetryPendingClaim,',
    description: 'planRolloverStep reports AwaitEnrollmentSeal instead of RetryPendingClaim for pending claim',
  },
  {
    id: 'CL01',
    file: 'sdk/v2/client.mjs',
    suite: 'tests/v2/signals.mjs',
    target: '  const personaSeed = options.personaSeed ?? c.derivePersonaSeed(entropy, d, epoch, slot);',
    replacement: '  const personaSeed = options.personaSeed ?? random(32);',
    description: 'revert claimPersona default personaSeed from deterministic derivePersonaSeed to random(32) (M17)',
  },

  // --- pwa/v2/storage.mjs ---
  {
    id: 'ST01',
    file: 'pwa/v2/storage.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  if (current !== previous) return PinPersistenceStatus.Retry;',
    replacement: '',
    description: 'memory CAS update overwrites without comparing previous value',
  },
  {
    id: 'ST02',
    file: 'pwa/v2/storage.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: "    if (tx.durability !== 'strict') {\n      tx.abort();\n      resolve(PinPersistenceStatus.Unavailable);\n      return;\n    }\n    const targetStore = tx.objectStore(storeName);",
    replacement: '    if (false) {\n      tx.abort();\n      resolve(PinPersistenceStatus.Unavailable);\n      return;\n    }\n    const targetStore = tx.objectStore(storeName);',
    description: 'IndexedDB store accepts non-strict durability in idbCasSave',
  },
  {
    id: 'ST03',
    file: 'pwa/v2/storage.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '        if ((request.result ?? null) !== previous) {',
    replacement: '        if (false) {',
    description: 'IDB CAS overwrites without checking previous value (F-ST-idbcas)',
  },
  {
    id: 'ST04',
    file: 'pwa/v2/storage.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '    tx.onabort = () => resolve(PinPersistenceStatus.Unavailable);',
    replacement: '    tx.onabort = () => resolve(PinPersistenceStatus.Saved);',
    description: 'IDB aborted transaction reports Saved (F-ST-idbabort)',
  },
  {
    id: 'ST05',
    file: 'pwa/v2/storage.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      if (currentEpoch !== expectedOwnerEpoch) {\n        result = PinPersistenceStatus.Fenced;\n        return;\n      }',
    replacement: '      if (false) {\n        result = PinPersistenceStatus.Fenced;\n        return;\n      }',
    description: 'production idbCasSave ignores stale expectedOwnerEpoch fencing token',
  },
  {
    id: 'ST06',
    file: 'pwa/v2/storage.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: "    if (tx.durability !== 'strict') {\n      tx.abort();\n      resolve({ status: PinPersistenceStatus.Unavailable, ownerEpoch: null });\n      return;\n    }",
    replacement: '    if (false) {\n      tx.abort();\n      resolve({ status: PinPersistenceStatus.Unavailable, ownerEpoch: null });\n      return;\n    }',
    description: 'production idbAdvanceOwnerEpoch accepts non-strict durability',
  },
  {
    id: 'ST07',
    file: 'pwa/v2/storage.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  if (!isValidExpectedEpoch(expectedOwnerEpoch)) {\n    return Promise.resolve(PinPersistenceStatus.Fenced);\n  }',
    replacement: '  if (false) {\n    return Promise.resolve(PinPersistenceStatus.Fenced);\n  }',
    description: 'production idbCasSave allows missing/unfenced expectedOwnerEpoch',
  },

  // --- pwa/v2/reducer.mjs & pwa/v2/lock.mjs ---
  {
    id: 'RD01',
    file: 'pwa/v2/reducer.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '    && nowSec + maxBackwardSkewSecs >= existing.lastActiveAtSec',
    replacement: '    && true',
    description: 'allow unbounded backward clock skew to extend stale open lease on cold boot',
  },
  {
    id: 'RD02',
    file: 'pwa/v2/reducer.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  if (isValidOpenLease(existing) && existing.lastActiveAtSec > nowSec) {\n    if (!allowBackwardReset || nowSec + maxBackwardSkewSecs >= existing.lastActiveAtSec) {',
    replacement: '  if (false) {\n    if (false) {',
    description: 'stale-clock lease refresh overwrites and rolls back a newer lease',
  },
  {
    id: 'RD03',
    file: 'pwa/v2/reducer.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '    const nextLastActive = Math.max(existing.lastActiveAtSec, nowSec);',
    replacement: '    const nextLastActive = existing.lastActiveAtSec;',
    description: 'heartbeatOpenLease fails to advance lastActiveAtSec',
  },
  {
    id: 'RD04',
    file: 'pwa/v2/reducer.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      if (state.claimPhase === ClaimPhase.Posting) {\n        // Never release the Web Lock while a claim/join HTTP POST is in flight; yield once it settles.\n        return { state: { ...state, yieldState: YieldState.DeferredUntilPostSettles }, effects };\n      }',
    replacement: '      if (false) {}',
    description: 'yield Web Lock immediately while a claim HTTP POST is in flight',
  },
  {
    id: 'RD05',
    file: 'pwa/v2/reducer.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      if (err instanceof WasmTrapResetError) {',
    replacement: '      if (false) {',
    description: 'WASM trap falls through to compromise HaltedTrustFailure instead of non-compromise backoff',
  },
  {
    id: 'RD06',
    file: 'pwa/v2/reducer.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  if (!allowed || !allowed.has(event.type)) {\n    return { state, effects };\n  }',
    replacement: '  if (false) {\n    return { state, effects };\n  }',
    description: 'bypass ALLOWED_TRANSITIONS table so events can leave terminal halted phases (HaltedIsFinal)',
  },
  {
    id: 'RD07',
    file: 'pwa/v2/reducer.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  if (!KNOWN_EVENTS.has(event?.type)) {\n    throw new Error(`Unknown session event type: ${event?.type}`);\n  }',
    replacement: '  if (false) {\n    throw new Error(`Unknown session event type: ${event?.type}`);\n  }',
    description: 'reduceSession silently ignores unknown event types instead of throwing (M4a)',
  },
  {
    id: 'LK01',
    file: 'pwa/v2/lock.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  if (!lockManager || typeof lockManager.request !== \'function\') {\n    return {\n      status: LockAcquireStatus.Unavailable,\n      acquired: false,\n      release: () => {},\n      isReleased: () => true,\n    };\n  }',
    replacement: '  if (!lockManager || typeof lockManager.request !== \'function\') {\n    return {\n      status: LockAcquireStatus.Acquired,\n      acquired: true,\n      release: () => {},\n      isReleased: () => false,\n    };\n  }',
    description: 'fail open with acquired: true when navigator.locks is unavailable',
  },
  {
    id: 'LK02',
    file: 'pwa/v2/lock.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '    const requestOptions = steal ? { steal: true } : { ifAvailable: true };',
    replacement: '    const requestOptions = { ifAvailable: true };',
    description: 'ignore steal: true in tryAcquireOriginWriterLock so stuck holder blocks takeover',
  },

  // --- pwa/v2/session.mjs ---
  {
    id: 'SE01',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  const config = isParsedV2Config(rawConfig) ? rawConfig : parseV2CommunityConfig(rawConfig);',
    replacement: '  const config = rawConfig;',
    description: 'skip config validation on unbranded rawConfig',
  },
  {
    id: 'SE02',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '    } else if (!bindingMatches(existingBinding, expectedBindingObj) && !allowReonboard) {',
    replacement: '    } else if (false) {',
    description: 'allow switching deploymentId/genesis/origin on same origin without alarm',
  },
  {
    id: 'SE03',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  const needsStaticCheck = config.anchor.thresholdK === 0 || fOrOriginChanged;',
    replacement: '  const needsStaticCheck = false;',
    description: 'skip static bootstrap.json fetch at k=0 / pinless boot',
  },
  {
    id: 'SE04',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '    const status = await store.saveAlarm(ORIGIN_ALARM_KEY, prevRaw, JSON.stringify(alarmRecord), writeOpts);',
    replacement: '    const status = PinPersistenceStatus.Saved; void prevRaw;',
    description: 'drop origin-wide alarm persistence across reloads',
  },
  {
    id: 'SE05',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  } else if (state.persistedAlarm || initialTransportMismatch || ownerEpochUnavailable || initialLease.status !== PinPersistenceStatus.Saved) {',
    replacement: '  } else if (initialTransportMismatch || ownerEpochUnavailable || initialLease.status !== PinPersistenceStatus.Saved) {',
    description: 'continue syncing at boot even when persisted alarm exists',
  },
  {
    id: 'SE06',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      if (res.state.transportMode !== V2TransportMode.Direct) {\n        const tpStatus = await persistObservedTransportPolicy(res.state.transportMode, { notify });',
    replacement: '      if (false) {\n        const tpStatus = await persistObservedTransportPolicy(res.state.transportMode, { notify });',
    description: 'skip persisting observed Ohttp/Tor transport policy after sync',
  },
  {
    id: 'SE08',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      assertRolloverActionAllowed({\n        action: RolloverAction.Claim,\n        epoch: targetEpoch,\n        slot,\n        mode: modeOverride,\n        isZeroLeadEpoch,\n        progress: currentProgress,\n        sessionId: startOpenId,\n        expectedPersonaPkHex,\n      });',
    replacement: '',
    description: 'claimPersona skips upfront rollover separation gate',
  },
  {
    id: 'SE09',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  const configRequiredTransport = config.transport !== V2TransportMode.Direct\n    ? config.transport\n    : config.genesis.transport_mode;',
    replacement: '  const configRequiredTransport = V2TransportMode.Direct;',
    description: 'skip pre-flight Ohttp/Tor transport check before network requests',
  },
  {
    id: 'SE10',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '    openId: initialLease.openId,',
    replacement: '    openId: sessionId,',
    description: 'ignore persisted appOpenLeases openId across reloads',
  },
  {
    id: 'SE11',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      const count = Array.isArray(options.claimSeqs)\n        ? options.claimSeqs.length',
    replacement: '      const count = Array.isArray(options.claimSeqs)\n        ? 1',
    description: 'uploadMemberWrapBatch undercounts peer wraps as 1 instead of claimSeqs.length',
  },
  {
    id: 'SE12',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '        const sameTick = current.wrapProgress\n          && current.wrapProgress.tickId === tickId\n          && current.wrapProgress.totalPages === totalPages;',
    replacement: '        const sameTick = Boolean(current.wrapProgress);',
    description: 'recordWrapPageProgress carries pages across ticks (O-PW03a)',
  },
  {
    id: 'SE13',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      const resumed = progress.wrapProgress && progress.wrapProgress.tickId === tickId\n        ? structuredClone(progress.wrapProgress)\n        : options.progress;',
    replacement: '      const resumed = progress.wrapProgress\n        ? structuredClone(progress.wrapProgress)\n        : options.progress;',
    description: 'fetchWrapForClaim resumes progress from a different tickId (O-PW03b)',
  },
  {
    id: 'SE14',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      if (err instanceof V2AuditAlarm && err.kind !== AuditAlarmKind.StaleOpenEpochDeadline) {\n        alarmRecord = await persistAlarmRecord(err, { notify });\n      } else if (err instanceof WasmTrapResetError && previousState && syncResult?.state === previousState) {',
    replacement: '      if (false) {\n        alarmRecord = await persistAlarmRecord(err, { notify });\n      } else if (err instanceof WasmTrapResetError && previousState && syncResult?.state === previousState) {',
    description: 'sync cycle swallows V2AuditAlarm without persisting (O-PW07)',
  },
  {
    id: 'SE15',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      const verified = verifyClientSync(latestPin, {\n        state: nextState,\n        rawCheckpoint,\n        anchor,\n        nowSecs: atSec,\n        bootstrapSth: effectiveBootstrapSth,\n      });',
    replacement: '      const verified = nextPin;',
    description: 'older stored pin overwritten without verifyClientSync (O-PW09)',
  },
  {
    id: 'SE16',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      if (status === PinPersistenceStatus.Unavailable) {\n        dispatch({ type: SessionEventKind.StorageUnavailable });\n        throw new Error(\'Strict storage unavailable while recording rollover progress\');\n      }',
    replacement: '      if (status === PinPersistenceStatus.Unavailable) {\n        throw new Error(\'Strict storage unavailable while recording rollover progress\');\n      }',
    description: 'progress save Unavailable status fails to halt session gate (O-PW10)',
  },
  {
    id: 'SE17',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '    async recordWrapPageProgress({ tickId, pageIndex, totalPages, records = [], nowSec: actionNowSec }) {\n      await requireReadyNotHalted();',
    replacement: '    async recordWrapPageProgress({ tickId, pageIndex, totalPages, records = [], nowSec: actionNowSec }) {',
    description: 'recordWrapPageProgress missing requireReadyNotHalted() gate (O-S-wrapready)',
  },
  {
    id: 'SE18',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '    postContent(kind, options) {\n      requireReady();',
    replacement: '    postContent(kind, options) {',
    description: 'postContent missing requireReady() gate (O-S-postready)',
  },
  {
    id: 'SE19',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '        const baseCount = current.peerWrapEpoch === epochStr && current.peerWrapSessionId === openId\n          ? current.peerWrapsInSession\n          : 0;',
    replacement: '        const baseCount = 0;',
    description: 'peer wrap counter does not accumulate in session (O-S-peerepoch)',
  },
  {
    id: 'SE20',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '    storedPinText = await store.readPin(config.deploymentId);\n    pin = loadStrictPin(storedPinText);\n    const fOrOriginChanged = pin !== null && (\n      pin.origin !== anchor.origin\n      || !equalBytes(pin.coordPk, anchor.coordPk)\n    );',
    replacement: '    storedPinText = await store.readPin(config.deploymentId);\n    pin = loadStrictPin(storedPinText);\n    const fOrOriginChanged = false;',
    description: 'F/origin rotation does not force static bootstrap.json refetch (F-SE-fchange)',
  },
  {
    id: 'SE21',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: "  if (!bundle || typeof bundle.signed_checkpoint !== 'string') {\n    throw new Error('Static bootstrap.json missing signed_checkpoint');\n  }",
    replacement: '  if (false) {}',
    description: 'malformed static bootstrap.json accepted (F-SE-bundle)',
  },
  {
    id: 'SE22',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: "      if (status !== PinPersistenceStatus.Saved) {\n        throw new Error('Could not clear persisted alarm');\n      }",
    replacement: '      if (false) {}',
    description: 'alarm reset proceeds when clearAlarm fails (F-SE-ackclear)',
  },
  {
    id: 'SE23',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      if (!equalBytes(latestPin.rootHash, nextPin.rootHash)) {',
    replacement: '      if (false) {',
    description: 'same-size divergent stored pin silently accepted (F-SE-samesize)',
  },
  {
    id: 'SE24',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '    publishPersonaName(options) {\n      requireReady();',
    replacement: '    publishPersonaName(options) {',
    description: 'publishPersonaName missing requireReady() gate',
  },
  {
    id: 'SE25',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      if (currentBinding !== null && !bindingMatches(currentBinding, expectedBindingObj)) {',
    replacement: '      if (false) {',
    description: 'sync() skips origin binding re-check after alarm acknowledgment',
  },
  {
    id: 'SE29',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '    if (joinEpochStr !== null && joinInFlightEpoch === joinEpochStr) {\n      throw new Error(\'Rollover join already in progress for target epoch\');\n    }',
    replacement: '    if (false) {}',
    description: 'allow concurrent duplicate joinEpoch proving in the same tab',
  },
  {
    id: 'SE30',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '          await persistProgress(current => {\n            assertRolloverActionAllowed({\n              action: RolloverAction.Join,\n              epoch: targetEpoch,\n              mode: modeOverride,\n              isZeroLeadEpoch,\n              progress: current,\n              sessionId: submitOpenId,\n              expectedJoinCommitment: joinCommitment ?? expectedJoinCommitment,\n            });\n            return {\n              ...current,\n              joinedEpoch: epochStr,\n              joinSessionId: submitOpenId,\n              joinStatus: JoinStatus.Posting,\n              joinCommitment,\n              joinPostedAtSec: submitAtSec,\n            };\n          });',
    replacement: '',
    description: 'skip pre-POST joinStatus: Posting persistence before transport.joinEpoch',
  },
  {
    id: 'SE31',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      if (!isTenureAbortedOrParked()) {\n        dispatch({\n          type: SessionEventKind.SyncSucceeded,\n          nowSec: atSec,\n          openId,\n          pinStatus: saveStatus,\n          transportMode: res.state.transportMode,\n          pendingClaimCount: countPendingClaims(progress),\n        }, { notify });\n      }',
    replacement: '      if (!isTenureAbortedOrParked()) {\n        dispatch({\n          type: SessionEventKind.SyncSucceeded,\n          nowSec: atSec,\n          openId,\n          pinStatus: saveStatus,\n          transportMode: V2TransportMode.Direct,\n          pendingClaimCount: countPendingClaims(progress),\n        }, { notify });\n      }',
    description: 'sync cycle ignores SetTransport(Ohttp) policy transition',
  },
  {
    id: 'SE32',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '        if (current.sealObservedEpoch === epochStr) return current;',
    replacement: '        if (false) return current;',
    description: 'recordSealObserved overwrites original observation open across reloads',
  },
  {
    id: 'SE33',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: "      if (count < 1) {\n        throw new Error('Member batch must contain one to three wraps');\n      }",
    replacement: '      if (false) {}',
    description: 'uploadMemberWrapBatch skips <1 wrap check before recording peer wraps',
  },
  {
    id: 'SE34',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      if (previousState && previousState !== res.state) {\n        retireState(previousState);\n      }',
    replacement: '      if (false) {}',
    description: 'leak superseded WASM state handle on advancing session.sync()',
  },
  {
    id: 'SE35',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '    if (inFlightStateLeases === 0) {\n      target.free();\n      return;\n    }',
    replacement: '    if (true) {\n      target.free();\n      return;\n    }',
    description: 'free superseded WASM state handle immediately while an in-flight action holds a lease',
  },
  {
    id: 'SE36',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  const persistedTransport = await store.readOriginBinding(ORIGIN_TRANSPORT_POLICY_KEY);',
    replacement: '  const persistedTransport = null;',
    description: 'ignore persisted Ohttp/Tor transport policy on returning boot',
  },
  {
    id: 'SE37',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '          if (syncErr instanceof WasmTrapResetError && !isTenureAbortedOrParked()) {',
    replacement: '          if (false) {',
    description: 'fail to rebuild state from persisted pin after WasmTrapResetError in sync()',
  },
  {
    id: 'SE38',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '    state = { ...state, openId: updated.openId };\n    return { atSec, openId: updated.openId };',
    replacement: '    void updated;\n    return { atSec, openId: state.openId };',
    description: 'fail to adopt live openId after lease refresh',
  },
  {
    id: 'SE39',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '    const persistedExternalAlarm = loadPersistedCompromiseAlarm(await store.readAlarm(ORIGIN_ALARM_KEY));\n    if (persistedExternalAlarm) {\n      dispatch({ type: SessionEventKind.ExternalAlarmObserved, alarmRecord: persistedExternalAlarm });\n      requireReady();\n    }',
    replacement: '    const persistedExternalAlarm = null;\n    if (persistedExternalAlarm) {\n      requireReady();\n    }',
    description: 'allow actions after an origin alarm was persisted',
  },
  {
    id: 'SE40',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '          await persistProgress(current => {\n            assertRolloverActionAllowed({\n              action: RolloverAction.Claim,\n              epoch: targetEpoch,\n              slot,\n              mode: modeOverride,\n              isZeroLeadEpoch,\n              progress: current,\n              sessionId: submitOpenId,\n              expectedPersonaPkHex: personaPkHex,\n            });\n            const prevEntry = current.claimedSlots[claimKey];\n            const isPendingRetry = prevEntry\n              && (prevEntry.status === ClaimSlotStatus.Posting || prevEntry.status === ClaimSlotStatus.Unknown);\n            const nextRetryCount = isPendingRetry ? prevEntry.retryCount + 1 : 0;\n            return {\n              ...current,\n              claimedSlots: {\n                ...current.claimedSlots,\n                [claimKey]: {\n                  status: ClaimSlotStatus.Posting,\n                  sessionId: submitOpenId,\n                  personaPkHex,\n                  nullifier,\n                  linkTag,\n                  postedAtSec: submitAtSec,\n                  retryCount: nextRetryCount,\n                },\n              },\n            };\n          });',
    replacement: '',
    description: 'skip pre-POST claimedSlots persistence before transport.claimPersona (ClientSession.tla)',
  },
  {
    id: 'SE41',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  const writeOpts = { expectedOwnerEpoch: activeOwnerEpoch };',
    replacement: '  const writeOpts = undefined;',
    description: 'omit expectedOwnerEpoch fencing token from durable store writes in bootV2Session',
  },
  {
    id: 'SE42',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '                  if (outcome === SubmitOutcome.NotLanded) {\n                    return {\n                      ...current,\n                      claimedSlots: {\n                        ...current.claimedSlots,\n                        [claimKey]: { ...existing, status: ClaimSlotStatus.Rejected, retryCount: 0 },\n                      },\n                    };\n                  }',
    replacement: '                  if (outcome === SubmitOutcome.NotLanded) {\n                    return {\n                      ...current,\n                      claimedSlots: {\n                        ...current.claimedSlots,\n                        [claimKey]: { ...existing, status: ClaimSlotStatus.Confirmed, retryCount: 0 },\n                      },\n                    };\n                  }',
    description: 'permanently burn persona claim slot as Confirmed on NotLanded error',
  },
  {
    id: 'SE43',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '              const settledStatus = outcome === SubmitOutcome.NotLanded\n                ? JoinStatus.Rejected\n                : JoinStatus.Unknown;',
    replacement: '              const settledStatus = JoinStatus.Confirmed;',
    description: 'permanently burn enrollment join as Confirmed on 503/4xx error',
  },
  {
    id: 'SE44',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '    if (state.claimPhase !== ClaimPhase.Idle) {\n      throw new Error(\'Another rollover proof or claim submission is already in progress\');\n    }',
    replacement: '    if (false) {}',
    description: 'allow concurrent claimPersona double-click to enter and clear ClaimPhase.Posting',
  },
  {
    id: 'SE45',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  async function awaitNoSyncInFlight() {\n    while (syncInFlightPromise !== null) {\n      await syncInFlightPromise.catch(() => {});\n    }\n  }',
    replacement: '  async function awaitNoSyncInFlight() {}',
    description: 'allow claimPersona to run concurrently with an in-flight sync()',
  },
  {
    id: 'SE46',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '          await persistProgress(current => {\n            assertRolloverActionAllowed({\n              action: RolloverAction.Claim,\n              epoch: targetEpoch,\n              slot,\n              mode: modeOverride,\n              isZeroLeadEpoch,\n              progress: current,\n              sessionId: submitOpenId,\n              expectedPersonaPkHex: personaPkHex,\n            });',
    replacement: '          await persistProgress(current => {',
    description: 'skip Phase 2 assertRolloverActionAllowed re-check right before claim HTTP POST (M3)',
  },
  {
    id: 'SE47',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '        if (state.nextTrapRetryAfterSec !== null && nextNowSec < state.nextTrapRetryAfterSec) {\n          return structuredClone(state.posture);\n        }',
    replacement: '        if (false) {\n          return structuredClone(state.posture);\n        }',
    description: 'sync() ignores WASM trap exponential backoff window',
  },
  {
    id: 'SE48',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: "  if (typeof store.advanceOwnerEpoch !== 'function' || typeof store.readOwnerEpoch !== 'function') {\n    throw new Error('Persistent store must support monotonic ownerEpoch fencing');\n  }",
    replacement: '  if (false) {}',
    description: 'allow bootV2Session to run unfenced against a store missing ownerEpoch capability',
  },
  {
    id: 'SE49',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '        async claimPersona(epArg, bodyArg, credArg, authArg) {\n          await requireReadyNotHalted();',
    replacement: '        async claimPersona(epArg, bodyArg, credArg, authArg) {',
    description: 'skip post-proof requireReadyNotHalted check before sending claim HTTP POST (M1)',
  },

  // --- pwa/v2/runtime.mjs ---
  {
    id: 'VR01',
    file: 'pwa/v2/runtime.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  if (gate !== V2FeatureGate.Enabled) {',
    replacement: '  if (false) {',
    description: 'bypass v2 PWA feature gate and boot v2 session even when disabled',
  },
  {
    id: 'VR02',
    file: 'pwa/v2/runtime.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  verifyPinnedWasmSha256(wasmBytes, expected, () => actualSha256);',
    replacement: '  void actualSha256;',
    description: 'skip pinned WASM SHA-256 check in loadPinnedBrowserWasm',
  },
  {
    id: 'VR03',
    file: 'pwa/v2/runtime.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      .then(() => session.heartbeatOpenLease(nowSec()))',
    replacement: '      .then(() => undefined)',
    description: 'skip session.heartbeatOpenLease call in startOpenLeaseHeartbeat',
  },
  {
    id: 'VR04',
    file: 'pwa/v2/runtime.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  if (persistedState?.persistedAlarm) {\n    return OriginBootDecision.HaltPersistedAlarm;\n  }',
    replacement: '  if (false) {\n    return OriginBootDecision.HaltPersistedAlarm;\n  }',
    description: 'allow ?v2=0 or disabled flag to mask a persisted origin compromise alarm',
  },
  {
    id: 'VR05',
    file: 'pwa/v2/runtime.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '    return persistedState?.isV2Sticky\n      ? OriginBootDecision.HaltDowngradeAlarm\n      : OriginBootDecision.HaltUnsupportedConfig;',
    replacement: '    return OriginBootDecision.HaltDowngradeAlarm;',
    description: 'permanently compromise-alarm fresh non-sticky origin on non-v2 community.json',
  },
  {
    id: 'VR06',
    file: 'pwa/v2/runtime.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: "  const timerId = setIntervalFn(() => {\n    if (visibilityTarget?.visibilityState === 'hidden') return;\n    void beat();\n  }, intervalMs);",
    replacement: '  const timerId = setIntervalFn(() => {\n    void beat();\n  }, intervalMs);',
    description: 'idle hidden tab continues refreshing app-open lease on interval',
  },
  {
    id: 'VR07',
    file: 'pwa/v2/runtime.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      timedOut = true;\n      controller.abort(new Error(`Request timed out after ${timeoutMs}ms`));',
    replacement: '      void timedOut;',
    description: 'disable fetch timeout abort so hung Coordinator requests stall forever',
  },
  {
    id: 'VR08',
    file: 'pwa/v2/runtime.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  verifyingKeys = DEFAULT_V2_VERIFYING_KEYS,',
    replacement: '  verifyingKeys = null,',
    description: 'omit default Groth16 verifyingKeys in bootV2BrowserRuntime',
  },
  {
    id: 'VR09',
    file: 'pwa/v2/runtime.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  const effectiveBlobCredential = blobCredential ?? createDefaultBlobCredential({',
    replacement: '  const effectiveBlobCredential = blobCredential ?? null; if (false) createDefaultBlobCredential({',
    description: 'omit default BlobFetch PoW blobCredential in bootV2BrowserRuntime',
  },
  {
    id: 'VR10',
    file: 'pwa/v2/runtime.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      } else {\n        pendingExternalAlarm = structuredClone(externalAlarm);\n        parkedPosture = makeExternalAlarmPosture(externalAlarm);\n        if (!disposed) onPosture(structuredClone(parkedPosture), null);\n      }',
    replacement: '      } else {\n        void externalAlarm;\n      }',
    description: 'drop cross-tab alarms broadcast while a tab is still booting or parked',
  },
  {
    id: 'VR11',
    file: 'pwa/v2/runtime.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '        if (latestPosture && ![SessionGate.Ready, SessionGate.NotSynced].includes(latestPosture.gate)) {\n          onPosture(latestPosture, session);\n          stop();\n        }',
    replacement: '        if (false) {\n          onPosture(latestPosture, session);\n          stop();\n        }',
    description: 'startPeriodicSync fails to redraw UI when session.sync throws on persisted external alarm',
  },
  {
    id: 'VR12',
    file: 'pwa/v2/runtime.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  if (configOutcome === ConfigLoadOutcome.TransientError) {\n    return OriginBootDecision.V2ConfigOffline;\n  }',
    replacement: '  if (false) {\n    return OriginBootDecision.V2ConfigOffline;\n  }',
    description: 'treat transient config fetch outage on v2 origin as permanent compromise alarm',
  },
  {
    id: 'VR13',
    file: 'pwa/v2/runtime.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  if (!ok) {\n    return {\n      outcome: ConfigLoadOutcome.TransientError,',
    replacement: '  if (!ok) {\n    return {\n      outcome: ConfigLoadOutcome.InvalidOrDowngraded,',
    description: 'classify HTTP 4xx/5xx config response as permanent downgrade alarm instead of TransientError',
  },
  {
    id: 'VR14',
    file: 'pwa/v2/runtime.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  const initialLock = await tryAcquireOriginWriterLock({ lockManager, lockName, onStolen: handleLockStolen });',
    replacement: '  const initialLock = { status: LockAcquireStatus.Acquired, acquired: true, release: () => {}, isReleased: () => false };',
    description: 'ignore single-active-tab Web Lock and boot a second concurrent writer tab',
  },
  {
    id: 'VR15',
    file: 'pwa/v2/runtime.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '    if (!disposed && stealOnTimeout && (!peerIsPosting || forceStealWhilePosting)) {',
    replacement: '    if (false) {',
    description: 'disable steal: true fallback in takeOver() when previous holder is stuck',
  },
  {
    id: 'VR16',
    file: 'pwa/v2/runtime.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  if (initialLock.status === LockAcquireStatus.Unavailable) {',
    replacement: '  if (false) {',
    description: 'ignore LockAcquireStatus.Unavailable and fall through to parked instead of fail-closed halt',
  },
  {
    id: 'VR17',
    file: 'pwa/v2/runtime.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      releaseCurrentLock({ announce: true });\n      const finalPosture = parkUnlessCompromised();\n      if (!disposed) onPosture(structuredClone(finalPosture), null);',
    replacement: '      const finalPosture = parkUnlessCompromised();\n      if (!disposed) onPosture(structuredClone(finalPosture), null);',
    description: 'leak exclusive Web Lock when takeOver() fails during activation',
  },
  {
    id: 'VR18',
    file: 'pwa/v2/runtime.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '    onDeferredSignal = () => {\n      peerIsPosting = true;\n      politeDeadline = Math.max(politeDeadline, Date.now() + deferredTimeoutMs);\n    };',
    replacement: '    onDeferredSignal = () => {};',
    description: 'ignore yield-deferred signal in takeOver() and steal lock mid-POST',
  },
  {
    id: 'VR19',
    file: 'pwa/v2/runtime.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '    if (!disposed && stealOnTimeout && (!peerIsPosting || forceStealWhilePosting)) {\n      const stolen = await tryAcquireOriginWriterLock({',
    replacement: '    if (!disposed && stealOnTimeout) {\n      const stolen = await tryAcquireOriginWriterLock({',
    description: 'steal Web Lock even when peer explicitly announced yield-deferred while posting',
  },
  {
    id: 'VR20',
    file: 'pwa/v2/runtime.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: "        if (wasmErr?.name === 'AbortError' && (disposed || bootYieldRequested || acquiredLock.isReleased() || tenureSignal?.aborted)) {",
    replacement: '        if (false) {',
    description: 'propagate AbortError from yielded initial WASM load as a false security integrity alarm',
  },
  {
    id: 'VR21',
    file: 'pwa/v2/runtime.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      releaseCurrentLock({ announce: true });\n      const finalPosture = parkUnlessCompromised();\n      if (!disposed) onPosture(structuredClone(finalPosture), null);\n      if (finalPosture.gate === SessionGate.HaltedCompromise) {',
    replacement: '      releaseCurrentLock({ announce: true });\n      parkedPosture = makeParkedPosture();\n      const finalPosture = parkedPosture;\n      if (!disposed) onPosture(structuredClone(finalPosture), null);\n      if (false) {',
    description: 'overwrite external compromise alarm arriving during takeover with Parked screen',
  },
  {
    id: 'VR22',
    file: 'pwa/v2/runtime.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      const rawTransport = transport ?? createDirectTransport({\n        baseUrl: config.coordinatorUrl,\n        deploymentId: config.deploymentId,\n        fetchImpl: timedFetch,\n      });',
    replacement: '      const rawTransport = transport ?? createDirectTransport({\n        baseUrl: config.coordinatorUrl,\n        deploymentId: config.deploymentId,\n        fetchImpl: fetchFn,\n      });',
    description: 'production createDirectTransport omits tenure AbortController wiring (RT-COORD-NOTENURE)',
  },
  {
    id: 'VR23',
    file: 'pwa/v2/runtime.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      const timedFetchBootstrap = fetchBootstrap ?? (url => timedFetch(url, { cache: \'no-store\' }).then(async response => {',
    replacement: '      const timedFetchBootstrap = fetchBootstrap ?? (url => fetchFn(url, { cache: \'no-store\' }).then(async response => {',
    description: 'production fetchBootstrap omits tenure AbortController wiring (RT-BOOT-NOTENURE)',
  },

  // --- pwa/v2/vault.mjs & pwa/v2/onboarding.mjs ---
  {
    id: 'VA01',
    file: 'pwa/v2/vault.mjs',
    suite: 'tests/v2/onboarding.mjs',
    target: "  return subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);",
    replacement: "  return subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);",
    description: 'vault generates an extractable AES-GCM key instead of non-extractable',
  },
  {
    id: 'VA02',
    file: 'pwa/v2/vault.mjs',
    suite: 'tests/v2/onboarding.mjs',
    target: "function vaultAad(deploymentId) {\n  return canonical(['proxeny-v2-vault-v1', deploymentId]);\n}",
    replacement: "function vaultAad() {\n  return canonical(['proxeny-v2-vault-v1']);\n}",
    description: 'vault AES-GCM AAD omits deploymentId allowing cross-community ciphertext transplant',
  },
  {
    id: 'VA03',
    file: 'pwa/v2/vault.mjs',
    suite: 'tests/v2/onboarding.mjs',
    target: "  if (!validateMnemonic(mnemonic, englishWordlist)) {\n    throw new Error('Invalid 12-word BIP-39 recovery phrase');\n  }",
    replacement: '  if (false) {}',
    description: 'parseRecoveryMnemonic accepts invalid BIP-39 checksum',
  },
  {
    id: 'VA04',
    file: 'pwa/v2/vault.mjs',
    suite: 'tests/v2/onboarding.mjs',
    target: "  if (!isTargeted && !isBearer) {\n    throw new Error('Invite certificate must have admit_kind InviteClaim or BearerInvite');\n  }",
    replacement: '  if (false) {}',
    description: 'parseInviteBundle accepts non-InviteClaim/BearerInvite admit_kind',
  },
  {
    id: 'VA05',
    file: 'pwa/v2/vault.mjs',
    suite: 'tests/v2/onboarding.mjs',
    target: '      if (status === PinPersistenceStatus.Fenced) {\n        return { status: VaultStatus.Fenced, record: null };\n      }',
    replacement: '      if (false) {}',
    description: 'vault.save masks PinPersistenceStatus.Fenced as Unavailable instead of VaultStatus.Fenced',
  },
  {
    id: 'OB01',
    file: 'pwa/v2/onboarding.mjs',
    suite: 'tests/v2/onboarding.mjs',
    target: '        && claim.pk.toLowerCase() === identity.personaPk0Hex',
    replacement: '        && true',
    description: 'detectMemberStanding treats another member slot-0 claim as ours',
  },
  {
    id: 'OB02',
    file: 'pwa/v2/onboarding.mjs',
    suite: 'tests/v2/onboarding.mjs',
    target: '  if (!vault.backedUp) {\n    return {\n      step: OnboardingStep.ConfirmSeedBackup,',
    replacement: '  if (false) {\n    return {\n      step: OnboardingStep.ConfirmSeedBackup,',
    description: 'deriveOnboardingView skips ConfirmSeedBackup before user confirms saving recovery phrase',
  },
  {
    id: 'OB03',
    file: 'pwa/v2/onboarding.mjs',
    suite: 'tests/v2/onboarding.mjs',
    target: '  if (slotEntry && (slotEntry.status === ClaimSlotStatus.Posting || slotEntry.status === ClaimSlotStatus.Unknown)) {\n    return {\n      step: OnboardingStep.RetryPendingClaim,',
    replacement: '  if (false) {\n    return {\n      step: OnboardingStep.RetryPendingClaim,',
    description: 'deriveOnboardingView hides RetryPendingClaim when slot-0 claim is Posting/Unknown',
  },
  {
    id: 'OB04',
    file: 'pwa/v2/onboarding.mjs',
    suite: 'tests/v2/onboarding.mjs',
    target: '  if (!sessionPosture || sessionPosture.gate !== SessionGate.Ready || !protocolState) {',
    replacement: '  if (!protocolState) {',
    description: 'deriveOnboardingView renders onboarding actions while session is Parked or Halted',
  },
  {
    id: 'OB05',
    file: 'pwa/v2/onboarding.mjs',
    suite: 'tests/v2/onboarding.mjs',
    target: '  if (slotEntry && slotEntry.status === ClaimSlotStatus.Confirmed) {\n    return {\n      step: OnboardingStep.AwaitClaimConfirmation,',
    replacement: '  if (false) {\n    return {\n      step: OnboardingStep.AwaitClaimConfirmation,',
    description: 'deriveOnboardingView falls through to ClaimHandle before confirmed claim lands in checkpoint',
  },
  {
    id: 'OB06',
    file: 'pwa/v2/onboarding.mjs',
    suite: 'tests/v2/onboarding.mjs',
    target: '  if (!resolvedHandles || !(resolvedHandles.owners instanceof Map)) {\n    return { status: HandleAvailability.Unknown, normalized, owner: null };\n  }',
    replacement: '  if (!resolvedHandles || !(resolvedHandles.owners instanceof Map)) {\n    return { status: HandleAvailability.Available, normalized, owner: null };\n  }',
    description: 'checkHandleAvailability fails open as Available when handle registry has not been resolved',
  },
  {
    id: 'OB07',
    file: 'pwa/v2/onboarding.mjs',
    suite: 'tests/v2/onboarding.mjs',
    target: '      const displayHandle = handleCollision\n        ? null\n        : (verifiedHandle?.handle ?? vault.handle ?? null);',
    replacement: '      const displayHandle = verifiedHandle?.handle ?? vault.handle ?? null;',
    description: 'deriveOnboardingView displays colliding handle from vault even when another member won FirstClaimWins',
  },
  {
    id: 'OB08',
    file: 'pwa/v2/onboarding.mjs',
    suite: 'tests/v2/onboarding.mjs',
    target: '  if (standing.confirmedClaimSeq !== null) {\n    if (!boardKeyHex) {\n      return {\n        step: OnboardingStep.AwaitRolloverWrap,',
    replacement: '  if (standing.confirmedClaimSeq !== null) {\n    if (false) {\n      return {\n        step: OnboardingStep.AwaitRolloverWrap,',
    description: 'deriveOnboardingView skips AwaitRolloverWrap when rollover claim landed without K_board',
  },
  {
    id: 'OB09',
    file: 'pwa/v2/onboarding.mjs',
    suite: 'tests/v2/onboarding.mjs',
    target: '  if (!boardKeyHex || standing.hasPublishedName) {\n    return {\n      step: OnboardingStep.ClaimRolloverPersona,',
    replacement: '  if (false) {\n    return {\n      step: OnboardingStep.ClaimRolloverPersona,',
    description: 'deriveOnboardingView skips ClaimRolloverPersona on Term 2+ rollover before K_board wrap',
  },
  {
    id: 'OB11',
    file: 'pwa/v2/onboarding.mjs',
    suite: 'tests/v2/settings_and_jobs.mjs',
    target: '    const joinMatchesIdentity = !progress?.joinCommitment || progress.joinCommitment === identity.epochCommitment;',
    replacement: '    const joinMatchesIdentity = true;',
    description: 'deriveOnboardingView ignores joinCommitment and traps a second member on AwaitEnrollmentSeal',
  },
  {
    id: 'OB12',
    file: 'pwa/v2/onboarding.mjs',
    suite: 'tests/v2/settings_and_jobs.mjs',
    target: '      !rawSlotEntry.personaPkHex\n      || rawSlotEntry.personaPkHex === identity.personaPk0Hex\n      || rawSlotEntry.personaPkHex === identity.rotatedPersonaPk0Hex',
    replacement: '      true',
    description: 'deriveOnboardingView accepts an unrelated third-party personaPkHex in claimedSlots',
  },
  {
    id: 'AD10',
    file: 'pwa/v2/unread.mjs',
    suite: 'tests/v2/settings_and_jobs.mjs',
    target: '    // RevokeBan tombstones the slot by zeroing tag_nonce.\n    if (tagNonce === 0n) continue;',
    replacement: '    // RevokeBan tombstones the slot by zeroing tag_nonce.\n    if (false) continue;',
    description: 'listActiveBannedHandles fails to exclude tombstoned (revoked) ban slots',
  },
  {
    id: 'OB10',
    file: 'pwa/v2/vault.mjs',
    suite: 'tests/v2/onboarding.mjs',
    target: '      if (typeof claim.wrapOwnerPkE === \'string\' && claim.wrapOwnerPkE.toLowerCase() === wrapOwnerPkHex) {',
    replacement: '      if (true) {',
    description: 'deriveMemberIdentity adopts legacy epoch claim without verifying wrapOwnerPkE ownership',
  },
  {
    id: 'BC01',
    file: 'pwa/v2/blob_cache.mjs',
    suite: 'tests/v2/onboarding.mjs',
    target: '      if (verifyDigest(stored) !== key) {\n        map.delete(key);\n        return null;\n      }',
    replacement: '      if (false) {}',
    description: 'blob cache returns corrupted bytes without verifying SHA-256 digest on read',
  },
  {
    id: 'BC02',
    file: 'pwa/v2/runtime.mjs',
    suite: 'tests/v2/onboarding.mjs',
    target: '    if (blobCache && typeof digestHex === \'string\' && await blobCache.hasVerified(digestHex)) {\n      return undefined;\n    }',
    replacement: '    if (false) {}',
    description: 'createDefaultBlobCredential solves PoW even when blob is already verified in local cache',
  },

  // --- pwa/v2/board.mjs ---
  {
    id: 'BD01',
    file: 'pwa/v2/board.mjs',
    suite: 'tests/v2/board.mjs',
    target: "function boardAad({ deploymentId, epoch, kind, objectId, targetHash }) {\n  return canonical([\n    'proxeny-board-aead-v2',\n    deploymentId,\n    String(BigInt(epoch)),\n    kind,\n    objectId.toLowerCase(),\n    targetHash ? targetHash.toLowerCase() : '',\n  ]);\n}",
    replacement: "function boardAad({ deploymentId, epoch, kind }) {\n  return canonical(['proxeny-board-aead-v2', deploymentId, String(BigInt(epoch)), kind]);\n}",
    description: 'board AEAD AAD omits objectId/targetHash allowing cross-object ciphertext transplant',
  },
  {
    id: 'BD02',
    file: 'pwa/v2/board.mjs',
    suite: 'tests/v2/board.mjs',
    target: '    sigOk = verifyEd25519StrictBytes(hexToBytes(authorPkHex), sigPreimage, hexToBytes(envelope.authorSig));\n  } catch {\n    sigOk = false;\n  }\n  if (!sigOk) {\n    return { ok: false, reason: BoardRejectReason.InvalidAuthorSig };\n  }',
    replacement: '    sigOk = true;\n  } catch {\n    sigOk = true;\n  }',
    description: 'openAndVerifyBoardItem skips Ed25519 author signature check allowing impersonation',
  },
  {
    id: 'BD03',
    file: 'pwa/v2/board.mjs',
    suite: 'tests/v2/board.mjs',
    target: '  const claim = protocolState?.claims instanceof Map\n    ? protocolState.claims.get(BigInt(envelope.authorClaimSeq))\n    : null;\n  if (!claim || BigInt(claim.epoch) !== ep || Number(claim.slot) !== PersonaSlot.Primary || typeof claim.pk !== \'string\') {\n    return { ok: false, reason: BoardRejectReason.UnknownAuthorClaim };\n  }',
    replacement: '  const claim = protocolState?.claims instanceof Map\n    ? protocolState.claims.get(BigInt(envelope.authorClaimSeq))\n    : null;\n  if (!claim || typeof claim.pk !== \'string\') {\n    return { ok: false, reason: BoardRejectReason.UnknownAuthorClaim };\n  }',
    description: 'openAndVerifyBoardItem accepts authorClaimSeq from a different epoch',
  },
  {
    id: 'BD04',
    file: 'pwa/v2/board.mjs',
    suite: 'tests/v2/board.mjs',
    target: '    } else if (item.op === BoardOp.EditPost) {\n      const target = postsById.get(item.fields.targetObjectId);\n      if (!target || target.deleted) continue;\n      const authorized = target.anonEditPkHex\n        ? Boolean(item.anonEditPkHex && item.anonEditPkHex === target.anonEditPkHex)\n        : Boolean(item.authorPkHex && item.authorPkHex === target.authorPkHex);\n      if (!authorized) continue;',
    replacement: '    } else if (item.op === BoardOp.EditPost) {\n      const target = postsById.get(item.fields.targetObjectId);\n      if (!target || target.deleted) continue;',
    description: 'projectBoardThreads allows another member to edit someone else post',
  },
  {
    id: 'BD05',
    file: 'pwa/v2/board.mjs',
    suite: 'tests/v2/board.mjs',
    target: '    } else if (item.op === BoardOp.DeletePost) {\n      const target = postsById.get(item.fields.targetObjectId);\n      if (!target) continue;\n      const authorized = target.anonEditPkHex\n        ? Boolean(item.anonEditPkHex && item.anonEditPkHex === target.anonEditPkHex)\n        : Boolean(item.authorPkHex && item.authorPkHex === target.authorPkHex);\n      if (!authorized) continue;',
    replacement: '    } else if (item.op === BoardOp.DeletePost) {\n      const target = postsById.get(item.fields.targetObjectId);\n      if (!target) continue;',
    description: 'projectBoardThreads allows another member to delete someone else post',
  },
  {
    id: 'BD06',
    file: 'pwa/v2/board.mjs',
    suite: 'tests/v2/board.mjs',
    target: '    } else if (item.op === BoardOp.EditComment) {\n      const target = post.commentsById.get(item.fields.targetObjectId);\n      if (!target || target.deleted) continue;\n      if (!target.authorPkHex || !item.authorPkHex || target.authorPkHex !== item.authorPkHex) continue;',
    replacement: '    } else if (item.op === BoardOp.EditComment) {\n      const target = post.commentsById.get(item.fields.targetObjectId);\n      if (!target || target.deleted) continue;',
    description: 'projectBoardThreads allows another member to edit someone else comment',
  },

  // --- pwa/v2/passkey.mjs ---
  {
    id: 'PK01',
    file: 'pwa/v2/passkey.mjs',
    suite: 'tests/v2/onboarding.mjs',
    target: "  return canonical(['proxeny-v2-device-passkey-wrap-v1', deploymentId, origin, credentialIdHex]);",
    replacement: "  return canonical(['proxeny-v2-device-passkey-wrap-v1', deploymentId, credentialIdHex]);",
    description: 'passkeyWrapContext omits origin allowing cross-origin passkey wrap transplant',
  },
  {
    id: 'PK02',
    file: 'pwa/v2/passkey.mjs',
    suite: 'tests/v2/onboarding.mjs',
    target: "  return canonical(['proxeny-v2-device-passphrase-wrap-v1', deploymentId, origin]);",
    replacement: "  return canonical(['proxeny-v2-device-passphrase-wrap-v1', deploymentId]);",
    description: 'passphraseWrapContext omits origin allowing cross-origin passphrase wrap transplant',
  },
  {
    id: 'PK03',
    file: 'pwa/v2/passkey.mjs',
    suite: 'tests/v2/onboarding.mjs',
    target: '    !Number.isSafeInteger(raw.iterations) || raw.iterations < MIN_PBKDF2_ITERATIONS',
    replacement: '    !Number.isSafeInteger(raw.iterations) || raw.iterations < 1',
    description: 'parsePassphraseWrap accepts dangerously low PBKDF2 iteration count',
  },
  {
    id: 'PK04',
    file: 'pwa/v2/vault.mjs',
    suite: 'tests/v2/onboarding.mjs',
    target: '    lock() {\n      unlockedRecord = null;\n      unlockMethod = VaultUnlockMethod.Locked;\n      activePasskeyKey = null;\n      activePasskeyContext = null;\n      activePassphraseKey = null;\n      activePassphraseContext = null;\n      masterDekHex = null;\n      masterDekKey = null;\n      rawVaultEnv = null;\n    },',
    replacement: '    lock() {\n      unlockMethod = VaultUnlockMethod.Locked;\n    },',
    description: 'protected vault lock() leaves decrypted record and keys in memory',
  },

  // --- pwa/v2/board.mjs (private replies) & sdk/v2/links.mjs ---
  {
    id: 'BD07',
    file: 'pwa/v2/board.mjs',
    suite: 'tests/v2/board.mjs',
    target: "    const symKey = deriveHkdf(\n      sharedSecret,\n      ['proxeny-private-reply-key-v2', deploymentId, String(BigInt(epoch)), objectId, postObjectId],\n      32,\n    );",
    replacement: "    const symKey = deriveHkdf(\n      sharedSecret,\n      ['proxeny-private-reply-key-v2', deploymentId, String(BigInt(epoch)), objectId],\n      32,\n    );",
    description: 'openAndVerifyPrivateReply HKDF key derivation omits postObjectId',
  },
  {
    id: 'BD08',
    file: 'pwa/v2/board.mjs',
    suite: 'tests/v2/board.mjs',
    target: '  if (!sigOk) {\n    return { ok: false, reason: BoardRejectReason.InvalidAuthorSig };\n  }\n\n  const owned = findOwnedHandle({ resolvedHandles, personaPkHex: senderPkHex });',
    replacement: '  if (false) {}\n\n  const owned = findOwnedHandle({ resolvedHandles, personaPkHex: senderPkHex });',
    description: 'openAndVerifyPrivateReply skips sender Ed25519 signature verification',
  },
  {
    id: 'LG01',
    file: 'sdk/v2/links.mjs',
    suite: 'tests/v2/board.mjs',
    target: "  if (surface === LinkSurface.Board && policy === LinkPolicy.Disallow) {\n    return {\n      status: ComposerLinkStatus.Blocked,",
    replacement: "  if (false) {\n    return {\n      status: ComposerLinkStatus.Blocked,",
    description: 'inspectComposerFields ignores LinkPolicy.Disallow on boards',
  },
  {
    id: 'LG02',
    file: 'sdk/v2/links.mjs',
    suite: 'tests/v2/board.mjs',
    target: "  if (lower.startsWith('utm_') || GLOBAL_TRACKING_PARAMS.has(lower)) return true;",
    replacement: "  if (false) return true;",
    description: 'isTrackingParam fails to detect utm_* and global tracking params',
  },

  // --- pwa/v2/polls.mjs ---
  {
    id: 'PL01',
    file: 'pwa/v2/polls.mjs',
    suite: 'tests/v2/polls.mjs',
    target: "function pollAad({ deploymentId, epoch, pollId }) {\n  return canonical(['proxeny-poll-aead-v2', deploymentId, String(BigInt(epoch)), pollId.toLowerCase()]);\n}",
    replacement: "function pollAad({ deploymentId, epoch }) {\n  return canonical(['proxeny-poll-aead-v2', deploymentId, String(BigInt(epoch))]);\n}",
    description: 'pollAad omits pollId allowing cross-poll ciphertext transplant',
  },
  {
    id: 'PL02',
    file: 'pwa/v2/polls.mjs',
    suite: 'tests/v2/polls.mjs',
    target: '  if (!sigOk) {\n    return { ok: false, reason: BoardRejectReason.InvalidAuthorSig };\n  }',
    replacement: '  if (false) {}',
    description: 'openAndVerifyPollItem skips Ed25519 author signature verification',
  },
  {
    id: 'PL03',
    file: 'pwa/v2/polls.mjs',
    suite: 'tests/v2/polls.mjs',
    target: '  if (cleanOptions.length < MIN_POLL_OPTIONS || cleanOptions.length > MAX_POLL_OPTIONS) {\n    throw new Error(`Polls must have between ${MIN_POLL_OPTIONS} and ${MAX_POLL_OPTIONS} options`);\n  }',
    replacement: '  if (false) {}',
    description: 'normalizePollDefinition accepts single-option or empty polls',
  },
  {
    id: 'PL04',
    file: 'pwa/v2/polls.mjs',
    suite: 'tests/v2/polls.mjs',
    target: '      || parsed.c < 0\n      || parsed.c >= optionCount',
    replacement: '      || parsed.c < 0',
    description: 'openPollBallot accepts out-of-range choice index >= optionCount',
  },

  // --- pwa/v2/messages.mjs ---
  {
    id: 'DM01',
    file: 'pwa/v2/messages.mjs',
    suite: 'tests/v2/messages.mjs',
    target: '  const canonicalThreadHash = deriveDmThreadHash(deploymentId, ep, senderPkHex, recipientPkHex);\n  if (envelope.v === DmEnvelopeVersion.LegacyDeterministic && canonicalThreadHash !== wireTargetHash) {\n    return { ok: false, reason: BoardRejectReason.InvalidPayload };\n  }',
    replacement: '  const canonicalThreadHash = deriveDmThreadHash(deploymentId, ep, senderPkHex, recipientPkHex);\n  if (false) {}',
    description: 'openAndVerifyDirectMessage skips legacy v1 threadHash participant binding check',
  },
  {
    id: 'DM02',
    file: 'pwa/v2/messages.mjs',
    suite: 'tests/v2/messages.mjs',
    target: '  if (!sigOk) {\n    return { ok: false, reason: BoardRejectReason.InvalidAuthorSig };\n  }',
    replacement: '  if (false) {}',
    description: 'openAndVerifyDirectMessage skips Ed25519 sender signature check',
  },
  {
    id: 'DM03',
    file: 'pwa/v2/messages.mjs',
    suite: 'tests/v2/messages.mjs',
    target: '    } else if (item.op === DmOp.DeleteMessage) {\n      const target = conv.messagesById.get(item.targetMessageId);\n      if (!target) continue;\n      if (target.senderPkHex !== item.senderPkHex) continue;',
    replacement: '    } else if (item.op === DmOp.DeleteMessage) {\n      const target = conv.messagesById.get(item.targetMessageId);\n      if (!target) continue;',
    description: 'projectDmConversations allows a peer to delete someone else DM',
  },
  {
    id: 'DM04',
    file: 'pwa/v2/messages.mjs',
    suite: 'tests/v2/messages.mjs',
    target: '  const visible = showIgnored ? all : all.filter(c => !c.ignored);',
    replacement: '  const visible = all;',
    description: 'projectDmConversations leaks set-aside conversations when showIgnored is false',
  },

  // --- pwa/v2/admin.mjs ---
  {
    id: 'AD01',
    file: 'pwa/v2/admin.mjs',
    suite: 'tests/v2/admin.mjs',
    target: '    if (edMatch && pqMatch) {',
    replacement: '    if (edMatch) {',
    description: 'deriveAdminSigningActor grants admin role on Ed25519 match alone without checking ML-DSA-65 half',
  },
  {
    id: 'AD02',
    file: 'pwa/v2/admin.mjs',
    suite: 'tests/v2/admin.mjs',
    target: "    if (expectedDeploymentId && parsed.d !== expectedDeploymentId) {\n      return { kind: ScannedQrKind.Invalid, error: 'QR payload is for a different community deployment' };\n    }",
    replacement: '    if (false) {}',
    description: 'parseScannedQrPayload accepts Direct-Admit QR from a different community deployment',
  },
  {
    id: 'AD03',
    file: 'pwa/v2/admin.mjs',
    suite: 'tests/v2/admin.mjs',
    target: "    if (!(publicKey instanceof Uint8Array) || publicKey.length !== XWING_PUBKEY_BYTES) {\n      return { kind: ScannedQrKind.Invalid, error: 'Direct-Admit public key must be 1216 bytes (X-Wing)' };\n    }",
    replacement: '    if (false) {}',
    description: 'parseScannedQrPayload accepts truncated non-X-Wing public key',
  },
  {
    id: 'AD04',
    file: 'pwa/v2/admin.mjs',
    suite: 'tests/v2/admin.mjs',
    target: '  if (DECIMAL_RE.test(trimmed) && BigInt(trimmed) > 0n) {',
    replacement: '  if (DECIMAL_RE.test(trimmed)) {',
    description: 'parseScannedQrPayload accepts zero directory ID',
  },
  {
    id: 'AD05',
    file: 'pwa/v2/admin.mjs',
    suite: 'tests/v2/admin.mjs',
    target: "    if (!isAccepted) {\n      throw new Error('Target persona must publish ModAccept before being appointed as moderator');\n    }",
    replacement: '    if (false) {}',
    description: 'buildNextModeratorRoster appoints moderator without ModAccept',
  },
  {
    id: 'AD06',
    file: 'pwa/v2/admin.mjs',
    suite: 'tests/v2/admin.mjs',
    target: "  if (expectedDeploymentId && parsed.d !== expectedDeploymentId) {\n    return { ok: false, error: 'Challenge is for a different community deployment' };\n  }",
    replacement: '  if (false) {}',
    description: 'parseDirectAdmitChallenge accepts challenge from a different deployment',
  },
  {
    id: 'AD07',
    file: 'pwa/v2/admin.mjs',
    suite: 'tests/v2/admin.mjs',
    target: "  if (expectedDirectoryId && cert.directory_id_hash !== String(expectedDirectoryId)) {\n    return { ok: false, error: 'Direct-Admit certificate is bound to a different Directory ID' };\n  }",
    replacement: '  if (false) {}',
    description: 'parseDirectAdmitConfirm accepts certificate bound to a different Directory ID',
  },
  {
    id: 'AD08',
    file: 'pwa/v2/rollover.mjs',
    suite: 'tests/v2/admin.mjs',
    target: '  if (!Number.isSafeInteger(maxCount) || maxCount < 1 || maxCount > MAX_WRAPS_PER_OPEN) {',
    replacement: '  if (!Number.isSafeInteger(maxCount) || maxCount < 1) {',
    description: 'selectUnwrappedPeerClaims allows more than MAX_WRAPS_PER_OPEN peer wraps',
  },
  {
    id: 'AD09',
    file: 'sdk/v2/client.mjs',
    suite: 'tests/v2/admin.mjs',
    target: "  const role = moderator ? 'bound_moderator' : 'admin';",
    replacement: "  const role = 'admin';",
    description: 'submitModeration signs moderator actions with admin role instead of bound_moderator',
  },

  // --- pwa/v2/guide.mjs & pwa/v2/unread.mjs ---
  {
    id: 'GU01',
    file: 'pwa/v2/guide.mjs',
    suite: 'tests/v2/guide_and_unread.mjs',
    target: '    case V2OnboardingMode.InviteOnly:\n      return Boolean(hasPendingInvite);',
    replacement: '    case V2OnboardingMode.InviteOnly:\n      return true;',
    description: 'canGenerateNewPhrase permits uninvited phrase generation in InviteOnly mode',
  },
  {
    id: 'GU02',
    file: 'pwa/v2/guide.mjs',
    suite: 'tests/v2/guide_and_unread.mjs',
    target: "  if (/[\\x00-\\x09\\x0b-\\x1f\\x7f]/u.test(normalized)) {\n    throw new Error('Guide body contains disallowed control characters');\n  }",
    replacement: '  if (false) {}',
    description: 'parseGuideBlocks allows ASCII control characters in community copy',
  },
  {
    id: 'GU03',
    file: 'pwa/v2/unread.mjs',
    suite: 'tests/v2/guide_and_unread.mjs',
    target: "    || parsed.genesisHash.toLowerCase() !== expected",
    replacement: '    || false',
    description: 'parseTabSession accepts sessionStorage entropy from a different genesisHash',
  },
  {
    id: 'GU04',
    file: 'pwa/v2/unread.mjs',
    suite: 'tests/v2/guide_and_unread.mjs',
    target: '    if (conv.ignored) continue;',
    replacement: '    if (false) continue;',
    description: 'countUnreadDirectMessages counts archived/ignored conversations toward unread badge',
  },
  {
    id: 'GU05',
    file: 'scripts/bootstrap-v2.mjs',
    suite: 'tests/v2/guide_and_unread.mjs',
    target: "  if (existsSync(join(outDir, 'genesis.json')) && !flags.force) {\n    throw new Error(`Refusing to overwrite existing ${join(outDir, 'genesis.json')} without --force`);\n  }",
    replacement: '  if (false) {}',
    description: 'bootstrap-v2 init silently overwrites existing genesis.json without --force',
  },
  {
    id: 'GU06',
    file: 'pwa/v2/unread.mjs',
    suite: 'tests/v2/guide_and_unread.mjs',
    target: 'export function shouldAllowTabSession({ hasSavedPasskey = false, hasSavedPassphrase = false } = {}) {\n  return !hasSavedPasskey && !hasSavedPassphrase;\n}',
    replacement: 'export function shouldAllowTabSession() {\n  return true;\n}',
    description: 'shouldAllowTabSession permits sessionStorage bypass even when passkey or passphrase is configured',
  },
  {
    id: 'GU07',
    file: 'pwa/v2/board.mjs',
    suite: 'tests/v2/settings_and_jobs.mjs',
    target: '  const authorPkHex = claim.pk.toLowerCase();\n  if (\n    authorModerationPolicy !== AuthorModerationPolicy.IncludeForStewardAudit\n    && isModeratedAuthor({ protocolState, personaPkHex: authorPkHex })\n  ) {\n    return { ok: false, reason: BoardRejectReason.AuthorModerated };\n  }',
    replacement: '  const authorPkHex = claim.pk.toLowerCase();',
    description: 'openAndVerifyBoardItem fails to drop content signed by a server-muted or ban-suspended inner author',
  },

  // --- pwa/v2/community_settings.mjs & pwa/v2/jobs.mjs ---
  {
    id: 'CS01',
    file: 'pwa/v2/community_settings.mjs',
    suite: 'tests/v2/settings_and_jobs.mjs',
    target: '  const sigOk = verifyHybridValue(signer.signing, sigValue, envelope.adminSig);\n  if (!sigOk) {\n    return { ok: false, reason: SettingsRejectReason.InvalidAdminSig };\n  }',
    replacement: '  const sigOk = true;',
    description: 'openAndVerifyCommunitySetting skips hybrid Ed25519+ML-DSA-65 admin signature verification',
  },
  {
    id: 'CS02',
    file: 'pwa/v2/community_settings.mjs',
    suite: 'tests/v2/settings_and_jobs.mjs',
    target: '  return canonical([\n    \'proxeny-settings-aead-v2\',\n    deploymentId,\n    String(BigInt(epoch)),\n    objectId.toLowerCase(),\n  ]);',
    replacement: '  return canonical([\n    \'proxeny-settings-aead-v2\',\n    deploymentId,\n    String(BigInt(epoch)),\n  ]);',
    description: 'settingsAad omits objectId allowing cross-object settings ciphertext transplant',
  },
  {
    id: 'CS03',
    file: 'pwa/v2/community_settings.mjs',
    suite: 'tests/v2/settings_and_jobs.mjs',
    target: '    String(signerIndex),\n    fields,\n  ];',
    replacement: '    String(signerIndex),\n  ];',
    description: 'settingsSigValue omits fields allowing a member to tamper with MOTD/policy under a valid admin signature',
  },
  {
    id: 'JB01',
    file: 'pwa/v2/jobs.mjs',
    suite: 'tests/v2/settings_and_jobs.mjs',
    target: '    sigOk = verifyEd25519StrictBytes(hexToBytes(authorPkHex), sigPreimage, hexToBytes(envelope.authorSig));\n  } catch {\n    sigOk = false;\n  }\n  if (!sigOk) {\n    return { ok: false, reason: JobsRejectReason.InvalidAuthorSig };\n  }',
    replacement: '    sigOk = true;\n  } catch {\n    sigOk = true;\n  }',
    description: 'openAndVerifyJobListing skips Ed25519 author signature check allowing listing impersonation',
  },
  {
    id: 'JB02',
    file: 'pwa/v2/jobs.mjs',
    suite: 'tests/v2/settings_and_jobs.mjs',
    target: '    } else if (item.op === JobsOp.EditListing) {\n      const target = byId.get(item.fields.targetObjectId);\n      if (!target || target.deleted) continue;\n      if (target.anonEditPkHex) {\n        if (!item.anonEditPkHex || item.anonEditPkHex !== target.anonEditPkHex) continue;\n      } else if (!item.authorPkHex || target.authorPkHex !== item.authorPkHex) {\n        continue;\n      }',
    replacement: '    } else if (item.op === JobsOp.EditListing) {\n      const target = byId.get(item.fields.targetObjectId);\n      if (!target || target.deleted) continue;',
    description: 'projectJobListings allows another member to edit someone else listing',
  },
  {
    id: 'JB03',
    file: 'pwa/v2/jobs.mjs',
    suite: 'tests/v2/settings_and_jobs.mjs',
    target: '    } else if (item.op === JobsOp.DeleteListing) {\n      const target = byId.get(item.fields.targetObjectId);\n      if (!target) continue;\n      if (target.anonEditPkHex) {\n        if (!item.anonEditPkHex || item.anonEditPkHex !== target.anonEditPkHex) continue;\n      } else if (!item.authorPkHex || target.authorPkHex !== item.authorPkHex) {\n        continue;\n      }',
    replacement: '    } else if (item.op === JobsOp.DeleteListing) {\n      const target = byId.get(item.fields.targetObjectId);\n      if (!target) continue;',
    description: 'projectJobListings allows another member to delete someone else listing',
  },
  {
    id: 'JB04',
    file: 'pwa/v2/jobs.mjs',
    suite: 'tests/v2/settings_and_jobs.mjs',
    target: '    if (raw.availability !== undefined) {\n      throw new Error(\'Roles cannot specify candidate availability\');\n    }',
    replacement: '    if (false) {}',
    description: 'parseJobPayload accepts candidate availability on Role listings',
  },
  {
    id: 'JB05',
    file: 'pwa/v2/jobs.mjs',
    suite: 'tests/v2/settings_and_jobs.mjs',
    target: '      if (target.anonEditPkHex) {\n        if (!item.anonEditPkHex || item.anonEditPkHex !== target.anonEditPkHex) continue;\n      } else if (!item.authorPkHex || target.authorPkHex !== item.authorPkHex) {\n        continue;\n      }\n      if (item.fields.job.kind !== target.job.kind) continue;',
    replacement: '      if (item.fields.job.kind !== target.job.kind) continue;',
    description: 'projectJobListings allows another member ephemeral key to edit an anonymous listing',
  },
  {
    id: 'JB06',
    file: 'pwa/v2/jobs.mjs',
    suite: 'tests/v2/settings_and_jobs.mjs',
    target: '    if (listing.modHidden) {\n      // Do not leak hidden listing metadata or body text via filter/search probing.\n      return !track && !experience && !workType && tokens.length === 0;\n    }',
    replacement: '    if (false) {}',
    description: 'filterJobCards leaks modHidden listing text/metadata via search or filter probing',
  },
  {
    id: 'BD09',
    file: 'pwa/v2/board.mjs',
    suite: 'tests/v2/settings_and_jobs.mjs',
    target: '  if (item?.attribution === AttributionMode.Anonymous) return \'Anonymous\';',
    replacement: '  if (false) return \'Anonymous\';',
    description: 'formatBoardAuthorLabel leaks @handle on anonymous posts and replies',
  },
  {
    id: 'BD10',
    file: 'pwa/v2/board.mjs',
    suite: 'tests/v2/settings_and_jobs.mjs',
    target: '      anonSigOk = verifyEd25519StrictBytes(hexToBytes(anonEditPkHex), sigPreimage, hexToBytes(anonSigHex));\n    } catch {\n      anonSigOk = false;\n    }\n    if (!anonSigOk) {\n      return { ok: false, reason: BoardRejectReason.InvalidAuthorSig };\n    }',
    replacement: '      anonSigOk = true;\n    } catch {\n      anonSigOk = true;\n    }',
    description: 'openAndVerifyBoardItem skips Ed25519 anonSig check on ephemeral anonymous envelopes',
  },
  {
    id: 'BD11',
    file: 'pwa/v2/board.mjs',
    suite: 'tests/v2/settings_and_jobs.mjs',
    target: '      const authorized = target.anonEditPkHex\n        ? Boolean(item.anonEditPkHex && item.anonEditPkHex === target.anonEditPkHex)\n        : Boolean(item.authorPkHex && item.authorPkHex === target.authorPkHex);\n      if (!authorized) continue;\n      target.subject = item.fields.subject;',
    replacement: '      target.subject = item.fields.subject;',
    description: 'projectBoardThreads allows another member ephemeral key to edit an anonymous post',
  },

  // --- pwa/v2/intro.mjs ---
  {
    id: 'IN01',
    file: 'pwa/v2/intro.mjs',
    suite: 'tests/v2/intro.mjs',
    target: '  if (digest(bytes) !== expectedHash) {\n    return { ok: false, reason: IntroRejectReason.HashMismatch };\n  }',
    replacement: '  if (false) {}',
    description: 'openAndVerifyIntroContact skips packageHash verification allowing coordinator ciphertext substitution after Accept',
  },
  {
    id: 'IN02',
    file: 'pwa/v2/intro.mjs',
    suite: 'tests/v2/intro.mjs',
    target: '    sigOk = verifyEd25519StrictBytes(hexToBytes(normSender), sigPreimage, hexToBytes(parsed.senderSig.toLowerCase()));\n  } catch {\n    sigOk = false;\n  }\n  if (!sigOk) {\n    return { ok: false, reason: IntroRejectReason.InvalidSenderSig };\n  }',
    replacement: '    sigOk = true;\n  } catch {\n    sigOk = true;\n  }',
    description: 'openAndVerifyIntroContact skips Ed25519 senderSig verification allowing contact spoofing',
  },
  {
    id: 'IN03',
    file: 'pwa/v2/intro.mjs',
    suite: 'tests/v2/intro.mjs',
    target: 'function introKeyWrapKdf(sharedSecret, { deploymentId, epoch, hid, role }) {\n  return deriveHkdf(\n    sharedSecret,\n    [\'proxeny-intro-keywrap-kdf-v3\', deploymentId, String(BigInt(epoch)), hid.toLowerCase(), role],\n    32,\n  );\n}\n\nfunction introKeyWrapAad({ deploymentId, epoch, hid, role }) {\n  return canonical([\n    \'proxeny-intro-keywrap-aad-v3\',\n    deploymentId,\n    String(BigInt(epoch)),\n    hid.toLowerCase(),\n    role,\n  ]);\n}\n\nfunction introAad({ deploymentId, epoch, hid, role }) {\n  return canonical([\n    \'proxeny-intro-aead-v2\',\n    deploymentId,\n    String(BigInt(epoch)),\n    hid.toLowerCase(),\n    role,\n  ]);\n}',
    replacement: 'function introKeyWrapKdf(sharedSecret, { deploymentId }) {\n  return deriveHkdf(sharedSecret, [\'proxeny-intro-keywrap-kdf-v3\', deploymentId], 32);\n}\n\nfunction introKeyWrapAad({ deploymentId }) {\n  return canonical([\'proxeny-intro-keywrap-aad-v3\', deploymentId]);\n}\n\nfunction introAad({ deploymentId }) {\n  return canonical([\'proxeny-intro-aead-v2\', deploymentId]);\n}',
    description: 'intro key-wrap KDF and AEAD AAD omit epoch, hid, and role allowing cross-handshake ciphertext transplant',
  },
  {
    id: 'IN04',
    file: 'pwa/v2/intro.mjs',
    suite: 'tests/v2/intro.mjs',
    target: '  const wrapBytes = hexToBytes(keyWrapHex.toLowerCase());\n  if (wrapBytes.length !== INTRO_KEY_WRAP_BYTES) {\n    return { ok: false, reason: IntroRejectReason.InvalidKeyWrap };\n  }',
    replacement: '  const wrapBytes = hexToBytes(keyWrapHex.toLowerCase());',
    description: 'openAndVerifyIntroContact skips exact INTRO_KEY_WRAP_BYTES validation on Accept key wraps',
  },

  // --- pwa/v2/reports.mjs ---
  {
    id: 'RP01',
    file: 'pwa/v2/reports.mjs',
    suite: 'tests/v2/reports.mjs',
    target: '  if (!HEX_32B_RE.test(objectId) || targetHash !== expectedTarget) {\n    return { ok: false, reason: ReportRejectReason.WrongTargetHash };\n  }',
    replacement: '  if (!HEX_32B_RE.test(objectId)) {\n    return { ok: false, reason: ReportRejectReason.WrongTargetHash };\n  }',
    description: 'openAndVerifyReportItem accepts non-report responses by skipping targetHash domain check',
  },
  {
    id: 'RP02',
    file: 'pwa/v2/reports.mjs',
    suite: 'tests/v2/reports.mjs',
    target: '      const sigMatches = verifyIntroContactEvidence({',
    replacement: '      const sigMatches = true || verifyIntroContactEvidence({',
    description: 'openAndVerifyReportItem marks forged contact evidence as VerifiedSignedContact',
  },
  {
    id: 'RP03',
    file: 'pwa/v2/reports.mjs',
    suite: 'tests/v2/reports.mjs',
    target: '      const authorMatches = Boolean(\n        onLogEvidenceClaim\n        && claimedTargetAuthorPkHex\n        && cleanEvidence.senderPkHex === claimedTargetAuthorPkHex,\n      );',
    replacement: '      const authorMatches = Boolean(onLogEvidenceClaim);',
    description: 'openAndVerifyReportItem accepts contact evidence signed by someone other than the reported member',
  },
  {
    id: 'RP04',
    file: 'pwa/v2/reports.mjs',
    suite: 'tests/v2/reports.mjs',
    target: '    if (!authorized) {\n      return { ok: false, reason: ReportRejectReason.UnauthorizedMod };\n    }',
    replacement: '    if (false) {}',
    description: 'openAndVerifyReportItem allows an unauthorized non-steward member to resolve/dismiss abuse reports',
  },
  {
    id: 'RP05',
    file: 'pwa/v2/reports.mjs',
    suite: 'tests/v2/reports.mjs',
    target: '      if (!sigOk) {\n        return { ok: false, reason: ReportRejectReason.InvalidReporterSig };\n      }',
    replacement: '      if (false) {}',
    description: 'openAndVerifyReportItem accepts forged reporter Ed25519 signature on named abuse report',
  },
  {
    id: 'RP06',
    file: 'pwa/v2/reports.mjs',
    suite: 'tests/v2/reports.mjs',
    target: '      const authorMatches = Boolean(\n        onLogEvidenceClaim\n        && claimedTargetAuthorPkHex\n        && cleanEvidence.senderPkHex === claimedTargetAuthorPkHex,\n      );',
    replacement: '      const authorMatches = Boolean(claimedTargetAuthorPkHex && cleanEvidence.senderPkHex === claimedTargetAuthorPkHex);',
    description: 'openAndVerifyReportItem marks throwaway off-log key contact evidence as VerifiedSignedContact',
  },
  {
    id: 'RP07',
    file: 'pwa/v2/reports.mjs',
    suite: 'tests/v2/reports.mjs',
    target: '    if (!verifiedObj) {\n      return {\n        targetVerification: TargetVerification.Unverified,\n        targetEpoch: report.targetEpoch,\n        targetAuthorPkHex: null,\n        targetAuthorClaimSeq: null,\n        targetAuthorHandle: null,\n        verifiedSnippet: \'\',\n      };\n    }',
    replacement: '    if (!verifiedObj) {\n      return {\n        targetVerification: TargetVerification.VerifiedObject,\n        targetEpoch: report.targetEpoch,\n        targetAuthorPkHex: report.claimedTargetAuthorPkHex ?? null,\n        targetAuthorClaimSeq: null,\n        targetAuthorHandle: null,\n        verifiedSnippet: \'\',\n      };\n    }',
    description: 'resolveVerifiedReportTarget treats non-existent reported object as verified instead of Unverified',
  },
  {
    id: 'RP08',
    file: 'pwa/v2/reports.mjs',
    suite: 'tests/v2/reports.mjs',
    target: '      reporterCurrentlyMuted: reporterPkHex\n        ? isModeratedAuthor({ protocolState, personaPkHex: reporterPkHex })\n        : false,',
    replacement: '      reporterCurrentlyMuted: false,',
    description: 'openAndVerifyReportItem fails to flag reporterCurrentlyMuted when reporter is server-muted',
  },
  {
    id: 'RP09',
    file: 'pwa/v2/reports.mjs',
    suite: 'tests/v2/reports.mjs',
    target: '        if (excludedPk && pkHex === excludedPk) {\n          // Include a cryptographically indistinguishable decoy slot so neither members\n          // nor the accused moderator can infer from slot count or IDs who was excluded.\n          const decoyId = `decoy:mod:${pkHex}`;\n          if (!seenIds.has(decoyId)) {\n            seenIds.add(decoyId);\n            recipients.push({ id: decoyId, kind: \'decoy\', isDecoy: true });\n          }\n          continue;\n        }',
    replacement: '        if (false) continue;',
    description: 'collectStewardRecipients wraps abuse report to the accused moderator',
  },
  {
    id: 'RP10',
    file: 'pwa/v2/reports.mjs',
    suite: 'tests/v2/reports.mjs',
    target: '      if (item.resolverKind === \'moderator\' && typeof item.resolverBoundPkHash === \'string\') {\n        const accusedPk = target.targetAuthorPkHex ?? target.claimedTargetAuthorPkHex ?? null;\n        if (accusedPk && HEX_32B_RE.test(accusedPk) && digest(hexToBytes(accusedPk)) === item.resolverBoundPkHash) {\n          continue;\n        }\n      }',
    replacement: '      if (false) {}',
    description: 'projectAbuseReports allows an accused moderator to self-dismiss a report targeting themselves',
  },
  {
    id: 'RP11',
    file: 'pwa/v2/reports.mjs',
    suite: 'tests/v2/reports.mjs',
    target: '  const padded = new Uint8Array(REPORT_PADDED_PLAINTEXT_BYTES).fill(0x20);\n  padded.set(payloadBytes, 0);\n  const ct = new Uint8Array(await globalThis.crypto.subtle.encrypt(\n    { name: \'AES-GCM\', iv, additionalData: aad },\n    aesKey,\n    padded,\n  ));',
    replacement: '  const ct = new Uint8Array(await globalThis.crypto.subtle.encrypt(\n    { name: \'AES-GCM\', iv, additionalData: aad },\n    aesKey,\n    payloadBytes,\n  ));',
    description: 'sealMultiRecipientPayload omits fixed-size padding on abuse report payloads',
  },

  // --- scripts/mutation-check.mjs ---
  {
    id: 'MC01',
    file: 'scripts/mutation-check.mjs',
    suite: 'tests/v2/mutation_gate.mjs',
    target: '  try {\n    process.kill(-pid, signal);',
    replacement: '  try {\n    process.kill(pid, signal);',
    description: 'kill only top-level child pid instead of entire process group on timeout',
  },
  {
    id: 'MC02',
    file: 'scripts/mutation-check.mjs',
    suite: 'tests/v2/mutation_gate.mjs',
    target: '        detached: process.platform !== \'win32\',',
    replacement: '        detached: false,',
    description: 'spawn test runner without detached process group',
  },
  // --- Security hardening guards (Slices 2-3) ---
  {
    id: 'SG01',
    file: 'pwa/v2/board.mjs',
    suite: 'tests/v2/board.mjs',
    target: '    if (kind !== BoardContentKind.Board) {\n      return { ok: false, reason: BoardRejectReason.InvalidPayload };\n    }',
    replacement: '    if (false) {\n      return { ok: false, reason: BoardRejectReason.InvalidPayload };\n    }',
    description: 'accept ephemeral anonymous v2 envelopes on comment operations',
  },
  {
    id: 'SG02',
    file: 'pwa/v2/board.mjs',
    suite: 'tests/v2/board.mjs',
    target: '    if (postingPolicy === PostingPolicy.HandleRequired) {\n      return { ok: false, reason: BoardRejectReason.AnonymousDisallowed };\n    }',
    replacement: '    if (false) {\n      return { ok: false, reason: BoardRejectReason.AnonymousDisallowed };\n    }',
    description: 'skip reader-side HandleRequired posting policy on ephemeral anonymous posts',
  },
  {
    id: 'SG03',
    file: 'pwa/v2/unread.mjs',
    suite: 'tests/v2/board.mjs',
    target: '    hidden = payload.kind === \'HideObject\';',
    replacement: '    hidden = false;',
    description: 'ignore verified HideObject leaves in isObjectHiddenByModeration',
  },
  {
    id: 'SG04',
    file: 'pwa/v2/community_settings.mjs',
    suite: 'tests/v2/settings_and_jobs.mjs',
    target: '    if ((a.updatedAtMs ?? 0) !== (b.updatedAtMs ?? 0)) return (a.updatedAtMs ?? 0) - (b.updatedAtMs ?? 0);',
    replacement: '    if ((a.createdAt ?? 0) !== (b.createdAt ?? 0)) return (a.createdAt ?? 0) - (b.createdAt ?? 0);',
    description: 'order community settings by untrusted Coordinator createdAt instead of admin-signed updatedAtMs',
  },
  {
    id: 'SG05',
    file: 'pwa/v2/reports.mjs',
    suite: 'tests/v2/reports.mjs',
    target: '            recipients.push({ id: decoyId, kind: \'decoy\', isDecoy: true });',
    replacement: '            // omitted decoy slot',
    description: 'omit indistinguishable decoy slot when excluding an accused moderator',
  },
  {
    id: 'SG06',
    file: 'pwa/v2/reports.mjs',
    suite: 'tests/v2/reports.mjs',
    target: '  if (recipients.length > MAX_REPORT_STEWARD_RECIPIENTS) {',
    replacement: '  if (false) {',
    description: 'skip maximum steward recipient cap check on abuse report',
  },
  {
    id: 'SG07',
    file: 'pwa/v2/intro.mjs',
    suite: 'tests/v2/intro.mjs',
    target: '      return [\'proxeny-intro-ack-v3\', deploymentId, epStr, normHid, role, reqHash, respHash];',
    replacement: '      return [\'proxeny-intro-ack-v2\', deploymentId, epStr, normHid, role];',
    description: 'omit package hashes from intro Ack v3 signing payload',
  },
  {
    id: 'SG08',
    file: 'pwa/v2/polls.mjs',
    suite: 'tests/v2/polls.mjs',
    target: '  const paddedBallot = new Uint8Array(BALLOT_PADDED_PLAINTEXT_BYTES).fill(0x20);\n  paddedBallot.set(ballotJson, 0);',
    replacement: '  const paddedBallot = ballotJson;',
    description: 'encrypt poll ballot without fixed 32-byte padding',
  },
  {
    id: 'SG09',
    file: 'sdk/v2/config.mjs',
    suite: 'tests/v2/config.mjs',
    target: '    if (!pageOrigin) return false;\n    try {\n      boot = new URL(bootstrapUrl, pageOrigin);',
    replacement: '    return false;\n    try {\n      boot = new URL(bootstrapUrl, pageOrigin);',
    description: 'skip pageOrigin host check for relative ./bootstrap.json',
  },
  {
    id: 'SG10',
    file: 'pwa/v2/rollover.mjs',
    suite: 'tests/v2/admin.mjs',
    target: '    if (claim?.pk && isSuspendedPersona({ protocolState, personaPkHex: claim.pk })) {\n      continue;\n    }',
    replacement: '    if (false) {\n      continue;\n    }',
    description: 'include suspended/banned claims in peer key-wrap selector',
  },
  {
    id: 'SG11',
    file: 'pwa/v2/passkey.mjs',
    suite: 'tests/v2/onboarding.mjs',
    target: 'export const MIN_PBKDF2_ITERATIONS = 600_000;',
    replacement: 'export const MIN_PBKDF2_ITERATIONS = 100_000;',
    description: 'accept downgraded 100k PBKDF2 passphrase envelopes',
  },
  {
    id: 'SG12',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      if (err instanceof V2AuditAlarm && err.kind !== AuditAlarmKind.StaleOpenEpochDeadline) {',
    replacement: '      if (err instanceof V2AuditAlarm) {',
    description: 'permanently persist StaleOpenEpochDeadline liveness halt to storage',
  },
  {
    id: 'SG13',
    file: 'pwa/v2/messages.mjs',
    suite: 'tests/v2/messages.mjs',
    target: '      objectId,\n      threadHash: canonicalThreadHash,\n      wireTargetHash,',
    replacement: '      objectId,\n      threadHash: wireTargetHash,\n      wireTargetHash,',
    description: 'openAndVerifyDirectMessage returns opaque wireTargetHash instead of locally derived canonicalThreadHash',
  },
  {
    id: 'SG14',
    file: 'sdk/v2/client.mjs',
    suite: 'tests/v2/signals.mjs',
    target: '  if (options.claimSeq !== undefined || options.personaSeed !== undefined) {\n    throw new Error(\'Anonymous content must not receive claimSeq or personaSeed\');\n  }',
    replacement: '  if (false) {}',
    description: 'postAnonymousContent allows caller to pass identifying claimSeq or personaSeed',
  },
  {
    id: 'SG15',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '    postAnonymousContent(kind, options) {\n      requireReady();',
    replacement: '    postAnonymousContent(kind, options) {',
    description: 'postAnonymousContent missing requireReady() gate',
  },
  {
    id: 'SG16',
    file: 'sdk/v2/client.mjs',
    suite: 'tests/v2/signals.mjs',
    target: '  if (proof.nullifier !== nullifier || proof.merkleTreeRoot !== String(root)) {\n    throw new Error(\'Unexpected content proof signals\');\n  }',
    replacement: '  if (false) {}',
    description: 'postAnonymousContent skips verifying member_gate nullifier and merkleTreeRoot signals before posting',
  },
  {
    id: 'SG17',
    file: 'pwa/v2/vault.mjs',
    suite: 'tests/v2/onboarding.mjs',
    target: '    if (unheldPasskey || unheldPassphrase) {\n      throw new Error(',
    replacement: '    if (false) {\n      throw new Error(',
    description: 'prepareSharedDekForEnable allows minting a fresh DEK that orphans an unheld existing lock envelope',
  },
  {
    id: 'SG18',
    file: 'pwa/v2/jobs.mjs',
    suite: 'tests/v2/settings_and_jobs.mjs',
    target: '    if (postingPolicy === PostingPolicy.HandleRequired) {\n      return { ok: false, reason: JobsRejectReason.AnonymousDisallowed };\n    }\n    // Coordinator-asserted route guard: reject anon_ephemeral rows tagged with a non-anonymous\n    // route while keeping unlabeled pre-upgrade NULL rows readable.\n    if (rawItem.submission_route != null && rawItem.submission_route !== SubmissionRoute.Anonymous) {\n      return { ok: false, reason: JobsRejectReason.AnonymousRouteRequired };\n    }\n    const anonSenderPkHex =',
    replacement: '    if (false) {\n      return { ok: false, reason: JobsRejectReason.AnonymousDisallowed };\n    }\n    if (rawItem.submission_route != null && rawItem.submission_route !== SubmissionRoute.Anonymous) {\n      return { ok: false, reason: JobsRejectReason.AnonymousRouteRequired };\n    }\n    const anonSenderPkHex =',
    description: 'openAndVerifyJobReply skips HandleRequired postingPolicy on ephemeral anonymous replies',
  },
  {
    id: 'SG19',
    file: 'pwa/v2/messages.mjs',
    suite: 'tests/v2/messages.mjs',
    target: '  if (envelope.v === DmEnvelopeVersion.OpaqueTarget && canonicalThreadHash === wireTargetHash) {\n    return { ok: false, reason: BoardRejectReason.InvalidPayload };\n  }',
    replacement: '  if (false) {}',
    description: 'openAndVerifyDirectMessage accepts deterministic threadHash inside v2 opaque DM envelope',
  },
  {
    id: 'SG20',
    file: 'pwa/v2/runtime.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '    if (parsed.kind !== AuditAlarmKind.StaleOpenEpochDeadline) {\n      persistedAlarm = parsed;\n    }',
    replacement: '    persistedAlarm = parsed;',
    description: 'inspectPersistedV2Origin treats legacy persisted StaleOpenEpochDeadline as a permanent origin brick',
  },
  {
    id: 'SG21',
    file: 'pwa/v2/board.mjs',
    suite: 'tests/v2/settings_and_jobs.mjs',
    target: '    if (rawItem.submission_route != null && rawItem.submission_route !== SubmissionRoute.Anonymous) {\n      return { ok: false, reason: BoardRejectReason.AnonymousRouteRequired };\n    }',
    replacement: '    if (false) {}',
    description: 'openAndVerifyBoardItem accepts anon_ephemeral posts submitted through the named route',
  },
  {
    id: 'SG22',
    file: 'pwa/v2/jobs.mjs',
    suite: 'tests/v2/settings_and_jobs.mjs',
    target: '    if (rawItem.submission_route != null && rawItem.submission_route !== SubmissionRoute.Anonymous) {\n      return { ok: false, reason: JobsRejectReason.AnonymousRouteRequired };\n    }\n    const anonEditPkHex =',
    replacement: '    if (false) {}\n    const anonEditPkHex =',
    description: 'openAndVerifyJobListing accepts anon_ephemeral listings submitted through the named route',
  },
  {
    id: 'SG23',
    file: 'pwa/v2/jobs.mjs',
    suite: 'tests/v2/settings_and_jobs.mjs',
    target: '    if (!hasOuterBoardLayer) {\n      return { ok: false, reason: JobsRejectReason.DecryptFailed };\n    }',
    replacement: '    if (false) {}',
    description: 'openAndVerifyJobReply accepts unwrapped legacy anon_ephemeral replies without outer boardKey AEAD',
  },
  {
    id: 'SG24',
    file: 'pwa/v2/jobs.mjs',
    suite: 'tests/v2/settings_and_jobs.mjs',
    target: '    if (rawItem.submission_route != null && rawItem.submission_route !== SubmissionRoute.Anonymous) {\n      return { ok: false, reason: JobsRejectReason.AnonymousRouteRequired };\n    }\n    const anonSenderPkHex =',
    replacement: '    if (false) {}\n    const anonSenderPkHex =',
    description: 'openAndVerifyJobReply accepts anon_ephemeral replies submitted through the named route',
  },
  {
    id: 'SG25',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '        if (page === maxPages) {\n          truncated = true;\n        }',
    replacement: '        if (false) {\n          truncated = true;\n        }',
    description: 'readAllContent silently drops pages past maxPages without setting truncated',
  },
  {
    id: 'SG26',
    file: 'pwa/v2/intro.mjs',
    suite: 'tests/v2/intro.mjs',
    target: '    case IntroRejectReason.HashMismatch:\n      return IntroFailureAttribution.ServerTamper;',
    replacement: '    case IntroRejectReason.HashMismatch:\n      return IntroFailureAttribution.UnverifiedFailure;',
    description: 'classifyIntroDecryptFailure blames peer instead of server tamper on HashMismatch',
  },
  {
    id: 'SG27',
    file: 'pwa/v2/reports.mjs',
    suite: 'tests/v2/reports.mjs',
    target: '    if (\n      parsed.reporterAttribution === ReportAttribution.Anonymous\n      && rawItem.submission_route != null\n      && rawItem.submission_route !== SubmissionRoute.Anonymous\n    ) {\n      return { ok: false, reason: ReportRejectReason.AnonymousRouteRequired };\n    }',
    replacement: '    if (false) {}',
    description: 'openAndVerifyReportItem accepts anonymous abuse report submitted through the named route',
  },
  {
    id: 'SG28',
    file: 'sdk/v2/client.mjs',
    suite: 'tests/v2/signals.mjs',
    target: '  if (typeof onBeforeSend === \'function\') {\n    await onBeforeSend({ objectId: normalizedObjectId, anonSlot: slot });\n  }',
    replacement: '  if (false) {}',
    description: 'postAnonymousContent skips fail-closed onBeforeSend slot persistence hook',
  },
];

function createWorkspace() {
  const dir = mkdtempSync(join(os.tmpdir(), 'proxeny-mut-'));
  for (const rel of ['package.json', 'sdk', 'scripts', 'tests', 'interop', 'pwa']) {
    cpSync(join(root, rel), join(dir, rel), {
      recursive: true,
      filter: src => {
        const sub = src.slice(root.length).replaceAll('\\', '/');
        if (sub.startsWith('pwa/dist') || sub.startsWith('pwa/artifacts') || sub.startsWith('tests/.e2e-')) {
          return false;
        }
        return true;
      },
    });
  }
  mkdirSync(join(dir, 'nix'), { recursive: true });
  cpSync(join(root, 'nix', 'wasm-core.sha256'), join(dir, 'nix', 'wasm-core.sha256'));
  symlinkSync(join(root, 'node_modules'), join(dir, 'node_modules'), 'dir');
  if (existsSync(join(root, 'pwa/artifacts'))) {
    symlinkSync(join(root, 'pwa/artifacts'), join(dir, 'pwa/artifacts'), 'dir');
  }
  if (existsSync(join(root, 'circuits'))) {
    symlinkSync(join(root, 'circuits'), join(dir, 'circuits'), 'dir');
  }
  return dir;
}

function checkSyntax(filePath) {
  if (!filePath.endsWith('.js') && !filePath.endsWith('.mjs')) return { ok: true, error: '' };
  if (filePath.endsWith('/pwa/sw.js') || filePath.endsWith('\\pwa\\sw.js')) {
    try {
      const rendered = readFileSync(filePath, 'utf8')
        .replace('/* SHELL_ENTRIES */', '{}')
        .replace('/* ZK_ENTRIES */', '{}');
      new vm.Script(rendered, { filename: filePath });
      return { ok: true, error: '' };
    } catch (err) {
      return { ok: false, error: err?.stack || String(err) };
    }
  }
  const res = spawnSync(process.execPath, ['--check', filePath], { encoding: 'utf8' });
  return { ok: res.status === 0, error: (res.stderr || res.stdout || '').trim() };
}

export function parseMutationReport(output) {
  const matches = [...output.matchAll(/^PROXENY_MUTATION_REPORT:(\{.*\})$/gmu)];
  if (matches.length === 0) return null;
  try {
    return JSON.parse(matches.at(-1)[1]);
  } catch {
    return null;
  }
}

export function classifyMutantRun({ code, output, baselineTests }) {
  if (code === 0) return 'SURVIVED';
  const report = parseMutationReport(output);
  if (!report || report.fileCrash || report.codeCrash) {
    return 'ERROR';
  }
  const executed = report.passed + report.realTestFailures;
  if (executed < 1 || (baselineTests && executed < 1)) {
    return 'ERROR';
  }
  return report.realTestFailures >= 1 ? 'KILLED' : 'ERROR';
}

const activeChildPids = new Set();

export function killProcessGroup(pid, signal = 'SIGKILL') {
  if (!Number.isInteger(pid) || pid <= 0) {
    return;
  }
  if (process.platform === 'win32') {
    try {
      process.kill(pid, signal);
    } catch {
      // Process may already have exited.
    }
    return;
  }
  try {
    process.kill(-pid, signal);
  } catch (err) {
    if (err && err.code === 'ESRCH') {
      try {
        process.kill(pid, signal);
      } catch {
        // Process and group already exited.
      }
      return;
    }
    try {
      process.kill(pid, signal);
    } catch {
      // Process may already have exited.
    }
  }
}

function killAllActiveProcessGroups() {
  for (const pid of activeChildPids) {
    killProcessGroup(pid, 'SIGKILL');
  }
  activeChildPids.clear();
}

process.on('exit', killAllActiveProcessGroups);

export function runSuite(cwd, suite, extraEnv = {}, { timeoutMs = 120_000 } = {}) {
  return new Promise(resolveRun => {
    const targetDir = process.env.CARGO_TARGET_DIR
      ? resolve(root, process.env.CARGO_TARGET_DIR)
      : resolve(root, 'target');
    const wasmPkgDir = process.env.PROXENY_WASM_PKG_DIR
      ? resolve(process.env.PROXENY_WASM_PKG_DIR)
      : resolve(targetDir, 'wasm-pkg');
    const replayFixture = process.env.PROXENY_REPLAY_FIXTURE
      ? resolve(process.env.PROXENY_REPLAY_FIXTURE)
      : resolve(root, 'crates/proxeny-coordinator/src/v2/service/tests/proofs.json');
    const childEnv = {
      ...process.env,
      PROXENY_WASM_PKG_DIR: wasmPkgDir,
      PROXENY_REPLAY_FIXTURE: replayFixture,
      ...extraEnv,
    };
    delete childEnv.NODE_TEST_CONTEXT;
    const child = spawn(
      process.execPath,
      ['--experimental-test-module-mocks', '--test', `--test-reporter=${reporterUrl}`, suite],
      {
        cwd,
        detached: process.platform !== 'win32',
        stdio: ['ignore', 'pipe', 'pipe'],
        env: childEnv,
      },
    );
    const childPid = child.pid ?? null;
    if (childPid) {
      activeChildPids.add(childPid);
    }
    let stdout = '';
    let stderr = '';
    let settled = false;
    let timedOut = false;
    let settleTimer = null;

    child.stdout.on('data', chunk => { stdout += chunk; });
    child.stderr.on('data', chunk => { stderr += chunk; });

    function finish(result) {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (settleTimer) clearTimeout(settleTimer);
      if (childPid) activeChildPids.delete(childPid);
      resolveRun(result);
    }

    const timer = setTimeout(() => {
      timedOut = true;
      killProcessGroup(childPid, 'SIGKILL');
      settleTimer = setTimeout(() => {
        finish({
          code: 124,
          timedOut: true,
          pid: childPid,
          stdout,
          stderr: stderr + '\nTimeout',
        });
      }, 500);
      settleTimer.unref?.();
    }, timeoutMs);

    child.on('close', code => {
      killProcessGroup(childPid, 'SIGKILL');
      if (timedOut) {
        finish({
          code: 124,
          timedOut: true,
          pid: childPid,
          stdout,
          stderr: stderr + '\nTimeout',
        });
        return;
      }
      finish({ code: code ?? 1, timedOut: false, pid: childPid, stdout, stderr });
    });

    child.on('error', err => {
      killProcessGroup(childPid, 'SIGKILL');
      finish({
        code: 1,
        timedOut: false,
        pid: childPid,
        stdout,
        stderr: `${stderr}\n${err?.stack || String(err)}`,
      });
    });
  });
}

async function main() {
  const seenIds = new Set();
  for (const mutant of MUTANTS) {
    if (seenIds.has(mutant.id)) {
      console.error(`Duplicate mutant ID in registry: ${mutant.id}`);
      process.exitCode = 1;
      return;
    }
    seenIds.add(mutant.id);
  }
  const filter = new Set(process.argv.slice(2));
  const selected = filter.size > 0 ? MUTANTS.filter(m => filter.has(m.id)) : MUTANTS;
  if (selected.length === 0) {
    console.error('No mutants matched filter:', [...filter].join(', '));
    process.exitCode = 1;
    return;
  }

  // Group by file/suite order and run across worker temp copies so real repo files are never touched.
  const workerCount = Math.min(4, Math.max(1, Math.min(os.cpus().length, Math.ceil(selected.length / 4))));
  const workspaces = Array.from({ length: workerCount }, () => createWorkspace());
  const cleanupWorkspaces = () => {
    for (const workDir of workspaces) {
      try {
        rmSync(workDir, { recursive: true, force: true });
      } catch {
        // Best-effort cleanup on signal/exit.
      }
    }
  };
  const onSigint = () => {
    killAllActiveProcessGroups();
    cleanupWorkspaces();
    process.exit(130);
  };
  const onSigterm = () => {
    killAllActiveProcessGroups();
    cleanupWorkspaces();
    process.exit(143);
  };
  process.on('SIGINT', onSigint);
  process.on('SIGTERM', onSigterm);
  let cursor = 0;
  const results = new Array(selected.length);
  const baselineTests = new Map();

  try {
    // Baseline verification: fail loudly if any suite fails unmutated or executes zero tests.
    const uniqueSuites = [...new Set(selected.map(m => m.suite))];
    for (const suite of uniqueSuites) {
      const base = await runSuite(workspaces[0], suite);
      const output = base.stdout + '\n' + base.stderr;
      const report = parseMutationReport(output);
      if (
        base.code !== 0 ||
        !report ||
        report.fileCrash ||
        report.codeCrash ||
        report.realTestFailures !== 0 ||
        report.passed < 1
      ) {
        console.error(`Baseline verification failed for ${suite} (code=${base.code}):\n${output}`);
        process.exitCode = 1;
        return;
      }
      baselineTests.set(suite, report.passed);
    }

    async function worker(workDir) {
      while (true) {
        const index = cursor++;
        if (index >= selected.length) return;
        const mutant = selected[index];
        const filePath = resolve(workDir, mutant.file);
        const orig = readFileSync(filePath, 'utf8');
        const parts = orig.split(mutant.target);
        if (parts.length !== 2) {
          results[index] = { ...mutant, status: 'NOAPPLY', count: parts.length - 1 };
          console.log(`${mutant.id} NOAPPLY (${parts.length - 1} matches) -- ${mutant.description}`);
          continue;
        }
        writeFileSync(filePath, parts[0] + mutant.replacement + parts[1]);
        let status = 'SURVIVED';
        let detail = '';
        try {
          const syntax = checkSyntax(filePath);
          if (!syntax.ok) {
            status = 'SYNTAX_ERROR';
            detail = syntax.error;
          } else {
            const extraEnv = mutant.file === 'pwa/index.html' ? {} : { PROXENY_SKIP_CHROME_PROBE: '1' };
            const run = await runSuite(workDir, mutant.suite, extraEnv);
            const output = run.stdout + '\n' + run.stderr;
            status = classifyMutantRun({
              code: run.code,
              output,
              baselineTests: baselineTests.get(mutant.suite),
            });
            if (status !== 'KILLED' && run.code !== 0) {
              detail = output.slice(0, 600);
            }
          }
        } finally {
          writeFileSync(filePath, orig);
        }
        results[index] = { ...mutant, status, detail };
        console.log(`${mutant.id} ${status} -- ${mutant.description}`);
      }
    }

    await Promise.all(workspaces.map(workDir => worker(workDir)));
  } finally {
    process.off('SIGINT', onSigint);
    process.off('SIGTERM', onSigterm);
    killAllActiveProcessGroups();
    cleanupWorkspaces();
  }

  const badStatuses = results.filter(r => r.status !== 'KILLED');
  const countOf = status => results.filter(r => r.status === status).length;
  console.log(`\nMutation summary: ${results.length} run, ${countOf('KILLED')} KILLED, ${countOf('SURVIVED')} SURVIVED, ${countOf('NOAPPLY')} NOAPPLY, ${countOf('SYNTAX_ERROR')} SYNTAX_ERROR, ${countOf('ERROR')} ERROR`);
  if (badStatuses.length > 0) {
    for (const bad of badStatuses) {
      console.error(`  FAIL ${bad.id} (${bad.status}): ${bad.file} -- ${bad.description}`);
      if (bad.detail) console.error('   ', bad.detail);
    }
    process.exitCode = 1;
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await main();
}
