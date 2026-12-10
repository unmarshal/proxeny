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
    target: "    if (sha256Hex(bytes) !== expected) throw new Error('Artifact SHA-256 mismatch for ' + legacyFile);",
    replacement: '',
    description: 'skip semaphore-16 SHA-256 verification at build time',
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
    target: "      zkEntries['./artifacts/' + legacyFile] = { sha256: expected, contentType };",
    replacement: '',
    description: 'ship V1 legacy semaphore-16 without pinning in SW zkEntries (O-BU04)',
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
    target: "  if (raw.protocolVersion === undefined || raw.protocolVersion === 1) {",
    replacement: "  if (raw.protocolVersion === undefined || raw.protocolVersion === 1 || raw.protocolVersion === '2') {",
    description: 'downgrade string protocolVersion="2" to V1 parser',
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
    target: '  if (sharesCoordinatorHost(bootstrapUrl, coordinatorUrl)) {',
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
    target: '  const cacheKey = `${joinStr}\\n${claimStr}\\n${banStr}`;',
    replacement: '  const cacheKey = \'fixed-collision\';',
    description: 'collapse vkeyCache key so conflicting verifyingKeys reuse cached handle',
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
    target: '      const emergencyOverride = mode === RolloverMode.EmergencyZeroLead && isZeroLeadEpoch;',
    replacement: '      const emergencyOverride = mode === RolloverMode.EmergencyZeroLead;',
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
    target: "      if (p.joinedEpoch === epochStr) {\n        throw new Error('Rollover join already recorded for target epoch');\n      }",
    replacement: '      if (false) {}',
    description: 'allow re-joining the same epoch (O-PW02a)',
  },
  {
    id: 'RL08',
    file: 'pwa/v2/rollover.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  if (enrollmentStatus === EnrollmentStatus.NotEnrolled) {\n    if (p.joinedEpoch === epochStr) {',
    replacement: '  if (enrollmentStatus === EnrollmentStatus.NotEnrolled) {\n    if (false) {',
    description: 'planner re-joins while NotEnrolled after join recorded (O-PW02b)',
  },
  {
    id: 'RL09',
    file: 'pwa/v2/rollover.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      if (p.claimedSlots[`${epochStr}:${slotStr}`]) {',
    replacement: '      if (false) {',
    description: 'allow duplicate claim of the same epoch/slot (O-S-claimedslot)',
  },
  {
    id: 'RL10',
    file: 'pwa/v2/rollover.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      if (activePending && (nowSec === null || nowSec < activePending.expiresAtSec)) {',
    replacement: '      if (false) {',
    description: 'ignore active unexpired pendingClaims reservation across concurrent tabs',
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
    target: "    if (tx.durability !== 'strict') {",
    replacement: '    if (false) {',
    description: 'IndexedDB store accepts non-strict durability',
  },
  {
    id: 'ST03',
    file: 'pwa/v2/storage.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      if ((request.result ?? null) !== previous) {',
    replacement: '      if (false) {',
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
    target: '    } else if (rawBinding !== expectedBinding && !allowReonboard) {',
    replacement: '    } else if (false) {',
    description: 'allow switching deploymentId/genesis/origin on same origin without alarm',
  },
  {
    id: 'SE03',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  const needsStaticCheck = config.anchor.thresholdK === 0 || pin === null || fOrOriginChanged;',
    replacement: '  const needsStaticCheck = false;',
    description: 'skip static bootstrap.json fetch at k=0 / pinless boot',
  },
  {
    id: 'SE04',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '    await store.saveAlarm(ORIGIN_ALARM_KEY, prevRaw, encoded);',
    replacement: '',
    description: 'drop origin-wide alarm persistence across reloads',
  },
  {
    id: 'SE05',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  } else if (!storedAlarm && !transportMismatch && pinStatus === PinPersistenceStatus.Saved) {',
    replacement: '  } else if (!transportMismatch && pinStatus === PinPersistenceStatus.Saved) {',
    description: 'continue syncing at boot even when persisted alarm exists',
  },
  {
    id: 'SE06',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      if (res.state.transportMode !== V2TransportMode.Direct) {\n        transportMismatch = { required: res.state.transportMode, actual: V2TransportMode.Direct };\n        await persistObservedTransportPolicy(res.state.transportMode);\n      }\n      let saved;\n      try {\n        saved = await persistMonotonicPin({',
    replacement: '      if (false) {}\n      let saved;\n      try {\n        saved = await persistMonotonicPin({',
    description: 'ignore Ohttp/Tor transport policy mismatch after boot sync',
  },
  {
    id: 'SE07',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '    if (concurrentPin.treeSize > workingPin.treeSize) {',
    replacement: '    if (false) {',
    description: 'raise false compromise alarm on benign concurrent pin advance',
  },
  {
    id: 'SE08',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '        assertRolloverActionAllowed({\n          action: RolloverAction.Claim,\n          epoch: targetEpoch,\n          slot,\n          mode: modeOverride,\n          isZeroLeadEpoch,\n          progress: current,\n          sessionId: reservationSessionId,\n          nowSec: effectiveNow,\n        });',
    replacement: '',
    description: 'claimPersona skips rollover separation & serialization gate',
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
    target: '  let effectiveOpenId = lease.openId;',
    replacement: '  let effectiveOpenId = sessionId;',
    description: 'ignore shared cross-tab appOpenLeases openId',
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
    target: '      } catch (err) {\n        syncError = err;\n        if (err instanceof V2AuditAlarm) {\n          await recordAuditAlarm(err);\n        }\n      }',
    replacement: '      } catch (err) {\n        syncError = err;\n      }',
    description: 'mid-session sync() swallows V2AuditAlarm without persisting (O-PW07)',
  },
  {
    id: 'SE15',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      } else {\n        workingPin = verifyClientSync(concurrentPin, {\n          state: workingResult.state,\n          rawCheckpoint: workingResult.rawCheckpoint,\n          anchor,\n          nowSecs: nowSec,\n          bootstrapSth,\n        });\n        expectedPrev = concurrentText;\n      }',
    replacement: '      } else {\n        expectedPrev = concurrentText;\n      }',
    description: 'older concurrent pin accepted without verifyClientSync (O-PW09)',
  },
  {
    id: 'SE16',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '            persistedAlarm: storedAlarm,\n            pinStatus: PinPersistenceStatus.Unavailable,',
    replacement: '            persistedAlarm: storedAlarm,\n            pinStatus,',
    description: 'progress save Unavailable status ignored (O-PW10)',
  },
  {
    id: 'SE17',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '    async recordWrapPageProgress({ tickId, pageIndex, totalPages, records = [], nowSec: actionNowSec }) {\n      requireReady();',
    replacement: '    async recordWrapPageProgress({ tickId, pageIndex, totalPages, records = [], nowSec: actionNowSec }) {',
    description: 'recordWrapPageProgress missing requireReady() gate (O-S-wrapready)',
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
    target: '        const baseCount = current.peerWrapEpoch === epochStr && current.peerWrapSessionId === effectiveOpenId\n          ? current.peerWrapsInSession\n          : 0;',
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
    target: '      if (!equalBytes(concurrentPin.rootHash, workingPin.rootHash)) {',
    replacement: '      if (false) {',
    description: 'same-size divergent concurrent pin silently accepted (F-SE-samesize)',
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
    target: '      if (currentBinding !== null && currentBinding !== expectedBinding) {',
    replacement: '      if (false) {',
    description: 'sync() skips origin binding re-check after alarm acknowledgment',
  },
  {
    id: 'SE26',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '    && nowSec + maxBackwardSkewSecs >= existing.lastActiveAtSec',
    replacement: '    && true',
    description: 'allow unbounded backward clock skew to extend stale open lease',
  },
  {
    id: 'SE27',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '          lastActiveAtSec: Math.max(existing?.lastActiveAtSec ?? 0, atSec),',
    replacement: '          lastActiveAtSec: existing?.lastActiveAtSec ?? 0,',
    description: 'heartbeatOpenLease fails to advance lastActiveAtSec across active tabs',
  },
  {
    id: 'SE28',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '          if (current.pendingClaims[claimKey]?.sessionId !== reservationSessionId) return current;\n          const nextPending = { ...current.pendingClaims };\n          delete nextPending[claimKey];',
    replacement: '          if (current.pendingClaims[claimKey]?.sessionId !== reservationSessionId) return current;\n          const nextPending = { ...current.pendingClaims };',
    description: 'failed claimPersona leaves pending claim reservation burned for the epoch',
  },
  {
    id: 'SE29',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      await this.recordJoin(targetEpoch, { nowSec: options.nowSec });',
    replacement: '',
    description: 'joinEpoch skips recording rollover join progress',
  },
  {
    id: 'SE30',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '          return { ...current, joinedEpoch: null, joinSessionId: null };',
    replacement: '          return current;',
    description: 'failed joinEpoch leaves join progress burned',
  },
  {
    id: 'SE31',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '        if (res.state.transportMode !== V2TransportMode.Direct) {\n          transportMismatch = { required: res.state.transportMode, actual: V2TransportMode.Direct };\n          await persistObservedTransportPolicy(res.state.transportMode);\n        }\n        let saved;\n        try {\n          saved = await persistMonotonicPin({',
    replacement: '        if (false) {}\n        let saved;\n        try {\n          saved = await persistMonotonicPin({',
    description: 'mid-session sync() ignores SetTransport(Ohttp) policy transition',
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
    target: '        if (previousState && previousState !== saved.result.state) {\n          retireState(previousState);\n        }',
    replacement: '        if (false) {}',
    description: 'leak superseded WASM state handle on advancing session.sync()',
  },
  {
    id: 'SE35',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '    if (inFlightStateLeases === 0) {\n      state.free();\n      return;\n    }',
    replacement: '    if (true) {\n      state.free();\n      return;\n    }',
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
    target: '            if (syncErr instanceof WasmTrapResetError) {',
    replacement: '            if (false) {',
    description: 'fail to rebuild state from persisted pin after WasmTrapResetError in sync()',
  },
  {
    id: 'SE38',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '        if (status === PinPersistenceStatus.Saved) {\n          effectiveOpenId = nextOpenId;\n          return;\n        }',
    replacement: '        if (status === PinPersistenceStatus.Saved) {\n          return;\n        }',
    description: 'fail to adopt live cross-tab openId after tab freeze/thaw (lease fork)',
  },
  {
    id: 'SE39',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  async function requireReadyNotExternallyHalted() {\n    requireReady();\n    const persistedExternalAlarm = loadStoredAlarm(await store.readAlarm(ORIGIN_ALARM_KEY));',
    replacement: '  async function requireReadyNotExternallyHalted() {\n    requireReady();\n    const persistedExternalAlarm = null;',
    description: 'allow open tab actions after another tab persisted an origin alarm',
  },
  {
    id: 'SE40',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  if (pin.treeSize > previousState.treeSize) {\n    return StatePinAlignment.StoredPinAhead;\n  }',
    replacement: '  if (false) {\n    return StatePinAlignment.StoredPinAhead;\n  }',
    description: 'lagging tab halts instead of rebuilding when stored pin is ahead for same identity',
  },
  {
    id: 'SE41',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '            try {\n              verifyClientSync(previousPin, {',
    replacement: '            try {\n              if (false) verifyClientSync(previousPin, {',
    description: 'lagging tab rebuild skips prefix consistency verification against prior in-memory state',
  },
  {
    id: 'SE42',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  if (isValidOpenLease(existing) && existing.lastActiveAtSec > atSec) {\n    return LeaseRefreshAction.AdoptNewer;\n  }',
    replacement: '  if (false) {\n    return LeaseRefreshAction.AdoptNewer;\n  }',
    description: 'stale-clock lease refresh overwrites and rolls back a newer lease from another tab',
  },
  {
    id: 'SE43',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      const renewTimer = renewIntervalMs > 0\n        ? globalThis.setInterval(() => {',
    replacement: '      const renewTimer = false\n        ? globalThis.setInterval(() => {',
    description: 'slow claimPersona stops renewing in-flight claim reservation past TTL',
  },
  {
    id: 'SE44',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '            assertRolloverActionAllowed({\n              action: RolloverAction.Claim,\n              epoch: targetEpoch,\n              slot,\n              mode: modeOverride,\n              isZeroLeadEpoch,\n              progress: { ...current, pendingClaims: withoutSelf },\n              sessionId: reservationSessionId,\n              nowSec: submitNow,\n            });',
    replacement: '',
    description: 'frozen tab skips pre-submit Multi-Handle Separation check before transport.claimPersona',
  },
  {
    id: 'SE45',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '          assertRolloverActionAllowed({\n            action: RolloverAction.Claim,\n            epoch: targetEpoch,\n            slot,\n            mode: modeOverride,\n            isZeroLeadEpoch,\n            progress: { ...current, pendingClaims: nextPending },\n            sessionId: reservationSessionId,\n            nowSec: commitNow,\n          });',
    replacement: '',
    description: 'claimPersona commit path skips Multi-Handle Separation re-check before promoting claimedSlots',
  },
  {
    id: 'SE46',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      if (syncError instanceof WasmTrapResetError) {\n        recordWasmTrapFailure(syncError, nextNowSec, { poisonedState: previousState });\n      }',
    replacement: '      if (false) {\n        recordWasmTrapFailure(syncError, nextNowSec, { poisonedState: previousState });\n      }',
    description: 'second WASM trap during rebuild falls through to compromise HaltedTrustFailure',
  },
  {
    id: 'SE47',
    file: 'pwa/v2/session.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '      if (nextTrapRetryAfterSec !== null && nextNowSec < nextTrapRetryAfterSec) {\n        return structuredClone(posture);\n      }',
    replacement: '      if (false) {\n        return structuredClone(posture);\n      }',
    description: 'sync() ignores WASM trap exponential backoff window',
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
    target: '  if (persistedState?.isV2Sticky && detectedVersion !== ProtocolVersion.V2) {\n    return OriginBootDecision.HaltDowngradeAlarm;\n  }',
    replacement: '  if (false) {\n    return OriginBootDecision.HaltDowngradeAlarm;\n  }',
    description: 'allow v2-bound origin to downgrade silently to v1 community.json',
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
    target: '      } else {\n        pendingExternalAlarm = structuredClone(externalAlarm);\n      }',
    replacement: '      } else {\n        void externalAlarm;\n      }',
    description: 'drop cross-tab alarms broadcast while a tab is still booting',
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
    target: '  if (persistedState?.isV2Sticky && configOutcome === ConfigLoadOutcome.TransientError) {\n    return OriginBootDecision.V2ConfigOffline;\n  }',
    replacement: '  if (false) {\n    return OriginBootDecision.V2ConfigOffline;\n  }',
    description: 'treat transient config fetch outage on v2-sticky origin as permanent compromise alarm',
  },
  {
    id: 'VR13',
    file: 'pwa/v2/runtime.mjs',
    suite: 'tests/v2/pwa_session.mjs',
    target: '  if (!ok) {\n    return {\n      outcome: ConfigLoadOutcome.TransientError,',
    replacement: '  if (!ok) {\n    return {\n      outcome: ConfigLoadOutcome.InvalidOrDowngraded,',
    description: 'classify HTTP 4xx/5xx config response as permanent downgrade alarm instead of TransientError',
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
];

function createWorkspace() {
  const dir = mkdtempSync(join(os.tmpdir(), 'proxeny-mut-'));
  for (const rel of ['package.json', 'sdk', 'scripts', 'tests', 'interop', 'stewards', 'pwa']) {
    cpSync(join(root, rel), join(dir, rel), {
      recursive: true,
      filter: src => {
        const sub = src.slice(root.length).replaceAll('\\', '/');
        if (sub.startsWith('pwa/dist') || sub.startsWith('pwa/artifacts') || sub.startsWith('stewards/dist') || sub.startsWith('tests/.e2e-')) {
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
