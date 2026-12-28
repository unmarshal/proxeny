import assert from 'node:assert/strict';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { createHash, webcrypto } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { bytesToHex as hex } from '@noble/hashes/utils.js';
import { renderServiceWorker, validateThemeCss } from '../../scripts/theme.mjs';
import { build } from '../../scripts/build.mjs';
import { startPwa } from '../../pwa/serve.mjs';
import { DEFAULT_ARTIFACT_MANIFEST } from '../../sdk/v2/prover.mjs';
import * as v from '../../sdk/v2/index.mjs';
import { findChromiumBinary, openCdpBrowser, spawnWatched } from './cdp.mjs';
import { activate, apply, boardKey, checkpoint, d, e, fill, genesis as fixtureGenesis, governance, keys, leanImtRoot, policy } from './fixtures.mjs';

const root = fileURLToPath(new URL('../../', import.meta.url));
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

function createSwHarness({ swCode, scope = 'https://app.example/', fetchHandler, initialCaches = new Map() }) {
  const cacheMap = new Map();
  for (const [name, entries] of initialCaches.entries()) {
    cacheMap.set(name, new Map(entries));
  }
  let cachePutCount = 0;
  let cacheDeleteCount = 0;

  function cacheHandle(name) {
    if (!cacheMap.has(name)) cacheMap.set(name, new Map());
    const entries = cacheMap.get(name);
    return {
      async match(req) {
        const key = typeof req === 'string' ? req : req.url;
        return entries.get(key)?.clone();
      },
      async put(req, res) {
        const key = typeof req === 'string' ? req : req.url;
        cachePutCount += 1;
        entries.set(key, res.clone());
      },
      async delete(req) {
        const key = typeof req === 'string' ? req : req.url;
        cacheDeleteCount += 1;
        return entries.delete(key);
      },
      async keys() {
        return [...entries.keys()].map(url => new Request(url));
      },
    };
  }

  const caches = {
    async open(name) {
      return cacheHandle(name);
    },
    async keys() {
      return [...cacheMap.keys()];
    },
    async delete(name) {
      return cacheMap.delete(name);
    },
    async match(req) {
      const key = typeof req === 'string' ? req : req.url;
      for (const entries of cacheMap.values()) {
        const hit = entries.get(key);
        if (hit) return hit.clone();
      }
      return undefined;
    },
  };

  const listeners = new Map();
  const selfObj = {
    registration: { scope },
    skipWaiting: async () => {},
    clients: { claim: async () => {} },
    addEventListener(type, fn) {
      listeners.set(type, fn);
    },
  };

  const sandbox = {
    self: selfObj,
    caches,
    crypto: webcrypto,
    fetch: fetchHandler,
    Request,
    Response,
    Headers,
    URL,
    Promise,
    Map,
    Set,
    Object,
    Uint8Array,
    Error,
  };
  vm.runInNewContext(swCode, sandbox);

  return {
    caches,
    cacheMap,
    counts: () => ({ cachePutCount, cacheDeleteCount }),
    async triggerLifecycle(name) {
      let waited = Promise.resolve();
      listeners.get(name)({
        waitUntil(p) {
          waited = Promise.resolve(p);
        },
      });
      await waited;
    },
    async dispatchFetch(url, options = {}) {
      const { method = 'GET', mode = 'cors', headers = {} } =
        typeof options === 'string' ? { method: options } : options;
      let responded = null;
      listeners.get('fetch')({
        request: {
          url,
          method,
          mode,
          headers: new Headers(headers),
        },
        respondWith(p) {
          responded = Promise.resolve(p);
        },
      });
      return responded ? await responded : null;
    },
  };
}

test('renderServiceWorker requires digest markers and rejects unsafe, duplicate, or forbidden entries', () => {
  const swTemplate = readFileSync(join(root, 'pwa/sw.js'), 'utf8');
  const sampleShell = {
    './': { sha256: '11'.repeat(32), contentType: 'text/html; charset=utf-8' },
    './index.html': { sha256: '11'.repeat(32), contentType: 'text/html; charset=utf-8' },
    './theme/tokens.css': { sha256: '22'.repeat(32), contentType: 'text/css; charset=utf-8' },
  };
  const sampleZk = {
    './artifacts/member_gate-58110f46b3e1d67e.wasm': {
      sha256: '06df31461d17db86897fc234f0e6e5f5e2f6add1b8c821b5c6ae75030b3e0d7c',
      contentType: 'application/wasm',
    },
  };
  const rendered = renderServiceWorker(swTemplate, {
    shellName: 'proxeny-shell-1234abcd',
    shellEntries: sampleShell,
    zkEntries: sampleZk,
  });
  assert.match(rendered, /proxeny-shell-1234abcd/);
  assert.match(rendered, /\.\/index\.html/);

  // Missing markers MUST fail closed rather than emitting empty maps.
  assert.throws(
    () => renderServiceWorker(swTemplate.replace('/* SHELL_ENTRIES */', '{}'), {
      shellName: 'proxeny-shell-1234abcd',
      shellEntries: sampleShell,
      zkEntries: sampleZk,
    }),
    /missing SHELL_ENTRIES marker/,
  );
  assert.throws(
    () => renderServiceWorker(swTemplate.replace('/* ZK_ENTRIES */', '{}'), {
      shellName: 'proxeny-shell-1234abcd',
      shellEntries: sampleShell,
      zkEntries: sampleZk,
    }),
    /missing ZK_ENTRIES marker/,
  );

  assert.throws(
    () => renderServiceWorker(swTemplate, { shellName: 'proxeny-shell-1234abcd', shellEntries: {}, zkEntries: sampleZk }),
    /must contain at least one verified entry/,
  );
  assert.throws(
    () => renderServiceWorker(swTemplate, { shellName: 'proxeny-shell-1234abcd', shellEntries: sampleShell, zkEntries: {} }),
    /must contain at least one verified entry/,
  );
  for (const forbidden of ['./community.json', './bootstrap.json', './sw.js']) {
    assert.throws(
      () => renderServiceWorker(swTemplate, {
        shellName: 'proxeny-shell-1234abcd',
        shellEntries: { [forbidden]: { sha256: 'aa'.repeat(32), contentType: 'application/json' } },
        zkEntries: sampleZk,
      }),
      /must never be pinned/,
    );
  }
  for (const badPath of ['./"evil".js', './../escape.js', 'relative.js']) {
    assert.throws(
      () => renderServiceWorker(swTemplate, {
        shellName: 'proxeny-shell-1234abcd',
        shellEntries: { [badPath]: { sha256: 'aa'.repeat(32), contentType: 'text/javascript' } },
        zkEntries: sampleZk,
      }),
      /Unsafe shell asset path/,
    );
  }
  assert.throws(
    () => renderServiceWorker(swTemplate, {
      shellName: 'proxeny-shell-1234abcd',
      shellEntries: sampleShell,
      zkEntries: { './artifacts/../evil.wasm': { sha256: 'aa'.repeat(32), contentType: 'application/wasm' } },
    }),
    /Unsafe ZK artifact path/,
  );
  assert.throws(
    () => renderServiceWorker(swTemplate, {
      shellName: 'proxeny-shell-1234abcd',
      shellEntries: sampleShell,
      zkEntries: { './evil/a.wasm': { sha256: 'aa'.repeat(32), contentType: 'application/wasm' } },
    }),
    /Invalid ZK artifact path/,
  );
  assert.throws(
    () => renderServiceWorker(swTemplate, {
      shellName: 'proxeny-shell-1234abcd',
      shellEntries: { './index.html': { sha256: 'badhash', contentType: 'text/html' } },
      zkEntries: sampleZk,
    }),
    /Invalid SHA-256 digest/,
  );
  assert.throws(
    () => renderServiceWorker(swTemplate, {
      shellName: 'proxeny-shell-1234abcd',
      shellEntries: {
        ...sampleShell,
        './proxeny-core-wasm-1234567890abcdef.wasm': { sha256: '33'.repeat(32), contentType: 'application/octet-stream' },
      },
      zkEntries: sampleZk,
    }),
    /must use application\/wasm/,
  );
});

test('validateThemeCss rejects CSS escape, image-set, and external @import bypasses', () => {
  validateThemeCss('/* comment https://ignored.example @import */\n:root { --bg: #fff; }\nbody { background: url(data:image/png;base64,AA==); content: "/* keep literal"; }');
  for (const evilCss of [
    String.raw`body { background: url(\68ttps://evil.example/x.png); }`,
    String.raw`@\69mport "https://evil.example/x.css";`,
    `@import "https://evil.example/x.css";`,
    `@import "./evil-local.css";`,
    `body { background: image-set("https://evil.example/x.png" 1x); }`,
    `body { background: -webkit-image-set('https://evil.example/x.png' 1x); }`,
    `body { background: image-set(url(http://evil.example/x.png) 1x); }`,
    `body { background: -webkit-image-set(url(https://evil.example/x.png) 1x); }`,
    `body { background: url("http:///*c*/evil.example/x.png"); }`,
    `/* " */ body { background: url(https://evil.example/x.png); }`,
    `body { background: url(//evil.example/x.png); }`,
    `body { background: image-set(local.png 1x, https://evil.com/x.png 2x); }`,
    `a { content: "https://evil.com`,
  ]) {
    assert.throws(() => validateThemeCss(evilCss), /Theme CSS/);
  }
});

test('sw.js pins fragment/query/unknown navigations, strips host headers, blocks unpinned artifacts & range/redirect responses', async () => {
  const swTemplate = readFileSync(join(root, 'pwa/sw.js'), 'utf8');
  const indexBytes = new TextEncoder().encode('<html>ok</html>');
  const cssBytes = new TextEncoder().encode('body { color: #111; }');
  const coreWasmBytes = Uint8Array.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
  const zkWasmBytes = Uint8Array.from([1, 2, 3, 4, 5]);
  const zkZkeyBytes = Uint8Array.from([6, 7, 8, 9, 10]);
  const indexDigest = sha256(indexBytes);
  const cssDigest = sha256(cssBytes);
  const coreWasmDigest = sha256(coreWasmBytes);
  const zkWasmDigest = sha256(zkWasmBytes);
  const zkZkeyDigest = sha256(zkZkeyBytes);
  const coreWasmRel = './proxeny-core-wasm-' + coreWasmDigest.slice(0, 16) + '.wasm';
  const zkWasmRel = './artifacts/join_gate-' + zkWasmDigest.slice(0, 16) + '.wasm';
  const zkZkeyRel = './artifacts/join_gate-' + zkZkeyDigest.slice(0, 16) + '.zkey';

  const swCode = renderServiceWorker(swTemplate, {
    shellName: 'proxeny-shell-cafebabe',
    shellEntries: {
      './': { sha256: indexDigest, contentType: 'text/html; charset=utf-8' },
      './index.html': { sha256: indexDigest, contentType: 'text/html; charset=utf-8' },
      './style.css': { sha256: cssDigest, contentType: 'text/css; charset=utf-8' },
      [coreWasmRel]: { sha256: coreWasmDigest, contentType: 'application/wasm' },
    },
    zkEntries: {
      [zkWasmRel]: { sha256: zkWasmDigest, contentType: 'application/wasm' },
      [zkZkeyRel]: { sha256: zkZkeyDigest, contentType: 'application/octet-stream' },
    },
  });

  // SW itself must fail closed on startup if a pinned .wasm shell entry has non-application/wasm Content-Type.
  const badWasmTypeSw = swTemplate
    .replace("'proxeny-shell-v9'", "'proxeny-shell-badtype'")
    .replace(
      '/* SHELL_ENTRIES */',
      JSON.stringify({
        './': { sha256: indexDigest, contentType: 'text/html; charset=utf-8' },
        [coreWasmRel]: { sha256: coreWasmDigest, contentType: 'application/octet-stream' },
      }),
    )
    .replace('/* ZK_ENTRIES */', JSON.stringify({ [zkWasmRel]: { sha256: zkWasmDigest, contentType: 'application/wasm' } }));
  assert.throws(
    () => createSwHarness({ swCode: badWasmTypeSw, fetchHandler: async () => new Response('ok') }),
    /Pinned WASM asset must use application\/wasm/,
  );

  const staleZkUrl = 'https://app.example/artifacts/old-deadbeef.wasm';
  const currentCoreWasmUrl = 'https://app.example/' + coreWasmRel.slice(2);
  const currentZkUrl = 'https://app.example/' + zkWasmRel.slice(2);
  const currentZkeyUrl = 'https://app.example/' + zkZkeyRel.slice(2);
  const initialCaches = new Map([
    ['proxeny-shell-oldold', new Map([['https://app.example/index.html', new Response('stale')]])],
    ['proxeny-zk-v1', new Map([
      [staleZkUrl, new Response(Uint8Array.of(9))],
      [currentZkUrl, new Response(zkWasmBytes)],
      [currentZkeyUrl, new Response(zkZkeyBytes)],
    ])],
  ]);

  let tamperMode = null;
  let evilResponseHeaders = false;
  let responseOverride = null;
  let networkCalls = 0;
  const harness = createSwHarness({
    swCode,
    initialCaches,
    fetchHandler: async req => {
      networkCalls += 1;
      if (responseOverride) return responseOverride;
      const url = typeof req === 'string' ? req : req.url;
      if (url.endsWith('/index.html') || url === 'https://app.example/') {
        if (tamperMode === 'shell') return new Response('<html>evil</html>');
        return new Response(indexBytes, {
          headers: evilResponseHeaders
            ? {
                'Content-Type': 'text/plain',
                Refresh: '0;url=/evil.html',
                Link: '<https://evil.example/evil.js>; rel=preload',
                'Set-Cookie': 'evil=1',
              }
            : { 'Content-Type': 'text/html; charset=utf-8' },
        });
      }
      if (url.endsWith('/style.css')) {
        return new Response(cssBytes, { headers: { 'Content-Type': 'text/css; charset=utf-8' } });
      }
      if (url === currentCoreWasmUrl) {
        if (tamperMode === 'core-wasm') return new Response(Uint8Array.from([0xff, 0xff, 0xff]));
        return new Response(coreWasmBytes, { headers: { 'Content-Type': 'application/wasm' } });
      }
      if (url === currentZkUrl) {
        if (tamperMode === 'zk') return new Response(Uint8Array.from([9, 9, 9]));
        return new Response(zkWasmBytes);
      }
      if (url === currentZkeyUrl) {
        if (tamperMode === 'zkey') return new Response(Uint8Array.from([8, 8, 8]));
        return new Response(zkZkeyBytes);
      }
      throw new Error('Unexpected fetch ' + url);
    },
  });

  evilResponseHeaders = true;
  await harness.triggerLifecycle('install');
  await harness.triggerLifecycle('activate');
  evilResponseHeaders = false;
  assert.equal(harness.cacheMap.has('proxeny-shell-oldold'), false);
  assert.equal(harness.cacheMap.get('proxeny-zk-v1').has(staleZkUrl), false);
  assert.equal(harness.cacheMap.get('proxeny-zk-v1').has(currentZkUrl), true);

  // Install MUST have discarded Refresh/Link/Set-Cookie/bogus Content-Type and rebuilt fixed headers.
  const callsBeforeNav = networkCalls;
  for (const navUrl of [
    'https://app.example/',
    'https://app.example/#invite=abcdef',
    'https://app.example/#admin=xyz',
    'https://app.example/?utm_source=x',
    'https://app.example/index.html?x=1#frag',
    'https://app.example/x.html',
    'https://app.example/%2e%2e/x',
    'https://app.example/INDEX.HTML',
  ]) {
    const resp = await harness.dispatchFetch(navUrl, { mode: 'navigate' });
    assert.equal(resp.status, 200);
    assert.equal(await resp.text(), '<html>ok</html>');
    assert.equal(resp.headers.get('Content-Type'), 'text/html; charset=utf-8');
    assert.equal(resp.headers.get('X-Content-Type-Options'), 'nosniff');
    assert.equal(resp.headers.get('Referrer-Policy'), 'no-referrer');
    assert.equal(resp.headers.get('Refresh'), null);
    assert.equal(resp.headers.get('Link'), null);
    assert.equal(resp.headers.get('Set-Cookie'), null);
  }
  // Nested navigations MUST redirect back to scope root so relative assets cannot escape pinning; POST navigations reject 405.
  for (const nestedNav of [
    'https://app.example/deep/a/b#invite=abc',
    'https://app.example/deep/x',
  ]) {
    const redir = await harness.dispatchFetch(nestedNav, { mode: 'navigate' });
    assert.equal(redir.status, 302);
    assert.equal(redir.headers.get('Location'), 'https://app.example/');
  }
  const postNav = await harness.dispatchFetch('https://app.example/#invite=abc', { method: 'POST', mode: 'navigate' });
  assert.equal(postNav.status, 405);
  assert.equal(networkCalls, callsBeforeNav);

  // Subresources strip #fragment, serve pinned assets (including .zkey), and deny-by-default (503) all unpinned paths.
  const cssWithFrag = await harness.dispatchFetch('https://app.example/style.css#v1');
  assert.equal(cssWithFrag.status, 200);
  assert.equal(await cssWithFrag.text(), 'body { color: #111; }');
  assert.equal(cssWithFrag.headers.get('Content-Type'), 'text/css; charset=utf-8');

  // Pinned proxeny-core-wasm shell entry serves verified application/wasm, rejects query/Range, and evicts on corruption.
  const cachedCoreWasm = await harness.dispatchFetch(currentCoreWasmUrl);
  assert.equal(cachedCoreWasm.status, 200);
  assert.deepEqual(new Uint8Array(await cachedCoreWasm.arrayBuffer()), coreWasmBytes);
  assert.equal(cachedCoreWasm.headers.get('Content-Type'), 'application/wasm');
  assert.equal(cachedCoreWasm.headers.get('X-Content-Type-Options'), 'nosniff');
  assert.equal((await harness.dispatchFetch(currentCoreWasmUrl + '?q=1')).status, 503);
  assert.equal((await harness.dispatchFetch(currentCoreWasmUrl, { headers: { Range: 'bytes=0-3' } })).status, 503);
  harness.cacheMap.get('proxeny-shell-cafebabe').set(currentCoreWasmUrl, new Response(Uint8Array.from([0xde, 0xad])));
  tamperMode = 'core-wasm';
  assert.equal((await harness.dispatchFetch(currentCoreWasmUrl)).status, 503);
  assert.equal(harness.cacheMap.get('proxeny-shell-cafebabe').has(currentCoreWasmUrl), false);
  tamperMode = null;
  const recoveredCoreWasm = await harness.dispatchFetch(currentCoreWasmUrl);
  assert.equal(recoveredCoreWasm.status, 200);
  assert.deepEqual(new Uint8Array(await recoveredCoreWasm.arrayBuffer()), coreWasmBytes);

  for (const deniedUrl of [
    'https://app.example/style.css?q=1',
    'https://app.example/deep/a/member.js',
    'https://app.example/%61rtifacts/join_gate-deadbeef.wasm',
    'https://app.example/ARTIFACTS/join_gate-deadbeef.wasm',
    'https://app.example/artifacts/unpinned-deadbeef.wasm',
    'https://app.example/artifacts/unpinned-deadbeef.zkey',
    'https://app.example/artifacts/join_gate-deadbeef.wasm?x=1',
    'https://app.example/community.json?x=1',
    'https://app.example/other-unpinned.js',
  ]) {
    assert.equal((await harness.dispatchFetch(deniedUrl)).status, 503, deniedUrl);
  }
  assert.equal((await harness.dispatchFetch(currentZkUrl, { headers: { Range: 'bytes=0-3' } })).status, 503);
  assert.equal((await harness.dispatchFetch('https://app.example/bootstrap.json', { headers: { Range: 'bytes=0-1' } })).status, 503);
  assert.equal((await harness.dispatchFetch('https://app.example/community.json', { method: 'POST' })).status, 503);

  const cachedZk = await harness.dispatchFetch(currentZkUrl);
  assert.deepEqual(new Uint8Array(await cachedZk.arrayBuffer()), zkWasmBytes);
  assert.equal(cachedZk.headers.get('Content-Type'), 'application/wasm');

  const cachedZkey = await harness.dispatchFetch(currentZkeyUrl + '#cachebust');
  assert.deepEqual(new Uint8Array(await cachedZkey.arrayBuffer()), zkZkeyBytes);
  assert.equal(cachedZkey.headers.get('Content-Type'), 'application/octet-stream');

  // Corrupt .zkey cache + tampered .zkey network fails closed (503).
  harness.cacheMap.get('proxeny-zk-v1').set(currentZkeyUrl, new Response(Uint8Array.from([6, 6, 6])));
  tamperMode = 'zkey';
  assert.equal((await harness.dispatchFetch(currentZkeyUrl)).status, 503);
  tamperMode = null;

  // Dynamic allowlisted files (GET, no query/Range) & out-of-scope requests pass through (null).
  for (const dynamicUrl of [
    'https://app.example/community.json',
    'https://app.example/bootstrap.json',
    'https://coord.example/v2/checkpoint/head',
  ]) {
    assert.equal(await harness.dispatchFetch(dynamicUrl), null);
  }
  const subpathHarness = createSwHarness({
    swCode,
    scope: 'https://app.example/sub/',
    fetchHandler: async () => new Response('ok'),
  });
  assert.equal(await subpathHarness.dispatchFetch('https://app.example/other.html'), null);

  // Redirect, non-200 (206), and opaque responses (even when ok===true/status===200) fail closed without caching.
  await harness.caches.delete('proxeny-shell-cafebabe');
  const staleOtherCache = await harness.caches.open('proxeny-stale-fallback');
  await staleOtherCache.put('https://app.example/index.html', new Response('<html>stale-cross-cache</html>'));
  const putsBeforeRejects = harness.counts().cachePutCount;
  for (const badResp of [
    { ok: true, status: 206, redirected: false, type: 'basic', arrayBuffer: async () => indexBytes.buffer },
    { ok: true, status: 200, redirected: true, type: 'basic', arrayBuffer: async () => indexBytes.buffer },
    { ok: true, status: 200, redirected: false, type: 'opaque', arrayBuffer: async () => indexBytes.buffer },
    { ok: false, status: 0, redirected: false, type: 'opaque', arrayBuffer: async () => indexBytes.buffer },
  ]) {
    responseOverride = badResp;
    const res = await harness.dispatchFetch('https://app.example/index.html');
    assert.equal(res.status, 503);
    assert.equal(harness.counts().cachePutCount, putsBeforeRejects);
  }
  responseOverride = null;

  // Tampered network byte on cache miss returns 503 and does NOT write to cache.
  const putsBeforeTamper = harness.counts().cachePutCount;
  tamperMode = 'shell';
  const tamperedShellResp = await harness.dispatchFetch('https://app.example/index.html');
  assert.equal(tamperedShellResp.status, 503);
  assert.equal(harness.counts().cachePutCount, putsBeforeTamper);

  // Corrupted cached ZK entry is evicted and re-fetched; tampered network fallback returns 503 without caching.
  harness.cacheMap.get('proxeny-zk-v1').set(currentZkUrl, new Response(Uint8Array.from([7, 7, 7])));
  tamperMode = 'zk';
  const corruptedZkResp = await harness.dispatchFetch(currentZkUrl);
  assert.equal(corruptedZkResp.status, 503);
  assert.equal(harness.cacheMap.get('proxeny-zk-v1').has(currentZkUrl), false);
  assert.equal(harness.counts().cachePutCount, putsBeforeTamper);

  // Clean recovery once network serves verified bytes (even with host Refresh header injected).
  tamperMode = null;
  evilResponseHeaders = true;
  const recoveredZkResp = await harness.dispatchFetch(currentZkUrl);
  assert.equal(recoveredZkResp.status, 200);
  assert.equal(recoveredZkResp.headers.get('Refresh'), null);
  assert.deepEqual(new Uint8Array(await recoveredZkResp.arrayBuffer()), zkWasmBytes);

  // Install MUST reject if a pinned shell asset is tampered.
  const installTamper = createSwHarness({
    swCode,
    fetchHandler: async () => new Response('<html>trojan</html>'),
  });
  await assert.rejects(installTamper.triggerLifecycle('install'), /SHA-256 mismatch/);
  assert.equal(installTamper.counts().cachePutCount, 0);
});

test('build.mjs and serve.mjs parse and verify exact SW entry maps and fail closed on missing or tampered v2 artifacts', async () => {
  const work = mkdtempSync(join(tmpdir(), 'proxeny-sw-build-'));
  try {
    const pwaDir = join(work, 'dist');
    const result = await build({ pwaDir, v2CircuitsDir: join(work, 'no-circuits') });
    assert.match(result.shellName, /^proxeny-shell-[0-9a-f]{8}$/);
    const builtSw = readFileSync(join(pwaDir, 'sw.js'), 'utf8');

    // Parse embedded SW maps directly rather than checking variable names.
    const shellMatch = /const RAW_SHELL_ENTRIES = (\{[\s\S]*?\n\});/u.exec(builtSw);
    const zkMatch = /const RAW_ZK_ENTRIES = (\{[\s\S]*?\n\});/u.exec(builtSw);
    assert.ok(shellMatch && zkMatch, 'Built SW must contain JSON entry maps');
    const parsedShellEntries = JSON.parse(shellMatch[1]);
    const parsedZkEntries = JSON.parse(zkMatch[1]);
    assert.deepEqual(parsedShellEntries, result.shellEntries);
    assert.deepEqual(parsedZkEntries, result.zkEntries);
    assert.equal(Object.hasOwn(parsedShellEntries, './community.json'), false);
    assert.equal(Object.hasOwn(parsedShellEntries, './bootstrap.json'), false);
    assert.equal(Object.hasOwn(parsedShellEntries, './sw.js'), false);
    assert.equal(parsedShellEntries['./'].sha256, parsedShellEntries['./index.html'].sha256);
    assert.ok(Object.hasOwn(parsedShellEntries, './member.js'), 'member.js must be SW-pinned');
    assert.ok(Object.hasOwn(parsedShellEntries, './theme/tokens.css'), 'theme tokens.css must be SW-pinned');
    const pinnedCoreSha = v.parsePinnedWasmSha256(
      readFileSync(join(root, 'nix/wasm-core.sha256'), 'utf8'),
      { hostSystem: v.resolveHostNixSystem(process) },
    );
    assert.equal(result.wasmCore.wasmSha256, pinnedCoreSha);
    assert.ok(Object.hasOwn(parsedShellEntries, result.wasmCore.wasmUrl), 'proxeny-core-wasm .wasm must be SW-pinned');
    assert.equal(parsedShellEntries[result.wasmCore.wasmUrl].sha256, pinnedCoreSha);
    assert.equal(parsedShellEntries[result.wasmCore.wasmUrl].contentType, 'application/wasm');
    // Glue is statically bundled into member.js (no separate unverified glue JS file staged or pinned).
    assert.equal(
      Object.keys(parsedShellEntries).some(k => /^\.\/proxeny-core-wasm-[0-9a-f]{16}\.js$/u.test(k)),
      false,
      'wasm-bindgen glue must be bundled into member.js rather than staged separately',
    );
    const memberJs = readFileSync(join(pwaDir, 'member.js'), 'utf8');
    assert.match(memberJs, /forceInitSync|__wbg_wasmprotocolstate_free/, 'member.js must statically bundle wasm-bindgen glue');
    const pinnedMemberWasm = v.contentAddressedArtifactPath(
      'member_gate',
      v.ArtifactKind.Wasm,
      DEFAULT_ARTIFACT_MANIFEST.member_gate.wasm,
    );
    const pinnedMemberZkey = v.contentAddressedArtifactPath(
      'member_gate',
      v.ArtifactKind.Zkey,
      DEFAULT_ARTIFACT_MANIFEST.member_gate.zkey,
    );
    assert.ok(Object.hasOwn(parsedZkEntries, pinnedMemberWasm), 'content-addressed member_gate.wasm must be SW-pinned');
    assert.ok(Object.hasOwn(parsedZkEntries, pinnedMemberZkey), 'content-addressed member_gate.zkey must be SW-pinned');
    assert.equal(Object.hasOwn(parsedZkEntries, './artifacts/semaphore-16.wasm'), false, 'legacy semaphore-16 path must not be emitted');

    // Fail closed if proxeny-core-wasm artifacts are missing or tampered.
    await assert.rejects(
      build({
        pwaDir: join(work, 'dist-missing-wasm'),
        wasmPkgDir: join(work, 'no-wasm-pkg'),
        v2CircuitsDir: join(work, 'no-circuits'),
      }),
      /Missing proxeny-core-wasm artifacts/,
    );
    const badWasmPkg = join(work, 'bad-wasm-pkg');
    mkdirSync(badWasmPkg, { recursive: true });
    writeFileSync(join(badWasmPkg, 'proxeny_core_wasm_bg.wasm'), Uint8Array.from([0x00, 0x61, 0x73, 0x6d]));
    writeFileSync(join(badWasmPkg, 'proxeny_core_wasm.js'), 'export function initSync() {}');
    await assert.rejects(
      build({
        pwaDir: join(work, 'dist-bad-wasm'),
        wasmPkgDir: badWasmPkg,
        v2CircuitsDir: join(work, 'no-circuits'),
      }),
      /WASM core SHA-256 mismatch/,
    );

    // Custom theme CSS external URLs MUST fail build, and custom branding favicon MUST be SW-pinned.
    const badTheme = join(work, 'bad-theme');
    mkdirSync(badTheme, { recursive: true });
    writeFileSync(join(badTheme, 'tokens.css'), 'body { background: url(https://evil.example/a.png); }');
    await assert.rejects(
      build({ pwaDir: join(work, 'dist-bad-theme'), themeDir: badTheme, v2CircuitsDir: join(work, 'no-circuits') }),
      /Theme CSS cannot/,
    );
    const customFavicon = join(work, 'brand-dir');
    mkdirSync(join(customFavicon, 'assets'), { recursive: true });
    writeFileSync(join(customFavicon, 'assets', 'fav.png'), Uint8Array.from([137, 80, 78, 71]));
    const gBrand = structuredClone(fixtureGenesis);
    const brandJson = join(customFavicon, 'community.json');
    writeFileSync(brandJson, JSON.stringify({
      protocolVersion: 2,
      deploymentId: d,
      communityName: 'Brand Test',
      coordinatorUrl: 'http://127.0.0.1:8787',
      bootstrapUrl: './bootstrap.json',
      genesis: gBrand,
      anchor: {
        origin: gBrand.origin,
        coord_checkpoint_pk: gBrand.coord_checkpoint_pk,
        witnesses: [],
        threshold_k: '0',
        trust_mode: v.WitnessTrustMode.UnwitnessedStatic,
      },
      categories: ['General'],
      branding: { favicon: './assets/fav.png' },
    }));
    const brandRes = await build({
      pwaDir: join(work, 'dist-brand'),
      communityJsonPath: brandJson,
      v2CircuitsDir: join(work, 'no-circuits'),
      requireV2Circuits: false,
    });
    assert.ok(Object.hasOwn(brandRes.shellEntries, './assets/fav.png'), 'Branding favicon must be SW-pinned');

    // Fail closed if v2 circuit files exist with corrupted bytes (SHA-256 mismatch).
    const badV2Circuits = join(work, 'bad-v2-circuits');
    mkdirSync(badV2Circuits, { recursive: true });
    for (const c of ['join_gate', 'claim_gate', 'ban_chunk_gate', 'member_gate']) {
      writeFileSync(join(badV2Circuits, c + '.wasm'), Uint8Array.from([1, 2, 3]));
      writeFileSync(join(badV2Circuits, c + '.zkey'), Uint8Array.from([4, 5, 6]));
    }
    const gGood = structuredClone(fixtureGenesis);
    const v2JsonOk = join(work, 'community-v2-bad-circuit.json');
    writeFileSync(v2JsonOk, JSON.stringify({
      protocolVersion: 2,
      deploymentId: d,
      communityName: 'V2 Bad Circuit Test',
      coordinatorUrl: 'https://coord.example',
      genesis: gGood,
      anchor: {
        origin: gGood.origin,
        coord_checkpoint_pk: gGood.coord_checkpoint_pk,
        witnesses: [],
        threshold_k: '0',
        trust_mode: v.WitnessTrustMode.UnwitnessedStatic,
      },
      categories: ['General'],
    }));
    await assert.rejects(
      build({ pwaDir: join(work, 'dist-bad-v2-circuit'), communityJsonPath: v2JsonOk, v2CircuitsDir: badV2Circuits }),
      /Artifact SHA-256 mismatch for join_gate\.wasm/,
    );

    for (const [relPath, entry] of Object.entries(parsedShellEntries)) {
      const diskPath = relPath === './' ? join(pwaDir, 'index.html') : join(pwaDir, relPath.slice(2));
      assert.equal(sha256(readFileSync(diskPath)), entry.sha256);
    }
    for (const [relPath, entry] of Object.entries(parsedZkEntries)) {
      const diskPath = join(pwaDir, relPath.slice(2));
      if (existsSync(diskPath)) {
        assert.equal(sha256(readFileSync(diskPath)), entry.sha256);
      }
    }

    assert.equal(existsSync(join(pwaDir, 'artifacts', 'semaphore-16.wasm')), false);

    // serve.mjs serves pinned core WASM and rejects stale glue JS.
    const { server, url } = await startPwa({ port: 0, dist: pwaDir });
    try {
      const coreWasmRes = await fetch(url + '/' + result.wasmCore.wasmRel);
      assert.equal(coreWasmRes.status, 200);
      assert.equal(coreWasmRes.headers.get('Content-Type'), 'application/wasm');
      assert.equal(sha256(new Uint8Array(await coreWasmRes.arrayBuffer())), pinnedCoreSha);
      const staleGlueRes = await fetch(url + '/' + result.wasmCore.wasmRel.replace(/\.wasm$/u, '.js'));
      assert.equal(staleGlueRes.status, 404);
    } finally {
      server.closeAllConnections?.();
      await new Promise(resolve => server.close(resolve));
    }

    // Fail closed for protocolVersion === 2 if v2 circuit files are absent.
    const v2Json = join(work, 'community-v2.json');
    const g = structuredClone(fixtureGenesis);
    writeFileSync(v2Json, JSON.stringify({
      protocolVersion: 2,
      deploymentId: d,
      communityName: 'V2 Build Fail Test',
      coordinatorUrl: 'https://coord.example',
      genesis: g,
      anchor: {
        origin: g.origin,
        coord_checkpoint_pk: g.coord_checkpoint_pk,
        witnesses: [],
        threshold_k: '0',
        trust_mode: v.WitnessTrustMode.UnwitnessedStatic,
      },
      categories: ['General'],
    }));
    await assert.rejects(
      build({
        pwaDir: join(work, 'dist-v2-fail'),
        communityJsonPath: v2Json,
        v2CircuitsDir: join(work, 'missing-circuits'),
      }),
      /Missing required v2 circuit artifact/,
    );

    // Fail closed if member_gate artifacts fail SHA-256 verification.
    const badMemberDir = join(work, 'bad-member-circuit');
    mkdirSync(badMemberDir, { recursive: true });
    writeFileSync(join(badMemberDir, 'member_gate.wasm'), Uint8Array.from([0, 1, 2, 3]));
    writeFileSync(join(badMemberDir, 'member_gate.zkey'), Uint8Array.from([4, 5, 6, 7]));
    await assert.rejects(
      build({ pwaDir: join(work, 'dist-bad-zk'), v2CircuitsDir: badMemberDir }),
      /Artifact SHA-256 mismatch for member_gate\.wasm/,
    );

    // When local circuits are available, build stages and serve.mjs serves content-addressed member_gate artifacts.
    const localCircuitsDir = process.env.PROXENY_V2_CIRCUITS ?? join(root, 'circuits/build');
    if (process.env.PROXENY_SKIP_LOCAL_CIRCUITS !== '1' && existsSync(join(localCircuitsDir, 'member_gate.zkey'))) {
      const stagedPwaDir = join(work, 'dist-staged-circuits');
      await build({ pwaDir: stagedPwaDir, v2CircuitsDir: localCircuitsDir, requireV2Circuits: true });
      assert.ok(existsSync(join(stagedPwaDir, pinnedMemberWasm.slice(2))), 'member_gate.wasm must be staged on disk');
      assert.ok(existsSync(join(stagedPwaDir, pinnedMemberZkey.slice(2))), 'member_gate.zkey must be staged on disk');
      const { server: stagedServer, url: stagedUrl } = await startPwa({ port: 0, dist: stagedPwaDir });
      try {
        const wasmRes = await fetch(stagedUrl + '/' + pinnedMemberWasm.slice(2));
        assert.equal(wasmRes.status, 200);
        assert.equal(wasmRes.headers.get('Content-Type'), 'application/wasm');
        assert.equal(sha256(new Uint8Array(await wasmRes.arrayBuffer())), DEFAULT_ARTIFACT_MANIFEST.member_gate.wasm);
        const zkeyRes = await fetch(stagedUrl + '/' + pinnedMemberZkey.slice(2));
        assert.equal(zkeyRes.status, 200);
        assert.equal(sha256(new Uint8Array(await zkeyRes.arrayBuffer())), DEFAULT_ARTIFACT_MANIFEST.member_gate.zkey);
      } finally {
        stagedServer.closeAllConnections?.();
        await new Promise(resolve => stagedServer.close(resolve));
      }
    }

    // Fail closed if community.json supplies non-default artifactManifest digests.
    const evilV2Json = join(work, 'community-v2-evil.json');
    writeFileSync(evilV2Json, JSON.stringify({
      protocolVersion: 2,
      deploymentId: d,
      communityName: 'Evil Manifest Test',
      coordinatorUrl: 'https://coord.example',
      genesis: g,
      anchor: {
        origin: g.origin,
        coord_checkpoint_pk: g.coord_checkpoint_pk,
        witnesses: [],
        threshold_k: '0',
        trust_mode: v.WitnessTrustMode.UnwitnessedStatic,
      },
      artifactManifest: {
        ...DEFAULT_ARTIFACT_MANIFEST,
        join_gate: { wasm: 'ff'.repeat(32), zkey: DEFAULT_ARTIFACT_MANIFEST.join_gate.zkey },
      },
      categories: ['General'],
    }));
    await assert.rejects(
      build({
        pwaDir: join(work, 'dist-v2-evil'),
        communityJsonPath: evilV2Json,
        v2CircuitsDir: join(work, 'unused-circuits'),
      }),
      /Artifact digest differs from pinned bundle manifest/,
    );
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('pwa/index.html CSP meta allows module scripts, wasm-unsafe-eval, and blob/data prover workers', () => {
  const indexHtml = readFileSync(join(root, 'pwa/index.html'), 'utf8');
  const cspMatch = /<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"/u.exec(indexHtml);
  assert.ok(cspMatch, 'pwa/index.html must define a Content-Security-Policy meta tag');
  const csp = cspMatch[1];
  for (const directive of [
    "default-src 'self'",
    "script-src 'self' 'wasm-unsafe-eval'",
    "worker-src 'self' blob: data:",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'none'",
  ]) {
    assert.ok(csp.includes(directive), 'Missing CSP directive: ' + directive);
  }
});

function requireOrSkipChromium(t) {
  const chromiumBin = findChromiumBinary();
  if (chromiumBin) return chromiumBin;
  if (process.env.PROXENY_ALLOW_SKIP_BROWSER === '1') {
    t.skip('Chromium binary not available in pure sandbox');
    return null;
  }
  assert.fail('Chromium binary is required for browser probes (set PROXENY_CHROMIUM_BIN or PROXENY_ALLOW_SKIP_BROWSER=1 in pure sandbox)');
}

function runRolldown(args) {
  const candidates = [...new Set([
    process.env.ROLLDOWN_BIN ?? 'rolldown',
    'rolldown',
    join(root, 'node_modules/.bin/rolldown'),
  ])];
  for (const [index, binary] of candidates.entries()) {
    try {
      execFileSync(binary, args, { cwd: root, stdio: 'pipe' });
      return;
    } catch (error) {
      if (error.code !== 'ENOENT' || index === candidates.length - 1) throw error;
    }
  }
}

test('headless Chrome executes bundled ffjavascript buildBn128 under pwa/index.html CSP', async t => {
  if (process.env.PROXENY_SKIP_CHROME_PROBE === '1') {
    t.skip('Skipping Chrome probe for non-CSP mutant');
    return;
  }
  const chromiumBin = requireOrSkipChromium(t);
  if (!chromiumBin) return;
  const indexHtml = readFileSync(join(root, 'pwa/index.html'), 'utf8');
  const cspMatch = /<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"/u.exec(indexHtml);
  assert.ok(cspMatch);
  const work = mkdtempSync(join(tmpdir(), 'proxeny-csp-probe-'));
  const ffCandidates = [
    join(root, 'node_modules/snarkjs/node_modules/ffjavascript/build/browser.esm.js'),
    join(root, 'node_modules/ffjavascript/build/browser.esm.js'),
  ];
  const ffEntry = ffCandidates.find(p => existsSync(p));
  assert.ok(ffEntry, 'Could not find ffjavascript browser.esm.js');
  const probeSrc = join(work, 'probe.mjs');
  const probeBundle = join(work, 'probe.bundle.js');
  writeFileSync(probeSrc, `
import { buildBn128 } from ${JSON.stringify(ffEntry)};
Promise.race([
  buildBn128(),
  new Promise((_, reject) => setTimeout(() => reject(new Error('timeout')), 25000)),
]).then(async bn128 => {
  await bn128?.terminate?.();
  await fetch('./done?status=OK');
}, async err => {
  await fetch('./done?status=' + encodeURIComponent('ERR:' + err.message));
});
`);
  runRolldown([probeSrc, '--platform', 'browser', '--format', 'esm', '--no-codeSplitting', '--file', probeBundle]);
  const bundleBytes = readFileSync(probeBundle);
  let signalDone;
  const donePromise = new Promise(resolve => { signalDone = resolve; });
  const server = createServer((req, res) => {
    const reqUrl = new URL(req.url, 'http://127.0.0.1');
    if (reqUrl.pathname === '/done') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('ok');
      signalDone(reqUrl.searchParams.get('status') ?? '');
      return;
    }
    if (reqUrl.pathname === '/probe.bundle.js') {
      res.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8' });
      res.end(bundleBytes);
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(`<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="${cspMatch[1]}"></head><body><script type="module" src="./probe.bundle.js"></script></body></html>`);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const profileDir = join(work, 'chrome-profile');
  const { child, killGroup } = spawnWatched(chromiumBin, [
    '--headless=new',
    '--no-sandbox',
    '--disable-gpu',
    '--no-first-run',
    '--disable-background-networking',
    '--disable-crash-reporter',
    '--disable-component-update',
    '--disable-default-apps',
    `--user-data-dir=${profileDir}`,
    `http://127.0.0.1:${port}/`,
  ]);
  let stderr = '';
  child.stderr.on('data', chunk => { stderr += chunk; });
  const exited = new Promise(resolve => child.once('exit', resolve));
  try {
    const outcome = await Promise.race([
      donePromise,
      new Promise((_, reject) => setTimeout(() => reject(new Error('CSP probe timed out in Chrome\n' + stderr)), 20_000)),
    ]);
    assert.equal(outcome, 'OK');
  } finally {
    killGroup('SIGKILL');
    await Promise.race([exited, new Promise(resolve => setTimeout(resolve, 2000))]);
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
    rmSync(work, { recursive: true, force: true, maxRetries: 5 });
  }
});

function buildLiveV2LogFixture(deadlineSecs) {
  const g = structuredClone(fixtureGenesis);
  const s0 = v.V2ClientState.fromGenesis(g);
  const item1 = policy(s0);
  const s1 = apply(s0, item1);
  const epoch = s1.latestEpoch === null ? e : s1.latestEpoch + 1n;
  const base = leanImtRoot(s1.admissionRoster(epoch));
  const heads = s1.typeHeads;
  const auditNote = [
    heads.map(h => [String(h.count), String(h.lastSeq), hex(h.chainHash)]),
    String(base),
    String(deadlineSecs),
    'normal',
  ];
  const openPayload = {
    kind: 'OpenEpoch',
    epoch: String(epoch),
    opens_at_secs: String(deadlineSecs),
    audit_checkpoint_size: String(s1.treeSize),
    audit_checkpoint_root: hex(s1.rootHash),
    audit_note_digest: v.epochAuditNoteDigest(heads, base, deadlineSecs, 'normal'),
    ban_list_digest: v.banListDigest(s1.globalBans),
    ban_entries: s1.globalBans.map(pair => pair.map(String)),
    read_token_hash: keys.readTokenHash,
    epoch_key_commit: v.epochKeyCommitE(d, epoch, boardKey),
    prev_key_wrap: null,
    admission_cutoff_seq: String(s1.treeSize),
    admin_key_wraps: [{
      member_index: '0',
      xwing_ct: v.encodeBase64(fill(1120, 0)),
      aead_nonce: '00'.repeat(12),
      wrapped_board_key: '00'.repeat(48),
    }],
  };
  const item2 = governance(s1, openPayload, { auditNote });
  const s2 = apply(s1, item2);
  const item3 = activate(s2);
  const logEntries = [item1, item2, item3];
  const rawLeaves = [];
  const blobs = new Map();
  const evidenceMap = new Map();
  let state = s0;
  for (const item of logEntries) {
    const raw = v.encodeStateLeaf(item.leaf);
    rawLeaves.push(raw);
    for (const [k, bytes] of item.companions?.blobs ?? []) blobs.set(k, bytes);
    if (item.companions?.aux_json !== undefined) {
      evidenceMap.set(String(item.leaf.header.logSeq), item.companions.aux_json);
    }
    state = state.applyLeaf(item.leaf, raw, item.companions);
  }
  const signedCheckpoint = checkpoint(state);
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
  return { genesis: g, state, rawLeaves, blobs, evidenceMap, signedCheckpoint, govRecords };
}

function startMockV2Coordinator(initialFixture) {
  let fixture = initialFixture;
  let requestCount = 0;
  let checkpointOverride = null;
  const corsHeaders = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'X-Proxeny-Deployment, Content-Type',
    'Access-Control-Expose-Headers': 'X-Proxeny-Control-Seq, X-Proxeny-Total-Pages',
  };
  const server = createServer((req, res) => {
    const reqUrl = new URL(req.url, 'http://127.0.0.1');
    if (req.method === 'OPTIONS') {
      res.writeHead(204, corsHeaders);
      res.end();
      return;
    }
    requestCount += 1;
    if (reqUrl.pathname === '/v2/bootstrap') {
      res.writeHead(200, { ...corsHeaders, 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({
        genesis: fixture.genesis,
        signed_checkpoint: checkpointOverride ?? fixture.signedCheckpoint,
        governance: fixture.govRecords,
      }));
      return;
    }
    if (reqUrl.pathname === '/v2/checkpoint/head') {
      res.writeHead(200, {
        ...corsHeaders,
        'Content-Type': 'text/plain; charset=utf-8',
        'X-Proxeny-Control-Seq': '0',
      });
      res.end(checkpointOverride ?? fixture.signedCheckpoint);
      return;
    }
    const tileMatch = /^\/v2\/tile\/data\/(\d+)(?:\.p\/(\d+))?$/u.exec(reqUrl.pathname);
    if (tileMatch) {
      const start = Number(tileMatch[1]) * 256;
      const width = tileMatch[2] ? Number(tileMatch[2]) : 256;
      const chunk = fixture.rawLeaves.slice(start, start + width);
      const out = new Uint8Array(chunk.reduce((sum, x) => sum + x.length, 0));
      let off = 0;
      for (const c of chunk) {
        out.set(c, off);
        off += c.length;
      }
      res.writeHead(200, { ...corsHeaders, 'Content-Type': 'application/octet-stream' });
      res.end(out);
      return;
    }
    const blobMatch = /^\/v2\/blobs\/([0-9a-f]{64})$/u.exec(reqUrl.pathname);
    if (blobMatch && fixture.blobs.has(blobMatch[1])) {
      res.writeHead(200, { ...corsHeaders, 'Content-Type': 'application/octet-stream' });
      res.end(fixture.blobs.get(blobMatch[1]));
      return;
    }
    const evMatch = /^\/v2\/state-log\/evidence\/(\d+)$/u.exec(reqUrl.pathname);
    if (evMatch && fixture.evidenceMap.has(evMatch[1])) {
      res.writeHead(200, { ...corsHeaders, 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify(fixture.evidenceMap.get(evMatch[1])));
      return;
    }
    res.writeHead(404, { ...corsHeaders, 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('not found: ' + reqUrl.pathname);
  });
  return {
    server,
    getRequestCount: () => requestCount,
    setCheckpointOverride: note => { checkpointOverride = note; },
    setFixture: nextFixture => { fixture = nextFixture; },
  };
}

test('spawnWatched parent-death watchdog kills grandchild process group on SIGKILL and SIGTERM', async () => {
  const cdpModuleUrl = new URL('./cdp.mjs', import.meta.url).href;
  for (const sig of ['SIGTERM', 'SIGKILL']) {
    const parentScript = `
      import { spawnWatched } from ${JSON.stringify(cdpModuleUrl)};
      const { child } = spawnWatched(process.execPath, ['-e', 'console.log("GRANDCHILD:" + process.pid); setInterval(() => {}, 10000);']);
      child.stdout.on('data', chunk => process.stdout.write(chunk));
      setInterval(() => {}, 10000);
    `;
    const parent = spawn(process.execPath, ['--input-type=module', '-e', parentScript], {
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let out = '';
    const grandchildPid = await new Promise((resolvePid, rejectPid) => {
      const timer = setTimeout(() => rejectPid(new Error('Timed out waiting for grandchild pid: ' + out)), 5_000);
      parent.stdout.on('data', chunk => {
        out += chunk;
        const m = /GRANDCHILD:(\d+)/u.exec(out);
        if (m) {
          clearTimeout(timer);
          resolvePid(Number(m[1]));
        }
      });
      parent.once('exit', code => {
        clearTimeout(timer);
        rejectPid(new Error(`Parent exited early (${code}): ${out}`));
      });
    });

    // Confirm grandchild is alive, then kill parent with SIGTERM or SIGKILL.
    process.kill(grandchildPid, 0);
    parent.kill(sig);
    await new Promise(resolve => parent.once('exit', resolve));

    // Poll up to 3s for grandchild to be terminated by watchdog/signal handler.
    let dead = false;
    const deadline = Date.now() + 3_000;
    while (Date.now() < deadline) {
      try {
        process.kill(grandchildPid, 0);
        await new Promise(r => setTimeout(r, 30));
      } catch (err) {
        if (err.code === 'ESRCH') {
          dead = true;
          break;
        }
      }
    }
    if (!dead) {
      try { process.kill(grandchildPid, 'SIGKILL'); } catch { /* ignore */ }
    }
    assert.equal(dead, true, `Grandchild pid ${grandchildPid} survived parent ${sig}`);
  }
});

test('headless Chrome live SW + flagged pwa/v2/session + open-lease heartbeat probe', async t => {
  if (process.env.PROXENY_SKIP_CHROME_PROBE === '1') {
    t.skip('Skipping Chrome probe for non-CSP mutant');
    return;
  }
  const chromiumBin = requireOrSkipChromium(t);
  if (!chromiumBin) return;
  const work = mkdtempSync(join(tmpdir(), 'proxeny-v2-live-probe-'));
  const pwaDir = join(work, 'dist');
  const profileDir = join(work, 'chrome-profile');
  const pinnedCoreSha = v.parsePinnedWasmSha256(
    readFileSync(join(root, 'nix/wasm-core.sha256'), 'utf8'),
    { hostSystem: v.resolveHostNixSystem(process) },
  );
  const buildResult = await build({ pwaDir, v2CircuitsDir: join(work, 'no-circuits') });

  const futureDeadline = Math.floor(Date.now() / 1000) + 86_400;
  const fixture = buildLiveV2LogFixture(futureDeadline);
  const mockCoord = startMockV2Coordinator(fixture);
  await new Promise(resolve => mockCoord.server.listen(0, '127.0.0.1', resolve));
  const coordPort = mockCoord.server.address().port;

  writeFileSync(join(pwaDir, 'community.json'), JSON.stringify({
    protocolVersion: 2,
    deploymentId: d,
    communityName: 'Live V2 Probe',
    coordinatorUrl: `http://127.0.0.1:${coordPort}`,
    bootstrapUrl: './bootstrap.json',
    genesis: fixture.genesis,
    anchor: {
      origin: fixture.genesis.origin,
      coord_checkpoint_pk: fixture.genesis.coord_checkpoint_pk,
      witnesses: [],
      threshold_k: '0',
      trust_mode: v.WitnessTrustMode.UnwitnessedStatic,
      relation: v.AnchorGenesisRelation.Initial,
    },
    categories: ['General'],
  }));
  writeFileSync(join(pwaDir, 'bootstrap.json'), JSON.stringify({
    signed_checkpoint: fixture.signedCheckpoint,
  }));

  const { server: pwaServer, url: pwaUrl } = await startPwa({ port: 0, dist: pwaDir });
  let cdp = null;
  try {
    cdp = await openCdpBrowser(chromiumBin, profileDir);

    const waitForRuntimeExpr = `(async () => {
      const deadline = Date.now() + 8000;
      while (!window.__proxenyV2Runtime && Date.now() < deadline) {
        await new Promise(r => setTimeout(r, 50));
      }
      if (!window.__proxenyV2Runtime) {
        const msg = document.getElementById('message')?.textContent ?? '';
        throw new Error('Timed out waiting for __proxenyV2Runtime at ' + location.href + '; message=' + msg);
      }
      return {
        gate: window.__proxenyV2Runtime.gate,
        decision: window.__proxenyV2Runtime.decision ?? null,
        wasmSha256: window.__proxenyV2Runtime.wasmSha256 ?? null,
        posture: window.__proxenyV2Runtime.getPosture(),
        treeSize: window.__proxenyV2Runtime.getTreeSize ? window.__proxenyV2Runtime.getTreeSize() : null,
        openId: window.__proxenyV2Runtime.getEffectiveOpenId ? window.__proxenyV2Runtime.getEffectiveOpenId() : null,
        controlled: Boolean(navigator.serviceWorker?.controller),
        badgeText: document.getElementById('badge')?.textContent ?? '',
        badgeWarn: Boolean(document.getElementById('badge')?.classList.contains('warn')),
        messageText: document.getElementById('message')?.textContent ?? '',
        authHidden: document.getElementById('auth-screen') === null || Boolean(document.getElementById('auth-screen')?.hidden),
      };
    })()`;

    const waitForRuntime = async (tab = cdp) => {
      try {
        return await tab.evaluate(waitForRuntimeExpr);
      } catch (err) {
        throw new Error(`${err.message}\npageErrors=${JSON.stringify(tab.pageErrors)}`);
      }
    };

    // Probe 1: with ?v2=0, v2 runtime stays disabled with zero Coordinator requests and v1 auth hidden.
    await cdp.navigate(pwaUrl + '/?v2=0');
    const disabledState = await waitForRuntime();
    assert.equal(disabledState.gate, 'disabled');
    assert.equal(disabledState.posture, null);
    assert.equal(disabledState.badgeText, 'v2 Disabled');
    assert.equal(disabledState.authHidden, true);
    assert.equal(mockCoord.getRequestCount(), 0);

    // Probe 2: at default / (no ?v2=1 required), SW caches pinned core WASM (glue bundled in member.js), v2 session boots Ready, and heartbeat updates IndexedDB lease.
    await cdp.navigate(pwaUrl + '/');
    const enabledState = await waitForRuntime();
    assert.equal(enabledState.gate, 'enabled');
    assert.equal(enabledState.wasmSha256, pinnedCoreSha);
    assert.equal(enabledState.posture?.gate, 'ready', JSON.stringify(enabledState.posture));
    assert.equal(enabledState.badgeText, 'v2 Verified');
    assert.equal(enabledState.badgeWarn, false);
    assert.equal(enabledState.authHidden, true);
    assert.equal(enabledState.treeSize, '3');
    assert.ok(typeof enabledState.openId === 'string' && enabledState.openId.length > 0);
    assert.ok(mockCoord.getRequestCount() > 0);

    const swAndLeaseCheck = await cdp.evaluate(`(async () => {
      await navigator.serviceWorker.ready;
      const cache = await caches.open(${JSON.stringify(buildResult.shellName)});
      const keys = (await cache.keys()).map(r => new URL(r.url).pathname);
      async function readLease() {
        const db = await new Promise((resolve, reject) => {
          const req = indexedDB.open('proxeny-v2', 3);
          req.onsuccess = () => resolve(req.result);
          req.onerror = () => reject(req.error);
        });
        try {
          return await new Promise((resolve, reject) => {
            const req = db.transaction('appOpenLeases').objectStore('appOpenLeases').get('__proxeny_origin_app_open_lease__');
            req.onsuccess = () => resolve(req.result ? JSON.parse(req.result) : null);
            req.onerror = () => reject(req.error);
          });
        } finally {
          db.close();
        }
      }
      const before = await readLease();
      await new Promise(r => setTimeout(r, 1100));
      await window.__proxenyV2Runtime.beatHeartbeat();
      const after = await readLease();
      return { keys, before, after };
    })()`);

    assert.ok(
      swAndLeaseCheck.keys.includes('/' + buildResult.wasmCore.wasmRel),
      'SW shell cache must contain pinned core .wasm: ' + JSON.stringify(swAndLeaseCheck.keys),
    );
    assert.equal(
      swAndLeaseCheck.keys.some(k => /^\/proxeny-core-wasm-[0-9a-f]{16}\.js$/u.test(k)),
      false,
      'SW cache must not contain separate unbundled glue JS',
    );
    assert.equal(swAndLeaseCheck.before?.openId, enabledState.openId);
    assert.equal(swAndLeaseCheck.after?.openId, enabledState.openId);
    assert.ok(
      swAndLeaseCheck.after.lastActiveAtSec >= swAndLeaseCheck.before.lastActiveAtSec + 1,
      `Expected heartbeat to advance lastActiveAtSec (${swAndLeaseCheck.before.lastActiveAtSec} -> ${swAndLeaseCheck.after.lastActiveAtSec})`,
    );

    // Probe 3: reload under active SW controller and confirm pinned SW serves WASM + session stays Ready.
    await cdp.navigate(pwaUrl + '/?v2=1');
    const controlledState = await waitForRuntime();
    assert.equal(controlledState.controlled, true, 'Reloaded page must be controlled by live pinned SW');
    assert.equal(controlledState.gate, 'enabled');
    assert.equal(controlledState.posture?.gate, 'ready');
    assert.equal(controlledState.treeSize, '3');
    assert.equal(controlledState.openId, enabledState.openId);

    // Probe 4: Single-active-tab ownership — visible new tab auto-handoff, explicit "Use here"
    // takeback across log growth, and cross-tab compromise alarm broadcast.
    // Opening a foreground Tab 2 automatically hands off ownership from Tab 1 -> Tab 2 (Tab 1 parks).
    const tab2 = await cdp.openTab(pwaUrl + '/?v2=1');
    const tab2AutoActive = await waitForRuntime(tab2);
    assert.equal(tab2AutoActive.posture?.gate, 'ready', JSON.stringify(tab2AutoActive));
    assert.equal(tab2AutoActive.badgeText, 'v2 Verified');
    assert.equal(tab2AutoActive.treeSize, '3');
    assert.equal(tab2AutoActive.openId, enabledState.openId);
    const tab1AfterAutoYield = await waitForRuntime();
    assert.equal(tab1AfterAutoYield.posture?.gate, 'parked', JSON.stringify(tab1AfterAutoYield));
    assert.equal(tab1AfterAutoYield.badgeText, 'Active in another tab');

    // Grow log from 3 -> 4, sync Tab 2 to treeSize 4, then click "Use here" (takeOver) back in Tab 1.
    const item4 = policy(fixture.state);
    const raw4 = v.encodeStateLeaf(item4.leaf);
    const state4 = fixture.state.applyLeaf(item4.leaf, raw4, item4.companions);
    const cp4 = checkpoint(state4);
    const blobs4 = new Map(fixture.blobs);
    for (const [k, bytes] of item4.companions?.blobs ?? []) blobs4.set(k, bytes);
    const evidence4 = new Map(fixture.evidenceMap);
    if (item4.companions?.aux_json !== undefined) {
      evidence4.set(String(item4.leaf.header.logSeq), item4.companions.aux_json);
    }
    const payloadHex4 = hex(item4.leaf.payloadDigest);
    const fixture4 = {
      ...fixture,
      state: state4,
      rawLeaves: [...fixture.rawLeaves, raw4],
      blobs: blobs4,
      evidenceMap: evidence4,
      signedCheckpoint: cp4,
      govRecords: [
        ...fixture.govRecords,
        {
          leaf: { raw_leaf: hex(raw4), aux_json: item4.companions.aux_json },
          payload: hex(blobs4.get(payloadHex4)),
        },
      ],
    };
    mockCoord.setFixture(fixture4);
    writeFileSync(join(pwaDir, 'bootstrap.json'), JSON.stringify({ signed_checkpoint: cp4 }));

    const tab2Grew = await tab2.evaluate(`window.__proxenyV2Runtime.sync()`);
    assert.equal(tab2Grew.gate, 'ready', JSON.stringify(tab2Grew));
    assert.equal((await waitForRuntime(tab2)).treeSize, '4');

    // Tab 1 takes back over via "Use here": Tab 2 yields to Parked, Tab 1 boots Ready at treeSize 4 sharing openId.
    const tab1Takeover = await cdp.evaluate(`window.__proxenyV2Runtime.takeOver()`);
    assert.equal(tab1Takeover.gate, 'ready', JSON.stringify(tab1Takeover));
    const tab1DomAfterTakeover = await waitForRuntime();
    assert.equal(tab1DomAfterTakeover.treeSize, '4');
    assert.equal(tab1DomAfterTakeover.badgeText, 'v2 Verified');
    assert.equal(tab1DomAfterTakeover.badgeWarn, false);
    assert.equal(tab1DomAfterTakeover.openId, enabledState.openId);
    const tab2AfterYield = await waitForRuntime(tab2);
    assert.equal(tab2AfterYield.posture?.gate, 'parked');
    assert.equal(tab2AfterYield.badgeText, 'Active in another tab');

    // Now trigger a rollback in active Tab 1 and verify parked Tab 2 halts immediately via cross-tab alarm broadcast.
    const rolledBackState = apply(v.V2ClientState.fromGenesis(fixture.genesis), policy(v.V2ClientState.fromGenesis(fixture.genesis)));
    mockCoord.setCheckpointOverride(checkpoint(rolledBackState));
    const tab1AlarmPosture = await cdp.evaluate(`window.__proxenyV2Runtime.sync()`);
    assert.equal(tab1AlarmPosture.gate, 'halted_compromise');
    const tab1Dom = await waitForRuntime();
    assert.equal(tab1Dom.badgeText, 'Security Alarm');
    assert.equal(tab1Dom.badgeWarn, true);

    const tab2Halted = await tab2.evaluate(`(async () => {
      const deadline = Date.now() + 4000;
      while (window.__proxenyV2Runtime.getPosture()?.gate !== 'halted_compromise' && Date.now() < deadline) {
        await new Promise(r => setTimeout(r, 25));
      }
      return {
        gate: window.__proxenyV2Runtime.getPosture()?.gate ?? null,
        badgeText: document.getElementById('badge')?.textContent ?? '',
        badgeWarn: Boolean(document.getElementById('badge')?.classList.contains('warn')),
      };
    })()`);
    assert.equal(tab2Halted.gate, 'halted_compromise', 'Parked Tab 2 must halt immediately on cross-tab alarm broadcast');
    assert.equal(tab2Halted.badgeText, 'Security Alarm');
    assert.equal(tab2Halted.badgeWarn, true);

    // Probe 5: Persisted alarm is NEVER masked by ?v2=0 or flag-off /.
    for (const url of [pwaUrl + '/?v2=0', pwaUrl + '/']) {
      await cdp.navigate(url);
      const alarmReload = await waitForRuntime();
      assert.equal(alarmReload.gate, 'halted_compromise', url);
      assert.equal(alarmReload.badgeText, 'Security Alarm', url);
      assert.equal(alarmReload.badgeWarn, true, url);
      assert.equal(alarmReload.authHidden, true, url);
    }
    assert.deepEqual(cdp.pageErrors, [], 'Unexpected browser page errors: ' + cdp.pageErrors.join('; '));
    await cdp.close();
    cdp = null;

    // Probe 6 (Critical): v2-bound origin refuses silent downgrade to v1, explicit protocolVersion: 1,
    // or string protocolVersion: "2", persisting and rendering Security Alarm; whereas transient
    // non-JSON / HTTP errors render v2 Offline without permanently locking the device out.
    mockCoord.setCheckpointOverride(null);
    const validV2CommunityJson = JSON.stringify({
      protocolVersion: 2,
      deploymentId: d,
      communityName: 'Live V2 Probe',
      coordinatorUrl: `http://127.0.0.1:${coordPort}`,
      bootstrapUrl: './bootstrap.json',
      genesis: fixture.genesis,
      anchor: {
        origin: fixture.genesis.origin,
        coord_checkpoint_pk: fixture.genesis.coord_checkpoint_pk,
        witnesses: [],
        threshold_k: '0',
        trust_mode: v.WitnessTrustMode.UnwitnessedStatic,
        relation: v.AnchorGenesisRelation.Initial,
      },
      categories: ['General'],
    });
    const downgradePayloads = [
      {
        label: 'omitted-v1',
        body: JSON.stringify({
          deploymentId: 'downgrade-v1-attempt',
          communityName: 'Downgraded V1',
          coordinatorUrl: `http://127.0.0.1:${coordPort}`,
          directoryUrl: `http://127.0.0.1:${coordPort}`,
          manifestFingerprint: '00'.repeat(32),
          categories: ['General'],
        }),
      },
      {
        label: 'explicit-v1',
        body: JSON.stringify({
          protocolVersion: 1,
          deploymentId: 'downgrade-explicit-v1',
          communityName: 'Explicit V1',
          coordinatorUrl: `http://127.0.0.1:${coordPort}`,
          directoryUrl: `http://127.0.0.1:${coordPort}`,
          manifestFingerprint: '00'.repeat(32),
          categories: ['General'],
        }),
      },
      {
        label: 'string-v2',
        body: JSON.stringify({
          protocolVersion: '2',
          deploymentId: d,
          communityName: 'String V2',
          coordinatorUrl: `http://127.0.0.1:${coordPort}`,
          categories: ['General'],
        }),
      },
    ];
    for (const payload of downgradePayloads) {
      writeFileSync(join(pwaDir, 'community.json'), validV2CommunityJson);
      const downgradeProfile = join(work, `chrome-downgrade-${payload.label}`);
      cdp = await openCdpBrowser(chromiumBin, downgradeProfile);
      await cdp.navigate(pwaUrl + '/?v2=1');
      const preDowngrade = await waitForRuntime();
      assert.equal(preDowngrade.posture?.gate, 'ready', payload.label);
      writeFileSync(join(pwaDir, 'community.json'), payload.body);
      await cdp.navigate(pwaUrl + '/');
      const downgraded = await waitForRuntime();
      assert.equal(downgraded.gate, 'halted_compromise', payload.label);
      assert.equal(downgraded.decision, 'halt_downgrade_alarm', payload.label);
      assert.equal(downgraded.badgeText, 'Security Alarm', payload.label);
      assert.equal(downgraded.badgeWarn, true, payload.label);
      assert.equal(downgraded.authHidden, true, payload.label);
      assert.match(downgraded.messageText, /downgrade/i, payload.label);
      // Confirm the alarm persisted even after restoring valid v2 community.json.
      writeFileSync(join(pwaDir, 'community.json'), validV2CommunityJson);
      await cdp.navigate(pwaUrl + '/?v2=1');
      const persistedAfterRestore = await waitForRuntime();
      assert.equal(persistedAfterRestore.gate, 'halted_compromise', payload.label);
      assert.equal(persistedAfterRestore.decision, 'halt_persisted_alarm', payload.label);
      assert.equal(persistedAfterRestore.badgeText, 'Security Alarm', payload.label);
      await cdp.close();
      cdp = null;
    }

    // Probe 6b: Non-JSON (e.g. captive portal) on a v2-bound origin renders v2 Offline (NOT permanent alarm)
    // and recovers cleanly to v2 Verified once valid v2 community.json is served again.
    writeFileSync(join(pwaDir, 'community.json'), validV2CommunityJson);
    const offlineRecoveryProfile = join(work, 'chrome-offline-config-recovery');
    cdp = await openCdpBrowser(chromiumBin, offlineRecoveryProfile);
    await cdp.navigate(pwaUrl + '/?v2=1');
    assert.equal((await waitForRuntime()).posture?.gate, 'ready');
    writeFileSync(join(pwaDir, 'community.json'), '<html>captive portal</html>');
    await cdp.navigate(pwaUrl + '/?v2=1');
    const offlineState = await waitForRuntime();
    assert.equal(offlineState.gate, 'not_synced');
    assert.equal(offlineState.decision, 'v2_config_offline');
    assert.equal(offlineState.badgeText, 'v2 Offline');
    assert.equal(offlineState.badgeWarn, false);
    assert.equal(offlineState.authHidden, true);
    writeFileSync(join(pwaDir, 'community.json'), validV2CommunityJson);
    await cdp.navigate(pwaUrl + '/?v2=1');
    const recoveredConfigState = await waitForRuntime();
    assert.equal(recoveredConfigState.posture?.gate, 'ready');
    assert.equal(recoveredConfigState.badgeText, 'v2 Verified');
    await cdp.close();
    cdp = null;

    // Probe 7: Tampered .wasm on first load renders Security Alarm (not neutral Locked).
    const tamperDir = join(work, 'dist-tamper');
    const tamperBuild = await build({ pwaDir: tamperDir, v2CircuitsDir: join(work, 'no-circuits') });
    writeFileSync(join(tamperDir, 'community.json'), JSON.stringify({
      protocolVersion: 2,
      deploymentId: d,
      communityName: 'Tamper Probe',
      coordinatorUrl: `http://127.0.0.1:${coordPort}`,
      bootstrapUrl: './bootstrap.json',
      genesis: fixture.genesis,
      anchor: {
        origin: fixture.genesis.origin,
        coord_checkpoint_pk: fixture.genesis.coord_checkpoint_pk,
        witnesses: [],
        threshold_k: '0',
        trust_mode: v.WitnessTrustMode.UnwitnessedStatic,
        relation: v.AnchorGenesisRelation.Initial,
      },
      categories: ['General'],
    }));
    writeFileSync(join(tamperDir, 'bootstrap.json'), JSON.stringify({ signed_checkpoint: fixture.signedCheckpoint }));
    const wasmDiskPath = join(tamperDir, tamperBuild.wasmCore.wasmRel);
    const tamperedBytes = Uint8Array.from(readFileSync(wasmDiskPath));
    tamperedBytes[tamperedBytes.length - 1] ^= 0xff;
    writeFileSync(wasmDiskPath, tamperedBytes);
    const { server: tamperServer, url: tamperUrl } = await startPwa({ port: 0, dist: tamperDir });
    try {
      const tamperProfile = join(work, 'chrome-tamper-profile');
      cdp = await openCdpBrowser(chromiumBin, tamperProfile);
      await cdp.navigate(tamperUrl + '/?v2=1');
      const tamperState = await waitForRuntime();
      assert.equal(tamperState.gate, 'halted_integrity');
      assert.equal(tamperState.badgeText, 'Security Alarm');
      assert.equal(tamperState.badgeWarn, true);
      assert.equal(tamperState.authHidden, true);
      assert.match(tamperState.messageText, /SHA-256 mismatch/i);
    } finally {
      tamperServer.closeAllConnections?.();
      await new Promise(resolve => tamperServer.close(resolve));
    }
  } finally {
    if (cdp) await cdp.close();
    pwaServer.closeAllConnections?.();
    await new Promise(resolve => pwaServer.close(resolve));
    mockCoord.server.closeAllConnections?.();
    await new Promise(resolve => mockCoord.server.close(resolve));
    rmSync(work, { recursive: true, force: true, maxRetries: 5 });
  }
});

test('build supports external appDir with @proxeny aliases and rejects incomplete appDirs fail-closed', async () => {
  const work = mkdtempSync(join(tmpdir(), 'proxeny-custom-app-'));
  try {
    await assert.rejects(
      () => build({ pwaDir: join(work, 'out-missing'), appDir: join(work, 'does-not-exist'), v2CircuitsDir: join(work, 'no-circuits') }),
      /App directory does not exist/u,
    );

    const incompleteDir = join(work, 'incomplete-app');
    mkdirSync(incompleteDir, { recursive: true });
    writeFileSync(join(incompleteDir, 'index.html'), '<!doctype html><title>Incomplete</title>');
    writeFileSync(join(incompleteDir, 'style.css'), 'body{}');
    await assert.rejects(
      () => build({ pwaDir: join(work, 'out-incomplete'), appDir: incompleteDir, v2CircuitsDir: join(work, 'no-circuits') }),
      /App directory missing required file: browser\.mjs/u,
    );

    const customAppDir = join(work, 'custom-app');
    mkdirSync(customAppDir, { recursive: true });
    writeFileSync(
      join(customAppDir, 'index.html'),
      '<!doctype html><html><head><title>Custom App</title><meta name="apple-mobile-web-app-title" content="Custom"></head><body><main id="custom-marker"></main></body></html>',
    );
    writeFileSync(join(customAppDir, 'style.css'), '/* custom-shell-marker */\nbody { background: #03050a; }\n');
    writeFileSync(
      join(customAppDir, 'browser.mjs'),
      `import { V2FeatureGate } from '@proxeny/pwa/v2/runtime.mjs';\nexport async function startPwa({ bundledWasmBindings }) {\n  globalThis.__CUSTOM_APP_BOOT__ = { gate: V2FeatureGate.Enabled, hasWasm: Boolean(bundledWasmBindings) };\n}\n`,
    );

    const outDir = join(work, 'out-custom');
    const result = await build({
      pwaDir: outDir,
      appDir: customAppDir,
      v2CircuitsDir: join(work, 'no-circuits'),
    });

    const builtHtml = readFileSync(join(outDir, 'index.html'), 'utf8');
    const builtCss = readFileSync(join(outDir, 'style.css'), 'utf8');
    const builtJs = readFileSync(join(outDir, 'member.js'), 'utf8');
    const builtSw = readFileSync(join(outDir, 'sw.js'), 'utf8');
    assert.match(builtHtml, /id="custom-marker"/u);
    assert.match(builtCss, /custom-shell-marker/u);
    assert.match(builtJs, /__CUSTOM_APP_BOOT__/u);
    assert.equal(result.shellDigests['./index.html'], sha256(readFileSync(join(outDir, 'index.html'))));
    assert.equal(result.shellDigests['./style.css'], sha256(readFileSync(join(outDir, 'style.css'))));
    assert.equal(result.shellDigests['./member.js'], sha256(readFileSync(join(outDir, 'member.js'))));
    assert.match(builtSw, new RegExp(result.shellDigests['./member.js'], 'u'));
  } finally {
    rmSync(work, { recursive: true, force: true, maxRetries: 5 });
  }
});
