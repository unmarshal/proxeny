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
import { renderServiceWorker, validateThemeCss } from '../../scripts/theme.mjs';
import { build } from '../../scripts/build.mjs';
import { startPwa } from '../../pwa/serve.mjs';
import { DEFAULT_ARTIFACT_MANIFEST } from '../../sdk/v2/prover.mjs';
import * as v from '../../sdk/v2/index.mjs';
import { d, genesis as fixtureGenesis } from './fixtures.mjs';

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
    './artifacts/semaphore-16-06df31461d17db86.wasm': {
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
  const zkWasmBytes = Uint8Array.from([1, 2, 3, 4, 5]);
  const zkZkeyBytes = Uint8Array.from([6, 7, 8, 9, 10]);
  const indexDigest = sha256(indexBytes);
  const cssDigest = sha256(cssBytes);
  const zkWasmDigest = sha256(zkWasmBytes);
  const zkZkeyDigest = sha256(zkZkeyBytes);
  const zkWasmRel = './artifacts/join_gate-' + zkWasmDigest.slice(0, 16) + '.wasm';
  const zkZkeyRel = './artifacts/join_gate-' + zkZkeyDigest.slice(0, 16) + '.zkey';

  const swCode = renderServiceWorker(swTemplate, {
    shellName: 'proxeny-shell-cafebabe',
    shellEntries: {
      './': { sha256: indexDigest, contentType: 'text/html; charset=utf-8' },
      './index.html': { sha256: indexDigest, contentType: 'text/html; charset=utf-8' },
      './style.css': { sha256: cssDigest, contentType: 'text/css; charset=utf-8' },
    },
    zkEntries: {
      [zkWasmRel]: { sha256: zkWasmDigest, contentType: 'application/wasm' },
      [zkZkeyRel]: { sha256: zkZkeyDigest, contentType: 'application/octet-stream' },
    },
  });

  const staleZkUrl = 'https://app.example/artifacts/old-deadbeef.wasm';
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
    assert.ok(Object.hasOwn(parsedZkEntries, './artifacts/semaphore-16.wasm'), 'v1 legacy semaphore must be SW-pinned');
    assert.ok(Object.hasOwn(parsedZkEntries, './artifacts/semaphore-16.zkey'), 'v1 legacy zkey must be SW-pinned');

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
    const brandJson = join(customFavicon, 'community.json');
    writeFileSync(brandJson, JSON.stringify({
      deploymentId: 'brand-local',
      communityName: 'Brand Test',
      coordinatorUrl: 'http://127.0.0.1:8787',
      directoryUrl: 'http://127.0.0.1:8790',
      manifestFingerprint: '00'.repeat(32),
      categories: ['General'],
      branding: { favicon: './assets/fav.png' },
    }));
    const brandRes = await build({
      pwaDir: join(work, 'dist-brand'),
      communityJsonPath: brandJson,
      v2CircuitsDir: join(work, 'no-circuits'),
    });
    assert.ok(Object.hasOwn(brandRes.shellEntries, './assets/fav.png'), 'Branding favicon must be SW-pinned');

    // Fail closed if v2 circuit files exist with corrupted bytes (SHA-256 mismatch).
    const badV2Circuits = join(work, 'bad-v2-circuits');
    mkdirSync(badV2Circuits, { recursive: true });
    for (const c of ['join_gate', 'claim_gate', 'ban_chunk_gate']) {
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
      assert.equal(sha256(readFileSync(diskPath)), entry.sha256);
    }

    assert.ok(existsSync(join(pwaDir, 'artifacts', 'semaphore-16.wasm')));
    const pinnedSem = v.contentAddressedArtifactPath(
      'semaphore-16',
      v.ArtifactKind.Wasm,
      DEFAULT_ARTIFACT_MANIFEST['semaphore-16'].wasm,
    );
    assert.ok(existsSync(join(pwaDir, pinnedSem.slice(2))));

    // serve.mjs serves both legacy and content-addressed artifact paths.
    const { server, url } = await startPwa({ port: 0, dist: pwaDir });
    try {
      const wasmRes = await fetch(url + '/' + pinnedSem.slice(2));
      assert.equal(wasmRes.status, 200);
      assert.equal(wasmRes.headers.get('Content-Type'), 'application/wasm');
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

    // Fail closed if semaphore-16 artifacts fail SHA-256 verification.
    const badZkDir = join(work, 'bad-zk');
    mkdirSync(badZkDir, { recursive: true });
    writeFileSync(join(badZkDir, 'semaphore-16.wasm'), Uint8Array.from([0, 1, 2, 3]));
    writeFileSync(join(badZkDir, 'semaphore-16.zkey'), Uint8Array.from([4, 5, 6, 7]));
    const prevZkEnv = process.env.PROXENY_ZK_ARTIFACTS;
    process.env.PROXENY_ZK_ARTIFACTS = badZkDir;
    try {
      await assert.rejects(
        build({ pwaDir: join(work, 'dist-bad-zk'), v2CircuitsDir: join(work, 'unused-circuits') }),
        /Artifact SHA-256 mismatch for semaphore-16/,
      );
    } finally {
      if (prevZkEnv === undefined) delete process.env.PROXENY_ZK_ARTIFACTS;
      else process.env.PROXENY_ZK_ARTIFACTS = prevZkEnv;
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

function findChromiumBinary() {
  const candidates = [
    process.env.PROXENY_CHROMIUM_BIN,
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    'google-chrome',
    'chromium',
    'chromium-browser',
  ].filter(Boolean);
  for (const candidate of candidates) {
    if (candidate.startsWith('/')) {
      if (existsSync(candidate)) return candidate;
      continue;
    }
    const lookup = spawnSync('which', [candidate], { encoding: 'utf8' });
    if (lookup.status === 0 && lookup.stdout.trim()) return lookup.stdout.trim();
  }
  return null;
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
  const chromiumBin = findChromiumBinary();
  if (!chromiumBin) {
    t.skip('Chromium binary not available in sandbox');
    return;
  }
  const indexHtml = readFileSync(join(root, 'pwa/index.html'), 'utf8');
  const cspMatch = /<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"/u.exec(indexHtml);
  assert.ok(cspMatch);
  const work = mkdtempSync(join(tmpdir(), 'proxeny-csp-probe-'));
  const ffEntry = join(root, 'node_modules/ffjavascript/build/browser.esm.js');
  const probeSrc = join(work, 'probe.mjs');
  const probeBundle = join(work, 'probe.bundle.js');
  writeFileSync(probeSrc, `
import { buildBn128 } from ${JSON.stringify(ffEntry)};
Promise.race([
  buildBn128(),
  new Promise((_, reject) => setTimeout(() => reject(new Error('timeout')), 8000)),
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
  const child = spawn(chromiumBin, [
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
  ], { detached: true, stdio: ['ignore', 'pipe', 'pipe'] });
  let stderr = '';
  child.stderr.on('data', chunk => { stderr += chunk; });
  const exited = new Promise(resolve => child.once('exit', resolve));
  try {
    const outcome = await Promise.race([
      donePromise,
      new Promise((_, reject) => setTimeout(() => reject(new Error('CSP probe timed out in Chrome\n' + stderr)), 6_000)),
    ]);
    assert.equal(outcome, 'OK');
  } finally {
    try {
      process.kill(-child.pid, 'SIGKILL');
    } catch {
      // Process group already exited.
    }
    await Promise.race([exited, new Promise(resolve => setTimeout(resolve, 2000))]);
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
    rmSync(work, { recursive: true, force: true, maxRetries: 5 });
  }
});
