// Hash-pinned shell (including proxeny-core-wasm) and ZK artifact delivery.
// Every in-scope navigation serves the verified pinned shell, headers are rebuilt from
// a fixed Content-Type allowlist, and unpinned ./artifacts/ URLs fail closed (503).
// Dynamic config (community.json, bootstrap.json) and API routes stay strictly network-only.
const SHELL = 'proxeny-shell-v9';
const ZK_CACHE = 'proxeny-zk-v1';
const KEEP_CACHES = new Set([SHELL, ZK_CACHE]);

const RAW_SHELL_ENTRIES = /* SHELL_ENTRIES */;
const RAW_ZK_ENTRIES = /* ZK_ENTRIES */;

const scopeUrl = new URL(self.registration.scope);
const rootShellUrl = new URL('./', scopeUrl).href;
const communityJsonUrl = new URL('./community.json', scopeUrl).href;
const bootstrapJsonUrl = new URL('./bootstrap.json', scopeUrl).href;

function assertPinnedShellEntry(path, entry) {
  if (path.endsWith('.wasm') && entry.contentType !== 'application/wasm') {
    throw new Error('Pinned WASM asset must use application/wasm Content-Type');
  }
  return entry;
}

const shellEntries = new Map(
  Object.entries(RAW_SHELL_ENTRIES).map(([path, entry]) => [
    new URL(path, scopeUrl).href,
    assertPinnedShellEntry(path, entry),
  ]),
);

const zkEntries = new Map(
  Object.entries(RAW_ZK_ENTRIES).map(([path, entry]) => [new URL(path, scopeUrl).href, entry]),
);

async function sha256Hex(buffer) {
  const hash = await crypto.subtle.digest('SHA-256', buffer);
  const bytes = new Uint8Array(hash);
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

function pinnedResponse(buffer, contentType) {
  return new Response(buffer, {
    status: 200,
    statusText: 'OK',
    headers: {
      'Content-Type': contentType,
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
    },
  });
}

async function verifyResponse(response, expectedSha256, contentType) {
  if (!response || !response.ok || response.status !== 200 || response.redirected || response.type === 'opaque') {
    throw new Error('Invalid or untrusted HTTP response for pinned asset');
  }
  const buffer = await response.arrayBuffer();
  const actual = await sha256Hex(buffer);
  if (actual !== expectedSha256) {
    throw new Error('SHA-256 mismatch for pinned asset');
  }
  return pinnedResponse(buffer, contentType);
}

function failClosedResponse() {
  return new Response('Integrity verification failed', {
    status: 503,
    headers: { 'Content-Type': 'text/plain; charset=utf-8' },
  });
}

async function serveVerifiedCacheFirst(cacheName, cacheKeyUrl, entry, fetchOptions) {
  try {
    const cache = await caches.open(cacheName);
    const cached = await cache.match(cacheKeyUrl);
    if (cached) {
      const buffer = await cached.clone().arrayBuffer();
      if (await sha256Hex(buffer) === entry.sha256) {
        return pinnedResponse(buffer, entry.contentType);
      }
      await cache.delete(cacheKeyUrl);
    }
    const response = await fetch(cacheKeyUrl, fetchOptions);
    const verified = await verifyResponse(response, entry.sha256, entry.contentType);
    await cache.put(cacheKeyUrl, verified.clone());
    return verified;
  } catch {
    return failClosedResponse();
  }
}

self.addEventListener('install', event => {
  event.waitUntil((async () => {
    const cache = await caches.open(SHELL);
    await Promise.all([...shellEntries.entries()].map(async ([url, entry]) => {
      const response = await fetch(url, { cache: 'no-cache' });
      const verified = await verifyResponse(response, entry.sha256, entry.contentType);
      await cache.put(url, verified);
    }));
    await self.skipWaiting();
  })());
});

self.addEventListener('activate', event => {
  event.waitUntil((async () => {
    const cacheNames = await caches.keys();
    await Promise.all(
      cacheNames.filter(name => !KEEP_CACHES.has(name)).map(name => caches.delete(name)),
    );
    const zkCache = await caches.open(ZK_CACHE);
    const entries = await zkCache.keys();
    await Promise.all(
      entries.filter(req => !zkEntries.has(req.url)).map(req => zkCache.delete(req)),
    );
    await self.clients.claim();
  })());
});

self.addEventListener('fetch', event => {
  const request = event.request;
  const reqUrl = new URL(request.url);
  if (reqUrl.origin !== scopeUrl.origin || !reqUrl.pathname.startsWith(scopeUrl.pathname)) {
    return;
  }

  // Handle in-scope navigations BEFORE method checks so POST navigations cannot
  // bypass the pinned shell and nested paths cannot resolve unpinned relative assets.
  if (request.mode === 'navigate') {
    if (request.method !== 'GET') {
      event.respondWith(
        new Response('Method Not Allowed', {
          status: 405,
          headers: { 'Content-Type': 'text/plain; charset=utf-8' },
        }),
      );
      return;
    }
    const relativePath = reqUrl.pathname.slice(scopeUrl.pathname.length);
    if (relativePath.includes('/')) {
      event.respondWith(Response.redirect(rootShellUrl, 302));
      return;
    }
    const rootEntry = shellEntries.get(rootShellUrl);
    if (!rootEntry) {
      event.respondWith(failClosedResponse());
      return;
    }
    event.respondWith(
      serveVerifiedCacheFirst(SHELL, rootShellUrl, rootEntry, { cache: 'no-cache' }),
    );
    return;
  }

  if (request.method !== 'GET') {
    event.respondWith(failClosedResponse());
    return;
  }

  const cleanUrl = new URL(reqUrl.href);
  cleanUrl.hash = '';
  const pathOnlyHref = cleanUrl.origin + cleanUrl.pathname;
  const hasRangeHeader = Boolean(request.headers?.get?.('range'));

  if (pathOnlyHref === communityJsonUrl || pathOnlyHref === bootstrapJsonUrl) {
    if (cleanUrl.search || hasRangeHeader) {
      event.respondWith(failClosedResponse());
    }
    return;
  }

  if (zkEntries.has(pathOnlyHref)) {
    if (cleanUrl.search || hasRangeHeader) {
      event.respondWith(failClosedResponse());
      return;
    }
    event.respondWith(serveVerifiedCacheFirst(ZK_CACHE, pathOnlyHref, zkEntries.get(pathOnlyHref)));
    return;
  }

  if (shellEntries.has(pathOnlyHref)) {
    if (cleanUrl.search || hasRangeHeader) {
      event.respondWith(failClosedResponse());
      return;
    }
    event.respondWith(
      serveVerifiedCacheFirst(SHELL, pathOnlyHref, shellEntries.get(pathOnlyHref), { cache: 'no-cache' }),
    );
    return;
  }

  // Deny by default for every unpinned in-scope resource (e.g. ./ARTIFACTS/*, ./%61rtifacts/*, /deep/member.js).
  event.respondWith(failClosedResponse());
});
