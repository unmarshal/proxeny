import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { join, posix } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseV2CommunityConfig } from '../sdk/v2/config.mjs';
import { validateThemeAssetPath } from '../scripts/theme.mjs';

const staticTypes = new Map([
  ['index.html', 'text/html; charset=utf-8'],
  ['style.css', 'text/css; charset=utf-8'],
  ['member.js', 'text/javascript; charset=utf-8'],
  ['community.json', 'application/json; charset=utf-8'],
  ['sw.js', 'text/javascript; charset=utf-8'],
  ['manifest.webmanifest', 'application/manifest+json'],
  ['icon-192.png', 'image/png'],
  ['icon-512.png', 'image/png'],
]);

function registerCoreWasmTypes(types, distDir) {
  for (const entry of readdirSync(distDir, { withFileTypes: true })) {
    if (!entry.isFile()) continue;
    if (!/^proxeny-core-wasm-[0-9a-f]{16}\.wasm$/u.test(entry.name)) continue;
    types.set(entry.name, 'application/wasm');
  }
}

function registerArtifactTypes(types, artifactDir) {
  if (!existsSync(artifactDir)) return;
  for (const entry of readdirSync(artifactDir, { withFileTypes: true })) {
    if (!entry.isFile()) continue;
    if (!/^[a-z0-9_-]+-[0-9a-f]{16}\.(?:wasm|zkey)$/u.test(entry.name)) continue;
    types.set(
      'artifacts/' + entry.name,
      entry.name.endsWith('.wasm') ? 'application/wasm' : 'application/octet-stream',
    );
  }
}

function registerThemeTypes(types, themeDir, relativeDir = '') {
  if (!existsSync(themeDir)) return;
  for (const entry of readdirSync(themeDir, { withFileTypes: true })) {
    const relativePath = relativeDir ? posix.join(relativeDir, entry.name) : entry.name;
    const fullPath = join(themeDir, entry.name);
    if (entry.isDirectory()) {
      registerThemeTypes(types, fullPath, relativePath);
    } else if (entry.isFile()) {
      const { path, mimeType } = validateThemeAssetPath(relativePath);
      types.set('theme/' + path, mimeType);
    }
  }
}

export async function startPwa({
  port = Number(process.env.PORT ?? 5173),
  dist = process.env.PWA_DIST ?? fileURLToPath(new URL('./dist/', import.meta.url)),
} = {}) {
  if (!existsSync(join(dist, 'index.html'))) {
    throw new Error('Build the PWA with node scripts/build.mjs');
  }
  const types = new Map(staticTypes);
  registerCoreWasmTypes(types, dist);
  registerArtifactTypes(types, join(dist, 'artifacts'));
  registerThemeTypes(types, join(dist, 'theme'));
  if (existsSync(join(dist, 'bootstrap.json'))) {
    types.set('bootstrap.json', 'application/json; charset=utf-8');
  }
  const { branding } = parseV2CommunityConfig(JSON.parse(readFileSync(join(dist, 'community.json'), 'utf8')));
  const imageTypes = {
    svg: 'image/svg+xml',
    png: 'image/png',
    ico: 'image/x-icon',
    webp: 'image/webp',
    jpg: 'image/jpeg',
    jpeg: 'image/jpeg',
  };
  for (const path of [branding.favicon, branding.image].filter(Boolean)) {
    types.set(path.slice(2), imageTypes[path.split('.').at(-1).toLowerCase()]);
  }

  const server = createServer((req, res) => {
    const path = new URL(req.url, 'http://127.0.0.1').pathname;
    if (req.method !== 'GET') {
      res.writeHead(405, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Method is not allowed');
      return;
    }
    const file = path === '/' ? 'index.html' : path.slice(1);
    if (!types.has(file)) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Static file not found');
      return;
    }
    const data = readFileSync(join(dist, file));
    res.writeHead(200, { 'Content-Type': types.get(file), 'Content-Length': data.length });
    res.end(data);
  });

  await new Promise(resolve => server.listen(port, '127.0.0.1', resolve));
  const url = `http://127.0.0.1:${server.address().port}`;
  return { server, url };
}

if (import.meta.main) {
  const { url } = await startPwa();
  console.log(`Member PWA listening at ${url}`);
}
