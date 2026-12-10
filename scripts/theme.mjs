// Pure theme contract validation and service-worker template rendering.
// Zero filesystem, clock, or network access.

export const THEME_ASSET_TYPES = new Map([
  ['.css', 'text/css; charset=utf-8'],
  ['.woff2', 'font/woff2'],
  ['.woff', 'font/woff'],
  ['.ttf', 'font/ttf'],
  ['.otf', 'font/otf'],
  ['.svg', 'image/svg+xml'],
  ['.png', 'image/png'],
  ['.jpg', 'image/jpeg'],
  ['.jpeg', 'image/jpeg'],
  ['.webp', 'image/webp'],
  ['.ico', 'image/x-icon'],
  ['.txt', 'text/plain; charset=utf-8'],
]);

export function validateThemeAssetPath(relativePath) {
  if (typeof relativePath !== 'string' || relativePath.length === 0) {
    throw new Error('Theme asset path must be a non-empty string');
  }
  if (/[\x00-\x1f\x7f]/u.test(relativePath) || relativePath.includes('\\')) {
    throw new Error('Invalid theme asset path: ' + relativePath);
  }
  if (relativePath.startsWith('/') || relativePath.endsWith('/')) {
    throw new Error('Theme asset path must be relative: ' + relativePath);
  }
  const segments = relativePath.split('/');
  for (const segment of segments) {
    if (!segment || segment === '.' || segment === '..') {
      throw new Error('Unsafe theme asset path segment: ' + relativePath);
    }
  }
  const base = segments.at(-1);
  const dot = base.lastIndexOf('.');
  if (dot <= 0) {
    throw new Error('Theme asset must have an allowed file extension: ' + relativePath);
  }
  const ext = base.slice(dot).toLowerCase();
  const mimeType = THEME_ASSET_TYPES.get(ext);
  if (!mimeType) {
    throw new Error('Disallowed theme asset extension ' + ext + ' in ' + relativePath);
  }
  return { path: segments.join('/'), mimeType };
}

export function validateThemeCss(cssText) {
  if (typeof cssText !== 'string') {
    throw new Error('Theme CSS must be a string');
  }
  // Lex comments vs single/double quoted strings so comments inside strings cannot bypass checks.
  let state = 'normal';
  let uncommented = '';
  let quoteBuf = '';
  const quotedStrings = [];

  for (let i = 0; i < cssText.length; i++) {
    const ch = cssText[i];
    const next = cssText[i + 1];

    if (state === 'comment') {
      if (ch === '*' && next === '/') {
        state = 'normal';
        uncommented += ' ';
        i += 1;
      }
      continue;
    }

    if (ch === '\\') {
      throw new Error('Theme CSS cannot contain escape sequences');
    }

    if (state === 'normal') {
      if (ch === '/' && next === '*') {
        state = 'comment';
        i += 1;
        continue;
      }
      uncommented += ch;
      if (ch === '\'' || ch === '"') {
        state = ch;
        quoteBuf = '';
      }
      continue;
    }

    uncommented += ch;
    if (ch === state) {
      quotedStrings.push(quoteBuf);
      state = 'normal';
    } else {
      quoteBuf += ch;
    }
  }
  if (state !== 'normal') {
    throw new Error('Theme CSS contains unclosed comment or string');
  }

  if (/@import\b/iu.test(uncommented)) {
    throw new Error('Theme CSS cannot use @import');
  }
  for (const str of quotedStrings) {
    const target = str.trim();
    if (/^(?:https?:)?\/\//iu.test(target)) {
      throw new Error('Theme CSS cannot reference external URLs: ' + target);
    }
    if (/^javascript:/iu.test(target)) {
      throw new Error('Theme CSS cannot reference javascript: URLs');
    }
  }
  const funcStartPattern = /(?:url|src|-webkit-image-set|image-set)\(/giu;
  for (const match of uncommented.matchAll(funcStartPattern)) {
    const start = match.index + match[0].length;
    let depth = 1;
    let end = start;
    while (end < uncommented.length && depth > 0) {
      if (uncommented[end] === '(') depth += 1;
      else if (uncommented[end] === ')') depth -= 1;
      if (depth > 0) end += 1;
    }
    const argsText = uncommented.slice(start, end);
    for (const token of argsText.split(/[\s,()]+/u)) {
      const target = token.trim();
      if (!target) continue;
      if (/^(?:https?:)?\/\//iu.test(target)) {
        throw new Error('Theme CSS cannot reference external URLs: ' + target);
      }
      if (/^javascript:/iu.test(target)) {
        throw new Error('Theme CSS cannot reference javascript: URLs');
      }
    }
  }
}

const SHA256_RE = /^[0-9a-f]{64}$/u;
const FORBIDDEN_SHELL_PATHS = new Set(['./community.json', './bootstrap.json', './sw.js']);

function validateContentType(raw, assetPath) {
  if (typeof raw !== 'string' || raw.trim().length === 0 || /[\x00-\x1f\x7f]/u.test(raw)) {
    throw new Error('Invalid Content-Type for ' + assetPath);
  }
  return raw.trim();
}

function normalizeEntryMap(rawMap, label, validatePath) {
  const rawEntries = rawMap instanceof Map ? [...rawMap.entries()] : Object.entries(rawMap ?? {});
  if (rawEntries.length === 0) {
    throw new Error(label + ' must contain at least one verified entry');
  }
  const out = {};
  const seen = new Set();
  const sorted = [];
  for (const [assetPath, entry] of rawEntries) {
    if (typeof assetPath !== 'string' || !entry || typeof entry !== 'object' || Array.isArray(entry)) {
      throw new Error('Invalid ' + label + ' entry');
    }
    validatePath(assetPath);
    if (!SHA256_RE.test(entry.sha256)) {
      throw new Error('Invalid SHA-256 digest for ' + assetPath);
    }
    const contentType = validateContentType(entry.contentType, assetPath);
    if (assetPath.endsWith('.wasm') && contentType !== 'application/wasm') {
      throw new Error('Pinned WASM asset must use application/wasm Content-Type: ' + assetPath);
    }
    if (seen.has(assetPath)) {
      throw new Error('Duplicate entry for ' + assetPath);
    }
    seen.add(assetPath);
    sorted.push([assetPath, { sha256: entry.sha256, contentType }]);
  }
  sorted.sort((a, b) => a[0].localeCompare(b[0]));
  for (const [assetPath, val] of sorted) {
    out[assetPath] = val;
  }
  return JSON.stringify(out, null, 2);
}

function validateShellPath(assetPath) {
  if (assetPath === './') return;
  if (/[\x00-\x1f\x7f'\\"]/u.test(assetPath) || !assetPath.startsWith('./') || assetPath.includes('..')) {
    throw new Error('Unsafe shell asset path: ' + assetPath);
  }
  if (FORBIDDEN_SHELL_PATHS.has(assetPath)) {
    throw new Error('Dynamic/bootstrap file must never be pinned in SW shell cache: ' + assetPath);
  }
}

function validateZkPath(assetPath) {
  if (/[\x00-\x1f\x7f'\\"]/u.test(assetPath) || assetPath.includes('..')) {
    throw new Error('Unsafe ZK artifact path: ' + assetPath);
  }
  if (!/^\.\/artifacts\/[a-z0-9_.-]+\.(?:wasm|zkey)$/u.test(assetPath)) {
    throw new Error('Invalid ZK artifact path: ' + assetPath);
  }
}

export function renderServiceWorker(templateSource, { shellName, extraShellAssets = [], shellEntries, zkEntries } = {}) {
  if (typeof templateSource !== 'string') {
    throw new Error('Service worker template must be a string');
  }
  if (typeof shellName !== 'string' || !/^proxeny-shell-[0-9a-z-]+$/u.test(shellName)) {
    throw new Error('Invalid service worker shell cache name: ' + shellName);
  }
  const shellPattern = /^const SHELL = '[^']*';/mu;
  if (!shellPattern.test(templateSource)) {
    throw new Error('Service worker template is missing const SHELL declaration');
  }
  let rendered = templateSource.replace(shellPattern, `const SHELL = '${shellName}';`);

  // Legacy minimal templates with THEME_ASSETS only (no SHELL_ENTRIES/ZK_ENTRIES markers).
  const legacyMarker = '/* THEME_ASSETS */';
  if (rendered.includes(legacyMarker) && shellEntries === undefined && zkEntries === undefined) {
    const normalizedAssets = [...new Set(extraShellAssets)]
      .map(asset => {
        if (typeof asset !== 'string' || !asset.startsWith('./theme/')) {
          throw new Error('Theme shell asset must sit under ./theme/: ' + asset);
        }
        validateThemeAssetPath(asset.slice('./theme/'.length));
        return asset;
      })
      .sort();
    return rendered.replace(legacyMarker, normalizedAssets.map(asset => `  '${asset}',`).join('\n'));
  }

  const shellMarker = '/* SHELL_ENTRIES */';
  const zkMarker = '/* ZK_ENTRIES */';
  if (!rendered.includes(shellMarker)) {
    throw new Error('Service worker template is missing SHELL_ENTRIES marker');
  }
  if (!rendered.includes(zkMarker)) {
    throw new Error('Service worker template is missing ZK_ENTRIES marker');
  }
  if (!shellEntries || typeof shellEntries !== 'object') {
    throw new Error('Service worker template requires shellEntries');
  }
  if (!zkEntries || typeof zkEntries !== 'object') {
    throw new Error('Service worker template requires zkEntries');
  }
  rendered = rendered
    .replace(shellMarker, normalizeEntryMap(shellEntries, 'shellEntries', validateShellPath))
    .replace(zkMarker, normalizeEntryMap(zkEntries, 'zkEntries', validateZkPath));
  return rendered;
}
