const SHA256_HEX_RE = /^[0-9a-f]{64}$/u;

const HOST_NIX_SYSTEM_BY_KEY = Object.freeze({
  'darwin:arm64': 'aarch64-darwin',
  'linux:x64': 'x86_64-linux',
  'linux:arm64': 'aarch64-linux',
});

/**
 * Pure helper mapping Node's `(platform, arch)` pair to the canonical Nix host system tuple.
 * Fails closed on unsupported hosts rather than falling back to a default pin.
 */
export function resolveHostNixSystem({ platform, arch }) {
  const key = `${String(platform ?? '')}:${String(arch ?? '')}`;
  if (!Object.hasOwn(HOST_NIX_SYSTEM_BY_KEY, key)) {
    throw new Error(`Unsupported host platform for pinned WASM core: ${key}`);
  }
  return HOST_NIX_SYSTEM_BY_KEY[key];
}

/**
 * Pure parser for `nix/wasm-core.sha256` (JSON map of Nix host system -> 64-hex SHA-256).
 * Fails closed on invalid JSON, missing host entries, prototype keys, or non-64-hex values.
 */
export function parsePinnedWasmSha256(rawText, { hostSystem }) {
  if (typeof rawText !== 'string' || rawText.trim().length === 0) {
    throw new Error('Pinned WASM SHA-256 manifest must be a non-empty JSON string');
  }
  if (typeof hostSystem !== 'string' || hostSystem.length === 0) {
    throw new Error('hostSystem must be a non-empty Nix system string');
  }
  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    throw new Error(`Invalid JSON in pinned WASM SHA-256 manifest: ${err.message}`);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Pinned WASM SHA-256 manifest must be a JSON object mapping host system to SHA-256');
  }
  if (!Object.hasOwn(parsed, hostSystem)) {
    throw new Error(`No pinned WASM SHA-256 for host system '${hostSystem}'`);
  }
  const value = parsed[hostSystem];
  if (typeof value !== 'string' || !SHA256_HEX_RE.test(value)) {
    throw new Error(`Invalid pinned WASM SHA-256 for host system '${hostSystem}': ${String(value)}`);
  }
  return value;
}
