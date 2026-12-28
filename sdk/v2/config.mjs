import { bytesToHex } from '@noble/hashes/utils.js';
import { digest } from './crypto.mjs';
import { isValidV2Ed25519PubKey } from './ed25519.mjs';
import { DEFAULT_ARTIFACT_MANIFEST } from './prover.mjs';
import { V2ClientState } from './state.mjs';
import { CheckpointBody, EMPTY_TREE_ROOT } from './tlog.mjs';
import { canonical, deployment } from './types.mjs';
import { wireDecimal, wireFields, wireHex } from './wire.mjs';

export const LinkPolicy = Object.freeze({
  Plain: 'plain',
  Disallow: 'disallow',
});

export const ProtocolVersion = Object.freeze({
  V2: 'v2',
});

export const WitnessTrustMode = Object.freeze({
  Witnessed: 'witnessed',
  UnwitnessedStatic: 'unwitnessed_static',
});

export const ArtifactKind = Object.freeze({
  Wasm: 'wasm',
  Zkey: 'zkey',
});

export const AnchorGenesisRelation = Object.freeze({
  Initial: 'initial',
  Migrated: 'migrated',
});

export const V2OnboardingMode = Object.freeze({
  InviteOnly: 'InviteOnly',
  DirectQrOnly: 'DirectQrOnly',
  InviteAndQr: 'InviteAndQr',
});

export const V2TransportMode = Object.freeze({
  Direct: 'Direct',
  Ohttp: 'Ohttp',
  Tor: 'Tor',
});

export const ProofSystem = Object.freeze({
  Bn254Groth16: 'bn254-groth16',
});

const CIRCUIT_NAMES = ['join_gate', 'claim_gate', 'ban_chunk_gate', 'member_gate'];
const parsedV2Configs = new WeakSet();

export function isParsedV2Config(value) {
  return Boolean(value && typeof value === 'object' && parsedV2Configs.has(value));
}

function deepFreeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const child of Object.values(value)) {
      deepFreeze(child);
    }
  }
  return value;
}

function expectObject(raw, allowedKeys, label) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Invalid ' + label);
  }
  for (const key of Object.keys(raw)) {
    if (!allowedKeys.includes(key)) {
      throw new Error('Unknown ' + label + ' key: ' + key);
    }
  }
  return raw;
}

function cleanText(raw, label, min, max, { allowMultiline = false } = {}) {
  if (typeof raw !== 'string') throw new Error('Invalid ' + label);
  const value = raw.trim();
  if (value.length < min || value.length > max) throw new Error('Invalid ' + label + ' length');
  const badControl = allowMultiline ? /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/u : /[\x00-\x1f\x7f]/u;
  if (badControl.test(value)) throw new Error('Invalid ' + label);
  return value;
}

function canonicalHost(urlObj, { stripWww = true } = {}) {
  let host = urlObj.hostname.toLowerCase().replace(/\.+$/u, '');
  if (host.startsWith('[') && host.endsWith(']')) {
    host = host.slice(1, -1);
  }
  const v4HexMatch = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/iu.exec(host);
  if (v4HexMatch) {
    const hi = parseInt(v4HexMatch[1], 16);
    const lo = parseInt(v4HexMatch[2], 16);
    host = `${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`;
  } else if (host.startsWith('::ffff:')) {
    host = host.slice(7);
  }
  if (stripWww && host.startsWith('www.')) {
    host = host.slice(4);
  }
  if (host === 'localhost' || host === '::1' || host === '0:0:0:0:0:0:0:1' || /^127(?:\.\d{1,3}){3}$/u.test(host)) {
    return '__loopback__';
  }
  return host;
}

function sharesCoordinatorHost(bootstrapUrl, coordinatorUrl, pageOrigin = null) {
  let boot;
  if (bootstrapUrl.startsWith('./')) {
    if (!pageOrigin) return false;
    try {
      boot = new URL(bootstrapUrl, pageOrigin);
    } catch {
      return false;
    }
  } else {
    boot = new URL(bootstrapUrl);
  }
  const coord = new URL(coordinatorUrl);
  const bootHost = canonicalHost(boot);
  const coordHost = canonicalHost(coord);
  if (bootHost !== coordHost) return false;
  if (bootHost !== '__loopback__') return true;
  const bootPort = boot.port || (boot.protocol === 'https:' ? '443' : '80');
  const coordPort = coord.port || (coord.protocol === 'https:' ? '443' : '80');
  return bootPort === coordPort;
}

function parseServiceUrl(raw, label, { allowRelative = false } = {}) {
  if (typeof raw !== 'string' || raw.length === 0 || /[\x00-\x1f\x7f]/u.test(raw)) {
    throw new Error('Invalid ' + label);
  }
  if (allowRelative && raw.startsWith('./')) {
    if (raw !== './bootstrap.json') {
      throw new Error('Unsafe relative ' + label + ': only ./bootstrap.json is permitted');
    }
    return raw;
  }
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error('Invalid ' + label);
  }
  const loopback = canonicalHost(parsed, { stripWww: false }) === '__loopback__';
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && loopback)) {
    throw new Error(label + ' must use https or loopback http');
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error('Invalid ' + label + ' credentials, query, or fragment');
  }
  return parsed.href.replace(/\/+$/u, '');
}

function parseColor(raw, label) {
  if (typeof raw !== 'string' || !/^#[0-9a-f]{6}$/iu.test(raw)) {
    throw new Error('Invalid ' + label);
  }
  return raw;
}

function parseRelativeAsset(raw, extensions, label) {
  if (typeof raw !== 'string') throw new Error('Invalid ' + label);
  if (!/^\.\/(?:[a-z0-9_-]+\/)*[a-z0-9_-][a-z0-9_.-]*$/iu.test(raw) || raw.includes('..')) {
    throw new Error('Unsafe ' + label + ' path');
  }
  const ext = raw.split('.').at(-1).toLowerCase();
  if (!extensions.includes(ext)) throw new Error('Invalid ' + label + ' extension');
  return raw;
}

export function detectProtocolVersion(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Invalid community config');
  }
  if (raw.protocolVersion === 2) {
    return ProtocolVersion.V2;
  }
  throw new Error('Unsupported protocolVersion: ' + raw.protocolVersion);
}

export function contentAddressedArtifactPath(circuit, kind, sha256Hex) {
  if (!CIRCUIT_NAMES.includes(circuit)) {
    throw new Error('Unknown circuit: ' + circuit);
  }
  if (!Object.values(ArtifactKind).includes(kind)) {
    throw new Error('Unknown artifact kind: ' + kind);
  }
  wireHex(sha256Hex, 32);
  return `./artifacts/${circuit}-${sha256Hex.slice(0, 16)}.${kind}`;
}

function parseAnchor(rawAnchor, genesis) {
  expectObject(
    rawAnchor,
    ['origin', 'coord_checkpoint_pk', 'witnesses', 'threshold_k', 'trust_mode', 'relation'],
    'v2 anchor',
  );
  new CheckpointBody(rawAnchor.origin, 0n, EMPTY_TREE_ROOT);
  const coordPkBytes = wireHex(rawAnchor.coord_checkpoint_pk, 32);
  if (!isValidV2Ed25519PubKey(coordPkBytes)) {
    throw new Error('Invalid anchor coordinator checkpoint key');
  }

  const thresholdK = Number(wireDecimal(rawAnchor.threshold_k, 64n));
  if (!Array.isArray(rawAnchor.witnesses) || rawAnchor.witnesses.length > 64 || thresholdK > rawAnchor.witnesses.length) {
    throw new Error('Invalid anchor witness threshold');
  }
  const seenNames = new Set();
  const seenKeys = new Set();
  const witnesses = rawAnchor.witnesses.map(entry => {
    wireFields(entry, 'name', 'pub_key');
    if (typeof entry.name !== 'string' || !entry.name || /[\p{White_Space}\p{Cc}\p{Cs}+]/u.test(entry.name)) {
      throw new Error('Invalid anchor witness name');
    }
    const pubBytes = wireHex(entry.pub_key, 32);
    if (!isValidV2Ed25519PubKey(pubBytes)) {
      throw new Error('Invalid anchor witness public key');
    }
    const pubHex = bytesToHex(pubBytes);
    if (seenNames.has(entry.name) || seenKeys.has(pubHex)) {
      throw new Error('Duplicate anchor witness');
    }
    seenNames.add(entry.name);
    seenKeys.add(pubHex);
    return { name: entry.name, pubKey: pubHex };
  });

  if (!Object.values(WitnessTrustMode).includes(rawAnchor.trust_mode)) {
    throw new Error('Invalid anchor trust_mode');
  }
  if (thresholdK === 0 && rawAnchor.trust_mode !== WitnessTrustMode.UnwitnessedStatic) {
    throw new Error('threshold_k = 0 requires explicit trust_mode = "unwitnessed_static"');
  }
  if (thresholdK >= 1 && rawAnchor.trust_mode !== WitnessTrustMode.Witnessed) {
    throw new Error('Witnessed threshold_k >= 1 requires trust_mode = "witnessed"');
  }

  const relation = rawAnchor.relation ?? AnchorGenesisRelation.Initial;
  if (!Object.values(AnchorGenesisRelation).includes(relation)) {
    throw new Error('Invalid anchor relation');
  }
  const sameCheckpointIdentity = rawAnchor.origin === genesis.origin
    && rawAnchor.coord_checkpoint_pk === genesis.coord_checkpoint_pk;
  if (relation === AnchorGenesisRelation.Initial && !sameCheckpointIdentity) {
    throw new Error('Anchor differs from genesis without explicit relation = "migrated"');
  }
  if (relation === AnchorGenesisRelation.Migrated && sameCheckpointIdentity) {
    throw new Error('Migrated anchor must differ from genesis checkpoint identity');
  }

  return {
    origin: rawAnchor.origin,
    coordCheckpointPk: bytesToHex(coordPkBytes),
    witnesses,
    thresholdK,
    trustMode: rawAnchor.trust_mode,
    relation,
  };
}

function buildPinnedArtifactManifest(rawManifest) {
  if (rawManifest !== undefined) {
    expectObject(rawManifest, CIRCUIT_NAMES, 'artifactManifest');
    for (const name of CIRCUIT_NAMES) {
      const entry = expectObject(rawManifest[name], ['wasm', 'zkey'], `artifactManifest.${name}`);
      wireHex(entry.wasm, 32);
      wireHex(entry.zkey, 32);
      if (entry.wasm !== DEFAULT_ARTIFACT_MANIFEST[name].wasm || entry.zkey !== DEFAULT_ARTIFACT_MANIFEST[name].zkey) {
        throw new Error('Artifact digest differs from pinned bundle manifest');
      }
    }
  }
  return Object.fromEntries(
    CIRCUIT_NAMES.map(name => {
      const entry = DEFAULT_ARTIFACT_MANIFEST[name];
      return [name, {
        wasm: entry.wasm,
        zkey: entry.zkey,
        wasmPath: contentAddressedArtifactPath(name, ArtifactKind.Wasm, entry.wasm),
        zkeyPath: contentAddressedArtifactPath(name, ArtifactKind.Zkey, entry.zkey),
      }];
    }),
  );
}

function parsePreAuthAndPresentation(raw, communityName) {
  if (!Array.isArray(raw.categories) || raw.categories.length === 0) {
    throw new Error('Invalid categories');
  }
  const categories = raw.categories.map(value => cleanText(value, 'category', 1, 160));
  if (new Set(categories).size !== categories.length) {
    throw new Error('Duplicate categories');
  }
  const unlockMethods = raw.unlockMethods === undefined ? ['password'] : raw.unlockMethods;
  if (!Array.isArray(unlockMethods) || !unlockMethods.every(v => ['passkey', 'password'].includes(v))) {
    throw new Error('Invalid unlockMethods');
  }
  if (new Set(unlockMethods).size !== unlockMethods.length) {
    throw new Error('Duplicate unlockMethods');
  }
  const rawOnboardingMode = raw.onboarding_mode ?? raw.onboardingMode ?? V2OnboardingMode.InviteAndQr;
  if (!Object.values(V2OnboardingMode).includes(rawOnboardingMode)) {
    throw new Error('Invalid onboarding_mode');
  }
  const links = raw.links === undefined ? LinkPolicy.Plain : raw.links;
  if (!Object.values(LinkPolicy).includes(links)) {
    throw new Error('Invalid links policy');
  }
  const theme = raw.theme === undefined ? {} : expectObject(raw.theme, ['mode', 'accent', 'accentDark'], 'theme');
  const mode = theme.mode === undefined ? 'auto' : theme.mode;
  if (!['auto', 'dark', 'light'].includes(mode)) throw new Error('Invalid theme mode');
  const branding = raw.branding === undefined ? {} : expectObject(raw.branding, ['favicon', 'image', 'imageAlt'], 'branding');
  const features = raw.features === undefined ? {} : expectObject(raw.features, ['jobs'], 'features');
  const jobs = features.jobs === undefined ? false : features.jobs;
  if (typeof jobs !== 'boolean') throw new Error('Invalid features.jobs');

  const copyFields = {};
  for (const field of ['front_door_copy', 'invite_only_note', 'member_guide', 'motd']) {
    if (raw[field] !== undefined) {
      copyFields[field] = cleanText(raw[field], field, 0, 4096, { allowMultiline: true });
    }
  }

  return {
    categories,
    unlockMethods: [...unlockMethods],
    onboardingMode: rawOnboardingMode,
    onboarding_mode: rawOnboardingMode,
    links,
    ...copyFields,
    ...(raw.tagline === undefined ? {} : { tagline: cleanText(raw.tagline, 'tagline', 1, 160) }),
    theme: {
      mode,
      accent: parseColor(theme.accent === undefined ? '#235a97' : theme.accent, 'theme accent'),
      accentDark: parseColor(theme.accentDark === undefined ? '#6ea8e5' : theme.accentDark, 'theme accentDark'),
    },
    branding: {
      ...(branding.favicon === undefined ? {} : { favicon: parseRelativeAsset(branding.favicon, ['svg', 'png', 'ico', 'webp'], 'favicon') }),
      ...(branding.image === undefined ? {} : { image: parseRelativeAsset(branding.image, ['svg', 'png', 'jpg', 'jpeg', 'webp'], 'image') }),
      imageAlt: branding.imageAlt === undefined ? communityName : cleanText(branding.imageAlt, 'imageAlt', 0, 120),
    },
    features: { jobs },
  };
}

export function parseV2CommunityConfig(raw, { pageOrigin = null } = {}) {
  expectObject(raw, [
    'protocolVersion', 'deploymentId', 'communityName', 'coordinatorUrl', 'bootstrapUrl',
    'genesis', 'anchor', 'artifactManifest', 'verifying_key_digests', 'transport',
    'onboarding_mode', 'onboardingMode', 'front_door_copy', 'invite_only_note', 'member_guide', 'motd',
    'categories', 'unlockMethods', 'links', 'tagline', 'theme', 'branding', 'features',
  ], 'v2 community config');

  if (raw.protocolVersion !== 2) {
    throw new Error('Expected protocolVersion === 2');
  }
  const deploymentId = deployment(raw.deploymentId);
  const communityName = cleanText(raw.communityName, 'communityName', 1, 160);
  const coordinatorUrl = parseServiceUrl(raw.coordinatorUrl, 'coordinatorUrl');
  const bootstrapUrl = raw.bootstrapUrl === undefined
    ? './bootstrap.json'
    : parseServiceUrl(raw.bootstrapUrl, 'bootstrapUrl', { allowRelative: true });
  if (sharesCoordinatorHost(bootstrapUrl, coordinatorUrl, pageOrigin)) {
    throw new Error('bootstrapUrl must not share origin with coordinatorUrl');
  }

  if (!Object.values(ProofSystem).includes(raw.genesis?.proof_system)) {
    throw new Error('Unsupported proof_system: ' + raw.genesis?.proof_system);
  }
  // Reuse core state validation for full genesis cryptographic invariants.
  const state = V2ClientState.fromGenesis(raw.genesis);
  if (raw.genesis.deployment_id !== deploymentId) {
    throw new Error('genesis.deployment_id differs from deploymentId');
  }
  const genesisHash = digest(canonical(raw.genesis));

  let verifyingKeyDigests = state.verifyingKeyDigests;
  if (raw.verifying_key_digests !== undefined) {
    if (!Array.isArray(raw.verifying_key_digests) || raw.verifying_key_digests.length !== 4) {
      throw new Error('Expected four verifying_key_digests');
    }
    for (const hexPin of raw.verifying_key_digests) wireHex(hexPin, 32);
    if (verifyingKeyDigests && JSON.stringify(raw.verifying_key_digests) !== JSON.stringify(verifyingKeyDigests)) {
      throw new Error('verifying_key_digests differs from genesis pin');
    }
    verifyingKeyDigests = [...raw.verifying_key_digests];
  }

  const transport = raw.transport ?? raw.genesis.transport_mode;
  if (!Object.values(V2TransportMode).includes(transport)) {
    throw new Error('Invalid transport mode');
  }

  const anchor = parseAnchor(raw.anchor, raw.genesis);
  const artifactManifest = buildPinnedArtifactManifest(raw.artifactManifest);
  const presentation = parsePreAuthAndPresentation(raw, communityName);

  const parsed = {
    protocolVersion: 2,
    deploymentId,
    genesisHash,
    proofSystem: raw.genesis.proof_system,
    communityName,
    coordinatorUrl,
    bootstrapUrl,
    transport,
    ...(verifyingKeyDigests ? { verifyingKeyDigests } : {}),
    genesis: structuredClone(raw.genesis),
    anchor,
    artifactManifest,
    ...presentation,
  };
  deepFreeze(parsed);
  parsedV2Configs.add(parsed);
  return parsed;
}

export function toClientTrustAnchor(parsedV2Config) {
  if (!isParsedV2Config(parsedV2Config)) {
    throw new Error('Expected parsed v2 config');
  }
  const { anchor } = parsedV2Config;
  return {
    origin: anchor.origin,
    coordPk: wireHex(anchor.coordCheckpointPk, 32),
    thresholdK: anchor.thresholdK,
    witnesses: anchor.witnesses.map(w => ({ name: w.name, pubKey: wireHex(w.pubKey, 32) })),
  };
}
