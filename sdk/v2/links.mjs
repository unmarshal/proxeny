import { IANA_TLDS } from './tlds.mjs';

export const LinkPolicy = Object.freeze({
  Plain: 'plain',
  Disallow: 'disallow',
});

export const LinkSurface = Object.freeze({
  Board: 'board',
  Message: 'message',
});

export const LinkFlag = Object.freeze({
  TrackingParams: 'tracking_params',
  IdentityLeakingHost: 'identity_leaking_host',
  UrlShortener: 'url_shortener',
});

export const ComposerLinkStatus = Object.freeze({
  Clear: 'clear',
  Warn: 'warn',
  Blocked: 'blocked',
});

const GLOBAL_TRACKING_PARAMS = new Set([
  'fbclid',
  'gclid',
  'gbraid',
  'wbraid',
  'dclid',
  'msclkid',
  'twclid',
  'yclid',
  'mc_cid',
  'mc_eid',
  'igshid',
  'igsh',
  '_hsenc',
  '_hsmi',
  'mkt_tok',
  'vero_id',
  'oly_enc_id',
  'oly_anon_id',
  'rb_clickid',
  's_cid',
  'spm',
  'ref_src',
  'ref_url',
]);

const HOST_TRACKING_PARAMS = Object.freeze([
  ['youtube.com', new Set(['si', 'pp', 'feature'])],
  ['youtu.be', new Set(['si', 'pp', 'feature'])],
  ['x.com', new Set(['s', 't'])],
  ['twitter.com', new Set(['s', 't'])],
  ['instagram.com', new Set(['igsh', 'igshid'])],
  ['tiktok.com', new Set([
    'is_from_webapp',
    'sender_device',
    'sender_web_id',
    '_r',
    '_t',
    'u_code',
    'sec_uid',
    'user_id',
    'share_author_id',
    'share_link_id',
  ])],
  ['substack.com', new Set(['r', 'triedredirect'])],
  ['open.spotify.com', new Set(['si'])],
  ['linkedin.com', new Set(['lipi', 'licu', 'trk', 'trkinfo', 'rcm'])],
  ['reddit.com', new Set(['share_id', 'rdt'])],
  ['docs.google.com', new Set(['usp'])],
  ['drive.google.com', new Set(['usp'])],
  ['nytimes.com', new Set(['smid'])],
]);

const IDENTITY_LEAKING_HOSTS = Object.freeze([
  'docs.google.com',
  'drive.google.com',
  'sheets.google.com',
  'slides.google.com',
  'forms.google.com',
  'calendar.google.com',
  'linkedin.com',
  'instagram.com',
  'tiktok.com',
  'notion.so',
  'notion.site',
  'figma.com',
  'dropbox.com',
  'icloud.com',
  'onedrive.live.com',
  '1drv.ms',
]);

const URL_SHORTENER_HOSTS = Object.freeze([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'lnkd.in',
  'rb.gy',
  'shorturl.at',
  'ow.ly',
  'is.gd',
  'v.gd',
  'buff.ly',
  'rebrand.ly',
  'cutt.ly',
  'tiny.cc',
  'goo.gl',
]);

const AMBIGUOUS_BARE_TLDS = new Set([
  'md', 'py', 'rs', 'sh', 'pl', 'ml', 'so', 'zip', 'mov', 'cc', 'as', 'id',
  're', 'st', 'la', 'th', 'fm', 'am', 'in', 'is', 'it', 'me', 'at', 'by',
  'do', 'my', 'no', 'to', 'us', 'be',
]);

const URL_CANDIDATE_RE = /([a-z][a-z0-9+.-]*:\/\/[^\s<>"{}|\\^`[\]]+)|((?:^|[\s(\[<])(www\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+(?::\d{1,5})?(?:[/?#][^\s<>"{}|\\^`[\]]*)?))|((?:^|[\s(\[<])((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}(?::\d{1,5})?(?:[/?#][^\s<>"{}|\\^`[\]]*)?))/giu;

const SIMPLE_TRAILING_PUNCTUATION = new Set(['.', ',', ';', ':', '!', '?', "'", '"']);

function hostMatches(host, domain) {
  return host === domain || host.endsWith('.' + domain);
}

function countChar(text, target) {
  let count = 0;
  for (let i = 0; i < text.length; i += 1) {
    if (text[i] === target) count += 1;
  }
  return count;
}

function trimTrailingPunctuation(raw) {
  let end = raw.length;
  while (end > 0) {
    const ch = raw[end - 1];
    if (SIMPLE_TRAILING_PUNCTUATION.has(ch)) {
      end -= 1;
      continue;
    }
    if (ch === ')' && countChar(raw.slice(0, end), ')') > countChar(raw.slice(0, end), '(')) {
      end -= 1;
      continue;
    }
    if (ch === ']' && countChar(raw.slice(0, end), ']') > countChar(raw.slice(0, end), '[')) {
      end -= 1;
      continue;
    }
    break;
  }
  return raw.slice(0, end);
}

function isTrackingParam(host, paramName) {
  const lower = paramName.toLowerCase();
  if (lower.startsWith('utm_') || GLOBAL_TRACKING_PARAMS.has(lower)) return true;
  for (const [domain, params] of HOST_TRACKING_PARAMS) {
    if (hostMatches(host, domain) && params.has(lower)) return true;
  }
  return false;
}

function formatCleanedRaw(raw, hasScheme, url, trackingParams) {
  if (trackingParams.length === 0) return raw;
  const cleaned = new URL(url.toString());
  for (const key of new Set(trackingParams)) {
    cleaned.searchParams.delete(key);
  }
  const beforeQuery = raw.split(/[?#]/u, 1)[0];
  const bareOriginInput = /^(?:https?:\/\/)?[^/]+$/u.test(beforeQuery);
  let formatted = cleaned.toString();
  if (bareOriginInput && cleaned.pathname === '/') {
    formatted = `${cleaned.origin}${cleaned.search}${cleaned.hash}`;
  }
  if (!hasScheme && formatted.startsWith('https://')) {
    formatted = formatted.slice('https://'.length);
  }
  return formatted;
}

function classifyHostFlags(host, trackingParams) {
  const flags = [];
  if (trackingParams.length > 0) flags.push(LinkFlag.TrackingParams);
  if (IDENTITY_LEAKING_HOSTS.some(domain => hostMatches(host, domain))) {
    flags.push(LinkFlag.IdentityLeakingHost);
  }
  if (URL_SHORTENER_HOSTS.some(domain => hostMatches(host, domain))) {
    flags.push(LinkFlag.UrlShortener);
  }
  return flags;
}

function isKnownSpecialHost(host) {
  return IDENTITY_LEAKING_HOSTS.some(domain => hostMatches(host, domain))
    || URL_SHORTENER_HOSTS.some(domain => hostMatches(host, domain));
}

function isPlausibleBareDomain(raw) {
  const hostPart = raw.split(/[:/?#]/u, 1)[0];
  const labels = hostPart.split('.');
  if (labels.length < 2) return false;
  const rawTld = labels.at(-1);
  const tldLower = rawTld.toLowerCase();
  if (!IANA_TLDS.has(tldLower)) return false;
  const hasExplicitSuffix = /[:/?#]/u.test(raw);
  if (!hasExplicitSuffix && rawTld !== tldLower) return false;
  if (!hasExplicitSuffix && labels.length === 2 && AMBIGUOUS_BARE_TLDS.has(tldLower)) {
    return isKnownSpecialHost(hostPart.toLowerCase());
  }
  return true;
}

function parseCandidate(match, text) {
  let hasScheme = false;
  let isBareDomain = false;
  let candidate;
  let start;
  if (match[1] !== undefined) {
    hasScheme = true;
    candidate = match[1];
    start = match.index;
  } else if (match[3] !== undefined) {
    candidate = match[3];
    start = match.index + match[2].length - match[3].length;
  } else {
    isBareDomain = true;
    candidate = match[5];
    start = match.index + match[4].length - match[5].length;
  }

  const raw = trimTrailingPunctuation(candidate);
  if (!raw) return null;
  if (!hasScheme && text[start + raw.length] === '@') return null;
  if (isBareDomain && !isPlausibleBareDomain(raw)) return null;

  let url;
  try {
    url = new URL(hasScheme ? raw : 'https://' + raw);
  } catch {
    return null;
  }
  if (hasScheme && raw.length <= url.protocol.length + 2) return null;
  if (!hasScheme && !url.hostname) return null;
  return { raw, start, hasScheme, url };
}

export function findLinks(text) {
  if (typeof text !== 'string' || text.length === 0) return [];
  const results = [];
  URL_CANDIDATE_RE.lastIndex = 0;

  let match;
  while ((match = URL_CANDIDATE_RE.exec(text)) !== null) {
    const parsed = parseCandidate(match, text);
    if (!parsed) continue;
    const { raw, start, hasScheme, url } = parsed;
    const host = url.hostname.toLowerCase();
    const isWebHttp = url.protocol === 'http:' || url.protocol === 'https:';
    const trackingParams = [];
    if (isWebHttp) {
      for (const [key] of url.searchParams) {
        if (isTrackingParam(host, key)) trackingParams.push(key);
      }
    }
    const cleanedRaw = isWebHttp
      ? formatCleanedRaw(raw, hasScheme, url, trackingParams)
      : raw;
    const flags = classifyHostFlags(host, trackingParams);
    results.push({
      raw,
      start,
      end: start + raw.length,
      href: url.toString(),
      host,
      trackingParams,
      cleanedRaw,
      flags,
    });
  }
  return results;
}

export function cleanTrackingParamsInText(text) {
  if (typeof text !== 'string' || text.length === 0) {
    return { text: typeof text === 'string' ? text : '', removedCount: 0, cleanedUrlCount: 0 };
  }
  const links = findLinks(text);
  let next = text;
  let removedCount = 0;
  let cleanedUrlCount = 0;

  for (let i = links.length - 1; i >= 0; i -= 1) {
    const link = links[i];
    if (link.trackingParams.length === 0 || link.cleanedRaw === link.raw) continue;
    next = next.slice(0, link.start) + link.cleanedRaw + next.slice(link.end);
    removedCount += link.trackingParams.length;
    cleanedUrlCount += 1;
  }
  return { text: next, removedCount, cleanedUrlCount };
}

function buildWarningMessage({ surface, flags, removableParamCount }) {
  const base = surface === LinkSurface.Board
    ? 'Links stay plain text (not clickable) on boards.'
    : 'Links stay plain text (not clickable) in messages.';
  const details = [];

  if (flags.includes(LinkFlag.TrackingParams)) {
    details.push(
      `Detected ${removableParamCount} tracking/sharer query ${removableParamCount === 1 ? 'parameter' : 'parameters'} that may identify who shared the link.`,
    );
  }
  if (flags.includes(LinkFlag.IdentityLeakingHost)) {
    details.push('Account-linked hosts (such as Google Docs, LinkedIn, Notion, or social profiles) can expose your identity or the viewer’s account.');
  }
  if (flags.includes(LinkFlag.UrlShortener)) {
    details.push('Shortened URLs hide the real destination and can log visitor IP addresses.');
  }
  if (details.length === 0) {
    details.push('External sites see a visitor’s IP address if copied into a browser; avoid links tied to your real identity.');
  }
  return [base, ...details].join(' ');
}

export function inspectComposerFields({
  fields,
  policy = LinkPolicy.Plain,
  surface = LinkSurface.Board,
}) {
  if (!Object.values(LinkPolicy).includes(policy)) throw new Error('Invalid links policy');
  if (!Object.values(LinkSurface).includes(surface)) throw new Error('Invalid link surface');
  if (!Array.isArray(fields)) throw new Error('Fields must be an array');

  const links = fields.flatMap(value => findLinks(typeof value === 'string' ? value : ''));
  if (links.length === 0) {
    return {
      status: ComposerLinkStatus.Clear,
      links: [],
      flags: [],
      removableParamCount: 0,
      message: '',
    };
  }

  const flagSet = new Set();
  let removableParamCount = 0;
  for (const link of links) {
    for (const flag of link.flags) flagSet.add(flag);
    removableParamCount += link.trackingParams.length;
  }
  const flags = [...flagSet];

  if (surface === LinkSurface.Board && policy === LinkPolicy.Disallow) {
    return {
      status: ComposerLinkStatus.Blocked,
      links,
      flags,
      removableParamCount: 0,
      message: 'Links are disabled on boards in this community. Remove URLs to publish.',
    };
  }

  return {
    status: ComposerLinkStatus.Warn,
    links,
    flags,
    removableParamCount,
    message: buildWarningMessage({ surface, flags, removableParamCount }),
  };
}

export function assertLinksAllowed({
  fields,
  policy = LinkPolicy.Plain,
  surface = LinkSurface.Board,
}) {
  const result = inspectComposerFields({ fields, policy, surface });
  if (result.status === ComposerLinkStatus.Blocked) {
    throw new Error(result.message);
  }
  return result;
}
