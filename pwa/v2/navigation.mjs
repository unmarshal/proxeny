const PEER_PK_HEX_RE = /^[0-9a-f]{64}$/iu;

export const NavRouteKind = Object.freeze({
  Tab: 'tab',
  Invite: 'invite',
  Empty: 'empty',
  Unknown: 'unknown',
});

export const HistoryAction = Object.freeze({
  Push: 'push',
  Replace: 'replace',
  None: 'none',
});

export const VALID_MEMBER_TABS = Object.freeze([
  'board',
  'messages',
  'polls',
  'membership',
  'admin',
  'jobs',
]);

const SLUG_TO_TAB = Object.freeze({
  board: 'board',
  messages: 'messages',
  polls: 'polls',
  membership: 'membership',
  admin: 'admin',
  roles: 'jobs',
  jobs: 'jobs',
});

const TAB_TO_SLUG = Object.freeze({
  board: 'board',
  messages: 'messages',
  polls: 'polls',
  membership: 'membership',
  admin: 'admin',
  jobs: 'roles',
});

/**
 * Pure parser for PWA hash routes (`#board`, `#messages`, `#messages/<64-hex>`,
 * `#polls`, `#membership`, `#admin`, `#roles`).
 * Preserves `#invite=...` untouched so onboarding invite links are never hijacked.
 */
export function parseNavHash(rawHash) {
  const hash = typeof rawHash === 'string' ? rawHash.trim() : '';
  if (!hash || hash === '#') {
    return { kind: NavRouteKind.Empty, tab: null, peerPk: null };
  }
  if (hash.startsWith('#invite=')) {
    return { kind: NavRouteKind.Invite, tab: null, peerPk: null };
  }
  const withoutHash = hash.startsWith('#') ? hash.slice(1) : hash;
  const cleaned = withoutHash.replace(/^\/+/u, '');
  if (!cleaned) {
    return { kind: NavRouteKind.Empty, tab: null, peerPk: null };
  }
  const parts = cleaned.split('/').filter(Boolean);
  const slug = parts[0]?.toLowerCase() ?? '';
  const tab = Object.hasOwn(SLUG_TO_TAB, slug) ? SLUG_TO_TAB[slug] : null;
  if (!tab) {
    return { kind: NavRouteKind.Unknown, tab: null, peerPk: null };
  }
  if (parts.length === 1) {
    return { kind: NavRouteKind.Tab, tab, peerPk: null };
  }
  if (tab === 'messages' && parts.length === 2 && PEER_PK_HEX_RE.test(parts[1])) {
    return { kind: NavRouteKind.Tab, tab: 'messages', peerPk: parts[1].toLowerCase() };
  }
  return { kind: NavRouteKind.Unknown, tab: null, peerPk: null };
}

/**
 * Pure formatter for canonical member navigation hashes.
 */
export function formatNavHash({ tab, peerPk = null }) {
  const slug = Object.hasOwn(TAB_TO_SLUG, tab) ? TAB_TO_SLUG[tab] : 'board';
  if (tab === 'messages' && typeof peerPk === 'string' && PEER_PK_HEX_RE.test(peerPk)) {
    return `#${slug}/${peerPk.toLowerCase()}`;
  }
  return `#${slug}`;
}

/**
 * Pure permission gate for member tab routing (fails closed to `'board'`).
 */
export function resolvePermittedTab({ tab, isAdmin = false, jobsEnabled = false }) {
  if (typeof tab !== 'string' || !VALID_MEMBER_TABS.includes(tab)) {
    return 'board';
  }
  if (tab === 'admin' && !isAdmin) return 'board';
  if (tab === 'jobs' && !jobsEnabled) return 'board';
  return tab;
}
