import { V2OnboardingMode } from '../../sdk/v2/config.mjs';
import { hashValue } from '../../sdk/v2/crypto.mjs';

export const GuideBlockKind = Object.freeze({
  Heading: 'heading',
  Paragraph: 'paragraph',
  List: 'list',
});

export const MAX_GUIDE_BODY = 16_000;
export const MAX_MOTD_LEN = 4_096;

/**
 * Exhaustive onboarding-mode policy for whether a visitor may generate a brand-new 12-word phrase
 * on the front door before unlocking. Fails closed on unknown onboardingMode values.
 */
export function canGenerateNewPhrase({ onboardingMode, hasPendingInvite = false }) {
  switch (onboardingMode) {
    case V2OnboardingMode.InviteOnly:
      return Boolean(hasPendingInvite);
    case V2OnboardingMode.DirectQrOnly:
    case V2OnboardingMode.InviteAndQr:
      return true;
    default:
      throw new Error(`Invalid onboardingMode: ${String(onboardingMode)}`);
  }
}

export function canUseInPersonDirectAdmit({ onboardingMode }) {
  switch (onboardingMode) {
    case V2OnboardingMode.DirectQrOnly:
    case V2OnboardingMode.InviteAndQr:
      return true;
    case V2OnboardingMode.InviteOnly:
      return false;
    default:
      throw new Error(`Invalid onboardingMode: ${String(onboardingMode)}`);
  }
}

export function canUseInviteCode({ onboardingMode }) {
  switch (onboardingMode) {
    case V2OnboardingMode.InviteOnly:
    case V2OnboardingMode.InviteAndQr:
      return true;
    case V2OnboardingMode.DirectQrOnly:
      return false;
    default:
      throw new Error(`Invalid onboardingMode: ${String(onboardingMode)}`);
  }
}

/**
 * Resolves configured `unlockMethods` (`['passkey', 'password']`) into explicit flags.
 * Empty array disables device-saved unlock wrappers (12-word phrase only).
 */
export function resolveAllowedUnlockMethods(unlockMethods) {
  if (unlockMethods === undefined) {
    return { allowPasskey: false, allowPassword: true };
  }
  if (!Array.isArray(unlockMethods)) {
    throw new Error('unlockMethods must be an array');
  }
  let allowPasskey = false;
  let allowPassword = false;
  for (const method of unlockMethods) {
    if (method === 'passkey') allowPasskey = true;
    else if (method === 'password') allowPassword = true;
    else throw new Error(`Unknown unlock method: ${String(method)}`);
  }
  return { allowPasskey, allowPassword };
}

/**
 * Parses plain-text community copy / member guide into structured heading, list, and paragraph
 * blocks. Strictly rejects ASCII control characters (except LF) and never interprets HTML.
 */
export function parseGuideBlocks(body) {
  if (body == null || body === '') return [];
  if (typeof body !== 'string') {
    throw new Error('Guide body must be a string');
  }
  const normalized = body.replace(/\r\n?/gu, '\n').trim();
  if (!normalized) return [];
  if (normalized.length > MAX_GUIDE_BODY) {
    throw new Error('Guide body exceeds maximum length');
  }
  if (/[\x00-\x09\x0b-\x1f\x7f]/u.test(normalized)) {
    throw new Error('Guide body contains disallowed control characters');
  }

  const blocks = [];
  let paragraphLines = [];
  let listItems = [];

  const flushParagraph = () => {
    if (paragraphLines.length === 0) return;
    blocks.push({ kind: GuideBlockKind.Paragraph, text: paragraphLines.join('\n') });
    paragraphLines = [];
  };
  const flushList = () => {
    if (listItems.length === 0) return;
    blocks.push({ kind: GuideBlockKind.List, items: listItems });
    listItems = [];
  };

  for (const rawLine of normalized.split('\n')) {
    const line = rawLine.trim();
    if (!line) {
      flushParagraph();
      flushList();
      continue;
    }
    if (line.startsWith('## ')) {
      flushParagraph();
      flushList();
      const headingText = line.slice(3).trim();
      if (headingText) blocks.push({ kind: GuideBlockKind.Heading, text: headingText });
      continue;
    }
    if (line.startsWith('- ')) {
      flushParagraph();
      const itemText = line.slice(2).trim();
      if (itemText) listItems.push(itemText);
      continue;
    }
    flushList();
    paragraphLines.push(line);
  }
  flushParagraph();
  flushList();
  return blocks;
}

/**
 * Computes a local dismissal key bound to `(deploymentId, motd)` so an updated notice
 * automatically reappears even if a previous notice was dismissed.
 */
export function motdDismissalKey(deploymentId, motd) {
  if (typeof deploymentId !== 'string' || !deploymentId.trim()) {
    throw new Error('Invalid deploymentId for MOTD dismissal key');
  }
  if (typeof motd !== 'string') {
    throw new Error('Invalid MOTD');
  }
  const normalized = motd.replace(/\r\n?/gu, '\n').trim();
  if (!normalized || normalized.length > MAX_MOTD_LEN) {
    throw new Error('MOTD must be non-empty and within maximum length');
  }
  const digest = hashValue(['proxeny-motd-v2', deploymentId, normalized]);
  return `proxeny-motd-dismissed:${deploymentId}:${digest.slice(0, 16)}`;
}

/**
 * Renders parsed plain-text guide blocks into a DOM container using `textContent` only.
 * Optional 3rd argument may be an `emptyText` placeholder string (rendered as `<p class="hint">`)
 * or a custom `Document` instance for non-browser tests.
 */
export function renderGuideBlocks(container, blocks, emptyTextOrDoc = '', maybeDoc = globalThis.document) {
  const isDocArg = Boolean(emptyTextOrDoc && typeof emptyTextOrDoc === 'object' && typeof emptyTextOrDoc.createElement === 'function');
  const doc = isDocArg ? emptyTextOrDoc : maybeDoc;
  const emptyText = isDocArg ? '' : (typeof emptyTextOrDoc === 'string' ? emptyTextOrDoc : '');
  if (!container || !doc || typeof doc.createElement !== 'function') return;
  const nodes = [];
  if (!Array.isArray(blocks) || blocks.length === 0) {
    if (emptyText) {
      const p = doc.createElement('p');
      p.className = 'hint';
      p.textContent = emptyText;
      nodes.push(p);
    }
    container.replaceChildren(...nodes);
    return;
  }
  for (const block of blocks) {
    if (block.kind === GuideBlockKind.Heading) {
      const h = doc.createElement('h4');
      h.textContent = block.text;
      nodes.push(h);
    } else if (block.kind === GuideBlockKind.Paragraph) {
      const p = doc.createElement('p');
      p.textContent = block.text;
      nodes.push(p);
    } else if (block.kind === GuideBlockKind.List) {
      const ul = doc.createElement('ul');
      for (const item of block.items) {
        const li = doc.createElement('li');
        li.textContent = item;
        ul.appendChild(li);
      }
      nodes.push(ul);
    }
  }
  container.replaceChildren(...nodes);
}
