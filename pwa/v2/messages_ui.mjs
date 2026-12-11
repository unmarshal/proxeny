import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { deriveEpochKemKeypair, deriveReadToken } from '../../sdk/v2/crypto.mjs';
import { LinkPolicy, LinkSurface } from '../../sdk/v2/links.mjs';
import { decodeBase64 } from '../../sdk/v2/tlog.mjs';
import { buildInlineConfirmCard, ConfirmTone } from './confirm.mjs';
import { attachLinkGuard } from './link_guard.mjs';
import {
  deriveDmThreadHash,
  DmOp,
  MAX_DM_BODY_LEN,
  openAndVerifyDirectMessage,
  projectDmConversations,
  sealDirectMessage,
} from './messages.mjs';
import { findOwnedHandle } from './onboarding.mjs';
import { countUnreadDirectMessages } from './unread.mjs';

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [key, val] of Object.entries(attrs)) {
    if (val === undefined || val === null || val === false) continue;
    if (key === 'className') node.className = val;
    else if (key === 'textContent') node.textContent = val;
    else if (key === 'hidden') node.hidden = Boolean(val);
    else if (key.startsWith('on') && typeof val === 'function') {
      node.addEventListener(key.slice(2).toLowerCase(), val);
    } else {
      node.setAttribute(key, String(val));
    }
  }
  for (const child of Array.isArray(children) ? children : [children]) {
    if (child == null) continue;
    node.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
  }
  return node;
}

function randomHex32() {
  const out = new Uint8Array(32);
  globalThis.crypto.getRandomValues(out);
  return bytesToHex(out);
}

function buildStatusRow(text) {
  return el('div', { className: 'onboarding-status', role: 'status' }, [
    el('span', { className: 'onboarding-spinner', 'aria-hidden': 'true' }),
    el('span', { textContent: text }),
  ]);
}

function formatTimestamp(unixSecs) {
  if (!Number.isFinite(unixSecs) || unixSecs <= 0) return '';
  try {
    return new Date(unixSecs * 1000).toLocaleString(undefined, {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return '';
  }
}

function listActivePeers({ resolvedHandles, protocolState, targetEpoch, viewerPkHex }) {
  const peers = [];
  if (!(resolvedHandles?.owners instanceof Map) || !(protocolState?.claims instanceof Map)) {
    return peers;
  }
  const ep = BigInt(targetEpoch);
  // Map active slot-0 claims in targetEpoch by persona_pk so handles registered in earlier terms
  // resolve to the member's live targetEpoch claimSeq and fresh epoch KEM public key.
  const liveClaimByPk = new Map();
  for (const [seq, claim] of protocolState.claims.entries()) {
    if (BigInt(claim.epoch) === ep && Number(claim.slot) === 0 && typeof claim.pk === 'string' && claim.kemPubE) {
      liveClaimByPk.set(claim.pk.toLowerCase(), { claimSeq: String(seq), kemPubE: claim.kemPubE });
    }
  }
  for (const [handle, owner] of resolvedHandles.owners.entries()) {
    if (owner.status !== 'active') continue;
    const pkHex = owner?.personaPk instanceof Uint8Array ? bytesToHex(owner.personaPk).toLowerCase() : '';
    if (!pkHex || pkHex === viewerPkHex) continue;
    const liveClaim = liveClaimByPk.get(pkHex);
    if (!liveClaim) continue;
    peers.push({
      handle,
      pkHex,
      claimSeq: liveClaim.claimSeq,
      kemPubE: liveClaim.kemPubE,
    });
  }
  peers.sort((a, b) => a.handle.localeCompare(b.handle));
  return peers;
}

/**
 * Mounts the v1-parity two-pane `2 Messages` console (`#messages-root`) backed by
 * post-quantum X-Wing dual-recipient encrypted `v2_mailbox` entries + local Saved Handles.
 */
export function mountMessagesController({
  rootEl,
  badgeEl = null,
  getContext,
  onToggleSavedHandle,
  onToggleIgnoredPeer,
  onMarkDmsSeen = null,
  onSelectPeer = null,
}) {
  let active = false;
  let loading = false;
  let busyMessage = null;
  let errorMessage = null;
  let showNewDm = false;
  let showIgnored = false;
  let selectedPeerPk = null;
  let draftNewPeerPk = '';
  let pendingDeleteMsgId = null;
  let pendingFocusComposer = false;
  let verifiedItems = [];
  let loadedKey = null;

  function onMessagesKeyDown(ev) {
    if (!active || ev.metaKey || ev.ctrlKey || ev.altKey) return;
    if (ev.target instanceof Element && (ev.target.isContentEditable || ev.target.closest('input, textarea, select'))) {
      return;
    }
    const ctx = getContext();
    const { conversations } = projectDmConversations({
      items: verifiedItems,
      viewerPkHex: ctx?.identity?.personaPk0Hex ?? '',
      ignoredPks: new Set(ctx?.vaultRecord?.ignoredPks ?? []),
      showIgnored,
    });
    if (!conversations.length) return;
    if (ev.key === 'j' || ev.key === 'ArrowDown' || ev.key === 'k' || ev.key === 'ArrowUp') {
      ev.preventDefault();
      const idx = conversations.findIndex(c => c.peerPkHex === selectedPeerPk);
      const next = (ev.key === 'j' || ev.key === 'ArrowDown')
        ? (idx < 0 ? 0 : Math.min(conversations.length - 1, idx + 1))
        : (idx < 0 ? conversations.length - 1 : Math.max(0, idx - 1));
      selectedPeerPk = conversations[next].peerPkHex;
      render();
    } else if (ev.key === 'n') {
      ev.preventDefault();
      showNewDm = !showNewDm;
      render();
    } else if (ev.key === 'R') {
      ev.preventDefault();
      void fetchMessages({ force: true });
    } else if (ev.key === 'Escape' && showNewDm) {
      showNewDm = false;
      render();
    }
  }
  document.addEventListener('keydown', onMessagesKeyDown);

  function makeReadToken(ctx) {
    const token = deriveReadToken(hexToBytes(ctx.boardKeyHex), ctx.config.deploymentId, BigInt(ctx.targetEpoch));
    return { kind: 'read-token', token };
  }

  function updateMessagesBadge(conversations = []) {
    if (!badgeEl) return;
    const ctx = getContext();
    const { totalUnread } = countUnreadDirectMessages({
      conversations,
      seenDmIds: ctx?.vaultRecord?.seenDmIds ?? [],
    });
    badgeEl.textContent = totalUnread > 0 ? String(totalUnread) : '';
    badgeEl.hidden = totalUnread === 0;
  }

  async function runBusy(label, fn) {
    busyMessage = label;
    errorMessage = null;
    render();
    try {
      await fn();
    } catch (err) {
      errorMessage = err?.message || String(err);
    } finally {
      busyMessage = null;
      render();
    }
  }

  async function fetchMessages({ force = false } = {}) {
    const ctx = getContext();
    if (!ctx?.session || !ctx?.config || !ctx?.boardKeyHex || !ctx?.targetEpoch || !ctx?.vaultRecord) {
      verifiedItems = [];
      loadedKey = null;
      updateMessagesBadge([]);
      render();
      return;
    }
    const cacheKey = `${ctx.config.deploymentId}:${ctx.targetEpoch}:${String(ctx.protocolState?.treeSize ?? 0)}`;
    if (!force && loadedKey === cacheKey) {
      render();
      return;
    }
    loading = true;
    errorMessage = null;
    render();
    try {
      const liveEp = BigInt(ctx.targetEpoch);
      const liveKey = hexToBytes(ctx.boardKeyHex);
      const credential = makeReadToken(ctx);
      let epochList = [liveEp];
      try {
        if (typeof ctx.protocolState?.unwrapBackchainKeys === 'function') {
          const unwrapped = ctx.protocolState.unwrapBackchainKeys(liveEp, liveKey);
          if (unwrapped instanceof Map && unwrapped.size > 0) {
            epochList = [...unwrapped.keys()].sort((a, b) => (a > b ? 1 : (a < b ? -1 : 0)));
          }
        }
      } catch {
        // Fall back to current term only.
      }
      const entropy = hexToBytes(ctx.vaultRecord.entropyHex);
      const openedItems = [];
      for (const ep of epochList) {
        const rawItems = await ctx.session.readAllContent({ epoch: ep, kind: 'mailbox', credential }).catch(() => []);
        if (rawItems.length === 0) continue;
        const viewerKem = deriveEpochKemKeypair(entropy, ctx.config.deploymentId, ep);
        for (const rawItem of rawItems) {
          const opened = await openAndVerifyDirectMessage({
            rawItem,
            viewerKemSecretKey: viewerKem.secretKey,
            deploymentId: ctx.config.deploymentId,
            epoch: ep,
            protocolState: ctx.protocolState,
            resolvedHandles: ctx.resolvedHandles,
          });
          if (opened.ok) openedItems.push(opened.item);
        }
      }
      verifiedItems = openedItems;
      loadedKey = cacheKey;
      const proj = projectDmConversations({
        items: verifiedItems,
        viewerPkHex: ctx.identity?.personaPk0Hex ?? '',
        ignoredPks: new Set(ctx.vaultRecord?.ignoredPks ?? []),
        showIgnored,
      });
      updateMessagesBadge(proj.allConversations);
    } catch (err) {
      errorMessage = err?.message || String(err);
    } finally {
      loading = false;
      render();
    }
  }

  async function sendDm({ peer, op = DmOp.Message, body = '', targetMessageId = null, guard = null }) {
    const ctx = getContext();
    if (!ctx?.session || !ctx?.config || !ctx?.identity || !ctx?.standing?.confirmedClaimSeq || !ctx?.vaultRecord) {
      throw new Error('Messaging session is not ready.');
    }
    guard?.assertAllowed?.();
    const ep = BigInt(ctx.targetEpoch);
    const entropy = hexToBytes(ctx.vaultRecord.entropyHex);
    const senderKem = deriveEpochKemKeypair(entropy, ctx.config.deploymentId, ep);
    const recipientKemPub = decodeBase64(peer.kemPubE);
    const objectId = randomHex32();
    const threadHash = deriveDmThreadHash(ctx.config.deploymentId, ep, ctx.identity.personaPk0Hex, peer.pkHex);
    const ciphertext = await sealDirectMessage({
      recipientKemPub,
      senderKemPub: senderKem.publicKey,
      deploymentId: ctx.config.deploymentId,
      epoch: ep,
      objectId,
      threadHash,
      op,
      body,
      targetMessageId,
      senderClaimSeq: ctx.standing.confirmedClaimSeq,
      recipientClaimSeq: peer.claimSeq,
      personaSeed: ctx.identity.personaSeed0,
    });
    await ctx.session.postContent('mailbox', {
      epoch: ep,
      claimSeq: BigInt(ctx.standing.confirmedClaimSeq),
      personaSeed: ctx.identity.personaSeed0,
      entropy,
      ciphertext,
      objectId,
      targetHash: threadHash,
      credential: makeReadToken(ctx),
    });
    await fetchMessages({ force: true });
  }

  function render() {
    if (!rootEl) return;
    const ctx = getContext();
    if (!active || !ctx?.session || !ctx?.config || !ctx?.boardKeyHex || !ctx?.standing?.confirmedClaimSeq) {
      rootEl.hidden = true;
      rootEl.replaceChildren();
      return;
    }

    rootEl.hidden = false;
    const disabled = Boolean(busyMessage || loading);
    const viewerPkHex = ctx.identity?.personaPk0Hex ?? '';
    const linkPolicy = ctx.config.links === LinkPolicy.Disallow ? LinkPolicy.Disallow : LinkPolicy.Plain;
    const savedSet = new Set(ctx.vaultRecord?.savedHandles ?? []);
    const ignoredSet = new Set(ctx.vaultRecord?.ignoredPks ?? []);
    const activePeers = listActivePeers({
      resolvedHandles: ctx.resolvedHandles,
      protocolState: ctx.protocolState,
      targetEpoch: ctx.targetEpoch,
      viewerPkHex,
    });
    const peerByPk = new Map(activePeers.map(p => [p.pkHex, p]));

    const { conversations, allConversations, ignoredCount } = projectDmConversations({
      items: verifiedItems,
      viewerPkHex,
      ignoredPks: ignoredSet,
      showIgnored,
    });
    const { unreadByPeer } = countUnreadDirectMessages({
      conversations: allConversations,
      seenDmIds: ctx.vaultRecord?.seenDmIds ?? [],
    });
    updateMessagesBadge(allConversations);

    if (!showIgnored && selectedPeerPk && ignoredSet.has(selectedPeerPk)) {
      selectedPeerPk = null;
    }
    if (!selectedPeerPk && conversations.length > 0) {
      selectedPeerPk = conversations[0].peerPkHex;
    }

    // Automatically mark incoming messages in the currently visible active conversation as seen.
    if (selectedPeerPk && onMarkDmsSeen && unreadByPeer.has(selectedPeerPk)) {
      const openConv = allConversations.find(c => c.peerPkHex === selectedPeerPk);
      const unseenIds = (openConv?.messages ?? [])
        .filter(m => !m.isOwn && !m.deleted)
        .map(m => m.objectId);
      if (unseenIds.length > 0) {
        void onMarkDmsSeen(unseenIds).then(() => updateMessagesBadge(allConversations));
      }
    }

    const children = [
      el('div', { className: 'view-head' }, [
        el('div', {}, [
          el('span', { className: 'eyebrow', textContent: `02 / Between two members · Term ${ctx.targetEpoch}` }),
          el('h2', { textContent: 'Messages' }),
        ]),
        el('div', { className: 'view-actions' }, [
          el('button', {
            id: 'btn-toggle-new-dm',
            type: 'button',
            'aria-expanded': showNewDm ? 'true' : 'false',
            disabled,
            textContent: showNewDm ? 'Close composer' : '+ New message',
            onClick: () => {
              showNewDm = !showNewDm;
              render();
            },
          }),
          ignoredCount > 0
            ? el('button', {
              id: 'btn-toggle-ignored',
              type: 'button',
              className: 'ghost compact',
              textContent: showIgnored ? 'Hide archived' : `Show archived (${ignoredCount})`,
              onClick: () => {
                showIgnored = !showIgnored;
                render();
              },
            })
            : null,
          el('button', {
            id: 'btn-refresh-messages',
            type: 'button',
            className: 'ghost compact',
            disabled,
            textContent: 'Refresh',
            onClick: () => void fetchMessages({ force: true }),
          }),
        ]),
      ]),
    ];

    if (errorMessage) {
      children.push(el('p', { className: 'notice error', role: 'alert', textContent: errorMessage }));
    }
    if (busyMessage) {
      children.push(buildStatusRow(busyMessage));
    } else if (loading) {
      children.push(buildStatusRow('Decrypting direct messages…'));
    }

    // Collapsible + New message composer
    if (showNewDm) {
      const peerSelect = el('select', { id: 'new-dm-peer' }, [
        el('option', { value: '', textContent: activePeers.length ? 'Select a member @handle…' : 'No other active handles in this term yet' }),
        ...activePeers.map(peer => {
          const opt = el('option', { value: peer.pkHex, textContent: `@${peer.handle}` });
          if (peer.pkHex === draftNewPeerPk) opt.selected = true;
          return opt;
        }),
      ]);
      peerSelect.addEventListener('change', () => { draftNewPeerPk = peerSelect.value; });
      const msgInput = el('textarea', {
        id: 'new-dm-body',
        rows: '3',
        maxlength: String(MAX_DM_BODY_LEN),
        placeholder: 'Write an end-to-end encrypted direct message (plain text)…',
      });
      const actionsRow = el('div', { className: 'actions' }, [
        el('button', {
          id: 'btn-send-new-dm',
          type: 'button',
          disabled: disabled || activePeers.length === 0,
          textContent: 'Send encrypted message',
          onClick: () => void runBusy('Encrypting direct message (X-Wing) & proving membership…', async () => {
            const peer = peerByPk.get(peerSelect.value);
            if (!peer) throw new Error('Choose a recipient @handle first.');
            await sendDm({ peer, op: DmOp.Message, body: msgInput.value, guard: dmGuard });
            selectedPeerPk = peer.pkHex;
            draftNewPeerPk = '';
            showNewDm = false;
          }),
        }),
      ]);
      const composerBody = el('div', { className: 'panel-body stack' }, [
        el('label', {}, ['To', peerSelect]),
        el('label', {}, ['Message', msgInput]),
        actionsRow,
        el('p', {
          className: 'hint audience',
          textContent: 'Encrypted with post-quantum X-Wing KEM so only you and the recipient can read it.',
        }),
      ]);
      const dmGuard = attachLinkGuard({
        container: composerBody,
        fields: [msgInput],
        policy: linkPolicy,
        surface: LinkSurface.Message,
        insertBefore: actionsRow,
      });

      children.push(el('section', { className: 'compose-panel new-dm-panel' }, [
        el('div', { className: 'panel-head' }, [
          el('h3', { textContent: 'New direct message' }),
          el('button', {
            type: 'button',
            className: 'ghost compact',
            textContent: 'Close',
            onClick: () => {
              showNewDm = false;
              render();
            },
          }),
        ]),
        composerBody,
      ]));
    }

    // Left rail: Conversations + Saved handles
    const convItems = conversations.map(conv => {
      const label = conv.peerHandle ? `@${conv.peerHandle}` : `key:${conv.peerPkHex.slice(0, 8)}`;
      const isSelected = selectedPeerPk === conv.peerPkHex;
      const peerUnread = unreadByPeer.get(conv.peerPkHex) ?? 0;
      return el('li', {}, [
        el('button', {
          type: 'button',
          'aria-pressed': isSelected ? 'true' : 'false',
          onClick: () => {
            selectedPeerPk = conv.peerPkHex;
            showNewDm = false;
            pendingDeleteMsgId = null;
            onSelectPeer?.(conv.peerPkHex);
            render();
          },
        }, [
          el('strong', { textContent: `${peerUnread > 0 && !isSelected ? `● (${peerUnread}) ` : ''}${conv.ignored ? `${label} (archived)` : label}` }),
          el('small', { textContent: `${conv.lastPreview.slice(0, 60)}${conv.lastCreatedAt ? ` · ${formatTimestamp(conv.lastCreatedAt)}` : ''}` }),
        ]),
      ]);
    });

    const selectedHasConv = Boolean(selectedPeerPk && conversations.some(c => c.peerPkHex === selectedPeerPk));
    if (selectedPeerPk && !selectedHasConv) {
      const draftPeer = peerByPk.get(selectedPeerPk) ?? null;
      const fallbackOwned = !draftPeer
        ? findOwnedHandle({ resolvedHandles: ctx.resolvedHandles, personaPkHex: selectedPeerPk })
        : null;
      const draftLabel = draftPeer?.handle
        ? `@${draftPeer.handle}`
        : (fallbackOwned?.handle ? `@${fallbackOwned.handle}` : `key:${selectedPeerPk.slice(0, 8)}`);
      convItems.unshift(el('li', {}, [
        el('button', {
          type: 'button',
          'aria-pressed': 'true',
          onClick: () => {
            showNewDm = false;
            render();
          },
        }, [
          el('strong', { textContent: draftLabel }),
          el('small', { textContent: draftPeer ? 'New conversation' : `Not yet active in Term ${ctx.targetEpoch}` }),
        ]),
      ]));
    }
    if (convItems.length === 0) {
      convItems.push(el('li', { className: 'intro-empty' }, [
        el('span', { className: 'hint', textContent: 'No conversations yet.' }),
      ]));
    }

    const savedNodes = [...savedSet].map(pk => {
      const peer = peerByPk.get(pk);
      const fallbackOwned = !peer
        ? findOwnedHandle({ resolvedHandles: ctx.resolvedHandles, personaPkHex: pk })
        : null;
      const label = peer
        ? `@${peer.handle}`
        : (fallbackOwned?.handle ? `@${fallbackOwned.handle}` : `key:${pk.slice(0, 10)}…`);
      return el('div', { className: 'field-row' }, [
        el('button', {
          type: 'button',
          className: 'handle-trigger',
          textContent: label,
          onClick: () => {
            if (ignoredSet.has(pk) && !showIgnored) {
              showIgnored = true;
            }
            selectedPeerPk = pk;
            draftNewPeerPk = pk;
            showNewDm = false;
            pendingFocusComposer = true;
            onSelectPeer?.(pk);
            render();
          },
        }),
        el('button', {
          type: 'button',
          className: 'ghost compact',
          disabled,
          textContent: 'Remove',
          onClick: () => void runBusy('Updating saved handles…', () => onToggleSavedHandle(pk, false)),
        }),
      ]);
    });

    const rail = el('aside', { className: 'msg-rail' }, [
      el('div', { className: 'rail-section-head' }, [
        el('span', { className: 'eyebrow', textContent: 'Conversations' }),
      ]),
      el('ul', { className: 'intro-list', 'aria-label': 'Conversations' }, convItems),
      el('section', { className: 'saved-handles' }, [
        el('div', { className: 'rail-section-head' }, [
          el('span', { className: 'eyebrow', textContent: 'Saved handles' }),
          el('span', { className: 'badge neutral', textContent: `${savedSet.size} saved` }),
        ]),
        el('div', { className: 'feed' }, savedNodes.length > 0 ? savedNodes : [
          el('p', { className: 'hint', textContent: 'No saved handles yet.' }),
        ]),
        el('p', {
          className: 'hint',
          textContent: 'Saved handles are kept on this device only, locked with your membership.',
        }),
      ]),
    ]);

    // Right pane: Active conversation detail
    const activeConv = allConversations.find(c => c.peerPkHex === selectedPeerPk) ?? null;
    const activePeer = selectedPeerPk ? peerByPk.get(selectedPeerPk) ?? null : null;
    const unavailableOwned = (selectedPeerPk && !activeConv && !activePeer)
      ? findOwnedHandle({ resolvedHandles: ctx.resolvedHandles, personaPkHex: selectedPeerPk })
      : null;
    let detailChildren;
    let composerToFocus = null;

    if (!activeConv && !activePeer && selectedPeerPk) {
      const unavailableLabel = unavailableOwned?.handle
        ? `@${unavailableOwned.handle}`
        : `key:${selectedPeerPk.slice(0, 8)}`;
      detailChildren = [
        el('div', { className: 'chat-header' }, [
          el('div', {}, [
            el('h3', { textContent: unavailableLabel }),
            el('span', { className: 'muted', textContent: `Not yet active in Term ${ctx.targetEpoch}` }),
          ]),
        ]),
        el('div', { className: 'chat-empty' }, [
          el('p', {
            className: 'notice',
            role: 'status',
            textContent: `${unavailableLabel} has not claimed their Term ${ctx.targetEpoch} pass yet. Direct messages require both members to hold an active Term ${ctx.targetEpoch} key; you can message them as soon as they roll over.`,
          }),
        ]),
      ];
    } else if (!activeConv && !activePeer) {
      detailChildren = [
        el('div', { className: 'chat-empty' }, [
          el('p', {
            className: 'hint',
            textContent: 'Select a conversation on the left, or click "+ New message" to message another member.',
          }),
        ]),
      ];
    } else {
      const peerPk = activeConv?.peerPkHex ?? activePeer.pkHex;
      const peerLabel = activeConv?.peerHandle
        ? `@${activeConv.peerHandle}`
        : (activePeer?.handle ? `@${activePeer.handle}` : `key:${peerPk.slice(0, 8)}`);
      const isSaved = savedSet.has(peerPk);
      const isIgnored = ignoredSet.has(peerPk);

      const header = el('div', { className: 'chat-header' }, [
        el('div', {}, [
          el('h3', { textContent: peerLabel }),
          el('span', { className: 'muted', textContent: 'End-to-end encrypted (X-Wing)' }),
        ]),
        el('div', { className: 'actions' }, [
          el('button', {
            type: 'button',
            className: 'secondary compact',
            disabled,
            textContent: isSaved ? 'Saved handle' : 'Save handle',
            onClick: () => void runBusy('Updating saved handles…', () => onToggleSavedHandle(peerPk, !isSaved)),
          }),
          el('button', {
            type: 'button',
            className: 'ghost compact',
            disabled,
            textContent: isIgnored ? 'Unarchive' : 'Archive',
            onClick: () => void runBusy(isIgnored ? 'Unarchiving conversation…' : 'Archiving conversation…', () => onToggleIgnoredPeer(peerPk, !isIgnored)),
          }),
        ]),
      ]);

      const bubbles = (activeConv?.messages ?? []).map(msg => {
        if (msg.deleted) {
          return el('div', { className: `chat-bubble${msg.isOwn ? ' is-own' : ''}` }, [
            el('p', { className: 'muted', textContent: '[message deleted]' }),
          ]);
        }
        return el('div', { className: `chat-bubble${msg.isOwn ? ' is-own' : ''}` }, [
          el('p', { textContent: msg.body }),
          el('div', { className: 'chat-meta' }, [
            el('span', { textContent: `${msg.isOwn ? 'You' : peerLabel} · ${formatTimestamp(msg.createdAt)}` }),
            msg.isOwn && activePeer
              ? el('button', {
                type: 'button',
                className: 'ghost chat-delete-btn',
                disabled,
                textContent: 'Delete',
                onClick: () => {
                  pendingDeleteMsgId = msg.objectId;
                  render();
                },
              })
              : null,
          ]),
          pendingDeleteMsgId === msg.objectId && activePeer
            ? buildInlineConfirmCard({
              title: 'Delete message',
              does: 'Marks this direct message as deleted for both participants.',
              finalNote: 'This cannot be undone.',
              confirmLabel: 'Delete message',
              tone: ConfirmTone.Danger,
              disabled,
              onConfirm: () => {
                pendingDeleteMsgId = null;
                void runBusy('Deleting message…', () => sendDm({
                  peer: activePeer,
                  op: DmOp.DeleteMessage,
                  targetMessageId: msg.objectId,
                }));
              },
              onCancel: () => {
                pendingDeleteMsgId = null;
                render();
              },
            })
            : null,
        ]);
      });

      const thread = el('div', { className: 'chat-thread' }, bubbles.length > 0 ? bubbles : [
        el('p', { className: 'hint', textContent: `Start an encrypted conversation with ${peerLabel}.` }),
      ]);

      const replyInput = el('textarea', {
        id: 'chat-reply-input',
        rows: '2',
        maxlength: String(MAX_DM_BODY_LEN),
        placeholder: `Message ${peerLabel}…`,
      });
      if (pendingFocusComposer && activePeer) {
        composerToFocus = replyInput;
      }
      const sendRow = el('div', { className: 'actions' }, [
        el('button', {
          type: 'button',
          className: 'compact',
          disabled: disabled || !activePeer,
          textContent: 'Send',
          onClick: () => void runBusy('Encrypting & sending…', async () => {
            if (!activePeer) throw new Error('Recipient key is unavailable in this term.');
            await sendDm({ peer: activePeer, op: DmOp.Message, body: replyInput.value, guard: replyGuard });
            replyInput.value = '';
          }),
        }),
      ]);
      const chatForm = el('div', { className: 'chat-form stack' }, [replyInput, sendRow]);
      const replyGuard = attachLinkGuard({
        container: chatForm,
        fields: [replyInput],
        policy: linkPolicy,
        surface: LinkSurface.Message,
        insertBefore: sendRow,
      });

      detailChildren = [header, thread, chatForm];
    }

    const detail = el('section', { className: 'messages-detail' }, detailChildren);
    children.push(el('div', { className: 'messages-shell' }, [rail, detail]));
    rootEl.replaceChildren(...children);
    if (composerToFocus && pendingFocusComposer) {
      pendingFocusComposer = false;
      queueMicrotask(() => composerToFocus.focus());
    }
  }

  return {
    setActive(isActive) {
      active = Boolean(isActive);
      if (active) {
        void fetchMessages();
      } else {
        errorMessage = null;
        pendingDeleteMsgId = null;
        render();
      }
    },
    openConversationWithPeer(peerPkHex, { focusComposer = true } = {}) {
      selectedPeerPk = peerPkHex ? String(peerPkHex).toLowerCase() : null;
      draftNewPeerPk = selectedPeerPk ?? '';
      showNewDm = false;
      pendingDeleteMsgId = null;
      pendingFocusComposer = Boolean(focusComposer && selectedPeerPk);
      if (active) render();
    },
    refresh({ force = false } = {}) {
      if (active || force) {
        void fetchMessages({ force });
      } else {
        render();
      }
    },
    dispose() {
      document.removeEventListener('keydown', onMessagesKeyDown);
      active = false;
      pendingDeleteMsgId = null;
      verifiedItems = [];
      loadedKey = null;
      updateMessagesBadge([]);
      if (rootEl) {
        rootEl.hidden = true;
        rootEl.replaceChildren();
      }
    },
  };
}
