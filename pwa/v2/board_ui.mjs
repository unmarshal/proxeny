import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { deriveEpochKemKeypair, deriveReadToken } from '../../sdk/v2/crypto.mjs';
import { LinkPolicy, LinkSurface } from '../../sdk/v2/links.mjs';
import { decodeBase64 } from '../../sdk/v2/tlog.mjs';
import {
  buildNextModeratorRoster,
  ModeratorRosterOp,
  resolvePersonaModeratorStatus,
} from './admin.mjs';
import {
  AttributionMode,
  BoardContentKind,
  BoardOp,
  BoardVisibility,
  deriveAnonEditKeypair,
  deriveAnonReplyKemKeypair,
  formatBoardAuthorLabel,
  MAX_BODY_LEN,
  MAX_SUBJECT_LEN,
  nextOutlineIndex,
  openAndVerifyBoardItem,
  openAndVerifyPrivateReply,
  projectBoardThreads,
  sealBoardPayload,
  sealPrivateReply,
} from './board.mjs';
import {
  defaultCommunitySettings,
  openAndVerifyCommunitySetting,
  PostingPolicy,
  projectCommunitySettings,
} from './community_settings.mjs';
import { buildInlineConfirmCard, ConfirmTone } from './confirm.mjs';
import { motdDismissalKey } from './guide.mjs';
import { attachLinkGuard } from './link_guard.mjs';
import {
  buildBanHandleTagAction,
  buildServerMuteAction,
  countUnreadPrivateReplies,
  isServerMutedPersona,
  ServerMuteOp,
} from './unread.mjs';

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

function formatAuthorLabel(item) {
  return formatBoardAuthorLabel(item);
}

function buildStatusRow(text) {
  return el('div', { className: 'onboarding-status', role: 'status' }, [
    el('span', { className: 'onboarding-spinner', 'aria-hidden': 'true' }),
    el('span', { textContent: text }),
  ]);
}

function isTypingTarget(target) {
  if (!(target instanceof Element)) return false;
  if (target.isContentEditable) return true;
  return Boolean(target.closest('input, textarea, select'));
}

/**
 * Mounts the v1-parity Encrypted Boards UI (`#board-root`):
 * - Threaded outline with keyboard navigation (`j/k/o/h/r/e/n/gg/G/R/?/Esc`)
 * - Link privacy guardrail (tracking-param cleaner + identity-host warnings)
 * - Post-quantum X-Wing Private Replies on posts + "Private replies to your posts"
 * - Strictly separated content actions (Reply, Private reply, Edit, Delete, Hide/Unhide)
 *   vs. person actions (Mute/Unmute on non-self `@handle` author menus)
 */
export function mountBoardController({
  rootEl,
  badgeEl = null,
  getContext,
  getCommunitySettings = () => null,
  onToggleMute,
  onDirectMessage = null,
  onMarkRepliesSeen = null,
  onCommunitySettings = null,
  onOpenMembership = null,
}) {
  let active = false;
  let loading = false;
  let busyMessage = null;
  let errorMessage = null;
  let statusMessage = null;
  let showComposer = false;
  let showShortcuts = false;
  let selectedCategory = null;
  let cursorKey = null;
  let pendingG = false;
  let pendingGTimer = null;
  let expandedPosts = new Set();
  let expandedComments = new Set();
  // Active inline action: { kind: 'reply_post' | 'reply_comment' | 'edit_post' | 'edit_comment' | 'private_reply', postId, targetId? }
  let activeInline = null;
  // Pending irreversible confirmation: { key, title, does, finalNote, confirmLabel, tone, run }
  let pendingConfirm = null;
  let openHandleMenuKey = null;
  let epochBatches = [];
  let privateReplies = [];
  let loadedEpochKey = null;

  function resolveEpochBoardKeys(ctx) {
    const ep = BigInt(ctx.targetEpoch);
    const liveKey = hexToBytes(ctx.boardKeyHex);
    try {
      if (typeof ctx.protocolState?.unwrapBackchainKeys === 'function') {
        const unwrapped = ctx.protocolState.unwrapBackchainKeys(ep, liveKey);
        if (unwrapped instanceof Map && unwrapped.size > 0) {
          return [...unwrapped.entries()].sort((a, b) => (b[0] > a[0] ? 1 : (b[0] < a[0] ? -1 : 0)));
        }
      }
    } catch {
      // Fall back to current term key only.
    }
    return [[ep, liveKey]];
  }

  function makeReadToken(ctx) {
    const token = deriveReadToken(hexToBytes(ctx.boardKeyHex), ctx.config.deploymentId, BigInt(ctx.targetEpoch));
    return { kind: 'read-token', token };
  }

  function updateBoardBadge() {
    if (!badgeEl) return;
    const ctx = getContext();
    const { unreadCount } = countUnreadPrivateReplies({
      privateReplies,
      seenReplyIds: ctx?.vaultRecord?.seenReplyIds ?? [],
    });
    badgeEl.textContent = unreadCount > 0 ? String(unreadCount) : '';
    badgeEl.hidden = unreadCount === 0;
  }

  async function runBusy(label, fn) {
    busyMessage = label;
    errorMessage = null;
    statusMessage = null;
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

  async function fetchBoardData({ force = false } = {}) {
    const ctx = getContext();
    if (!ctx?.session || !ctx?.config || !ctx?.boardKeyHex || !ctx?.targetEpoch || !ctx?.vaultRecord) {
      epochBatches = [];
      privateReplies = [];
      loadedEpochKey = null;
      updateBoardBadge();
      render();
      return;
    }
    const epochKey = `${ctx.config.deploymentId}:${ctx.targetEpoch}:${String(ctx.protocolState?.treeSize ?? 0)}`;
    if (!force && loadedEpochKey === epochKey) {
      render();
      return;
    }
    loading = true;
    errorMessage = null;
    render();
    try {
      const liveEp = BigInt(ctx.targetEpoch);
      const credential = makeReadToken(ctx);
      const epochKeyPairs = resolveEpochBoardKeys(ctx);
      const entropy = hexToBytes(ctx.vaultRecord.entropyHex);
      const nextBatches = [];
      const allResponses = [];
      const allSettingsItems = [];

      for (const [ep, boardKey] of epochKeyPairs) {
        const [rawPosts, rawComments, rawResponses] = await Promise.all([
          ctx.session.readAllContent({ epoch: ep, kind: BoardContentKind.Board, credential }).catch(() => []),
          ctx.session.readAllContent({ epoch: ep, kind: BoardContentKind.Comments, credential }).catch(() => []),
          ctx.session.readAllContent({ epoch: ep, kind: BoardContentKind.Responses, credential }).catch(() => []),
        ]);

        const verifiedPosts = [];
        for (const rawItem of rawPosts) {
          const opened = await openAndVerifyBoardItem({
            rawItem,
            kind: BoardContentKind.Board,
            boardKey,
            deploymentId: ctx.config.deploymentId,
            epoch: ep,
            protocolState: ctx.protocolState,
            resolvedHandles: ctx.resolvedHandles,
          });
          if (opened.ok) {
            verifiedPosts.push(opened.item);
            continue;
          }
          const openedSetting = await openAndVerifyCommunitySetting({
            rawItem,
            boardKey,
            deploymentId: ctx.config.deploymentId,
            epoch: ep,
            protocolState: ctx.protocolState,
          });
          if (openedSetting.ok) {
            allSettingsItems.push(openedSetting.item);
          }
        }

        const verifiedComments = [];
        for (const rawItem of rawComments) {
          const opened = await openAndVerifyBoardItem({
            rawItem,
            kind: BoardContentKind.Comments,
            boardKey,
            deploymentId: ctx.config.deploymentId,
            epoch: ep,
            protocolState: ctx.protocolState,
            resolvedHandles: ctx.resolvedHandles,
          });
          if (opened.ok) verifiedComments.push(opened.item);
        }

        nextBatches.push({
          epoch: String(ep),
          isArchivedTerm: ep !== liveEp,
          postItems: verifiedPosts,
          commentItems: verifiedComments,
        });

        const ownPks = new Set(
          [ctx.identity?.personaPk0Hex, ctx.identity?.persistentPersonaPk0Hex].filter(Boolean),
        );
        const ownPostIds = new Set();
        const ownAnonPostIds = new Set();
        for (const p of verifiedPosts) {
          if (p.op !== BoardOp.CreatePost) continue;
          if (p.anonEditPkHex) {
            const derived = deriveAnonEditKeypair({
              entropy,
              deploymentId: ctx.config.deploymentId,
              epoch: ep,
              objectId: p.objectId,
            });
            if (derived.publicKeyHex === p.anonEditPkHex) {
              ownAnonPostIds.add(p.objectId);
            }
          } else if (ownPks.has(p.authorPkHex)) {
            ownPostIds.add(p.objectId);
          }
        }
        if ((ownPostIds.size > 0 || ownAnonPostIds.size > 0) && rawResponses.length > 0) {
          const kemKeypair = ownPostIds.size > 0 ? deriveEpochKemKeypair(entropy, ctx.config.deploymentId, ep) : null;
          for (const rawResp of rawResponses) {
            const targetId = typeof rawResp?.target_hash === 'string' ? rawResp.target_hash.toLowerCase() : '';
            let recipientSecretKey = null;
            if (ownAnonPostIds.has(targetId)) {
              recipientSecretKey = deriveAnonReplyKemKeypair({
                entropy,
                deploymentId: ctx.config.deploymentId,
                epoch: ep,
                objectId: targetId,
              }).secretKey;
            } else if (ownPostIds.has(targetId) && kemKeypair) {
              recipientSecretKey = kemKeypair.secretKey;
            } else {
              continue;
            }
            const opened = await openAndVerifyPrivateReply({
              rawItem: rawResp,
              recipientSecretKey,
              deploymentId: ctx.config.deploymentId,
              epoch: ep,
              protocolState: ctx.protocolState,
              resolvedHandles: ctx.resolvedHandles,
            });
            if (opened.ok) allResponses.push({ ...opened.reply, epoch: String(ep) });
          }
        }
      }

      epochBatches = nextBatches;
      privateReplies = allResponses.sort((a, b) => (b.createdAt - a.createdAt) || b.objectId.localeCompare(a.objectId));
      loadedEpochKey = epochKey;
      const projectedSettings = projectCommunitySettings({ items: allSettingsItems, config: ctx.config });
      onCommunitySettings?.(projectedSettings);
      updateBoardBadge();
    } catch (err) {
      errorMessage = err?.message || String(err);
    } finally {
      loading = false;
      render();
    }
  }

  async function publishBoardOp({
    kind,
    op,
    fields,
    targetHash = null,
    anonymous = false,
    anonTargetObjectId = null,
    guard = null,
  }) {
    const ctx = getContext();
    if (!ctx?.session || !ctx?.config || !ctx?.boardKeyHex || !ctx?.identity || !ctx?.standing?.confirmedClaimSeq) {
      throw new Error('Board session or verified claim is not ready.');
    }
    guard?.assertAllowed?.();
    const ep = BigInt(ctx.targetEpoch);
    const objectId = randomHex32();
    const boardKey = hexToBytes(ctx.boardKeyHex);
    const entropy = hexToBytes(ctx.vaultRecord.entropyHex);

    let sealArgs;
    if (anonymous && op === BoardOp.CreatePost) {
      const anonEdit = deriveAnonEditKeypair({ entropy, deploymentId: ctx.config.deploymentId, epoch: ep, objectId });
      const anonKem = deriveAnonReplyKemKeypair({ entropy, deploymentId: ctx.config.deploymentId, epoch: ep, objectId });
      sealArgs = { anonEditSeed: anonEdit.seed, anonKemPub: anonKem.publicKey };
    } else if (anonTargetObjectId) {
      const anonEdit = deriveAnonEditKeypair({
        entropy,
        deploymentId: ctx.config.deploymentId,
        epoch: ep,
        objectId: anonTargetObjectId,
      });
      sealArgs = { anonEditSeed: anonEdit.seed };
    } else {
      sealArgs = {
        authorClaimSeq: ctx.standing.confirmedClaimSeq,
        personaSeed: ctx.identity.personaSeed0,
      };
    }

    const ciphertext = await sealBoardPayload({
      boardKey,
      deploymentId: ctx.config.deploymentId,
      epoch: ep,
      kind,
      objectId,
      targetHash,
      op,
      fields,
      ...sealArgs,
    });
    await ctx.session.postContent(kind, {
      epoch: ep,
      claimSeq: BigInt(ctx.standing.confirmedClaimSeq),
      personaSeed: ctx.identity.personaSeed0,
      entropy,
      ciphertext,
      objectId,
      targetHash,
      credential: makeReadToken(ctx),
    });
    await fetchBoardData({ force: true });
    return objectId;
  }

  async function publishPrivateReply({ post, body, attribution = AttributionMode.Handle, guard = null }) {
    const ctx = getContext();
    if (!ctx?.session || !ctx?.config || !ctx?.identity || !ctx?.standing?.confirmedClaimSeq) {
      throw new Error('Board session or verified claim is not ready.');
    }
    guard?.assertAllowed?.();
    const ep = BigInt(ctx.targetEpoch);
    const entropy = hexToBytes(ctx.vaultRecord.entropyHex);
    let recipientKemPub;
    if (post.anonKemPub) {
      recipientKemPub = decodeBase64(post.anonKemPub);
    } else {
      const recipientClaim = post.authorClaimSeq != null
        ? ctx.protocolState?.claims?.get(BigInt(post.authorClaimSeq))
        : null;
      if (!recipientClaim?.kemPubE) {
        throw new Error('Post author encryption key is unavailable.');
      }
      recipientKemPub = decodeBase64(recipientClaim.kemPubE);
    }
    const objectId = randomHex32();
    const isAnonSender = attribution === AttributionMode.Anonymous;
    const anonSender = isAnonSender
      ? deriveAnonEditKeypair({ entropy, deploymentId: ctx.config.deploymentId, epoch: ep, objectId })
      : null;
    const ciphertext = await sealPrivateReply({
      recipientKemPub,
      deploymentId: ctx.config.deploymentId,
      epoch: ep,
      objectId,
      postObjectId: post.objectId,
      body,
      ...(isAnonSender
        ? { anonSenderSeed: anonSender.seed }
        : {
          attribution,
          senderClaimSeq: ctx.standing.confirmedClaimSeq,
          personaSeed: ctx.identity.personaSeed0,
        }),
    });
    await ctx.session.postContent(BoardContentKind.Responses, {
      epoch: ep,
      claimSeq: BigInt(ctx.standing.confirmedClaimSeq),
      personaSeed: ctx.identity.personaSeed0,
      entropy,
      ciphertext,
      objectId,
      targetHash: post.objectId,
      credential: makeReadToken(ctx),
    });
    statusMessage = 'Private reply sent (end-to-end encrypted to the post author).';
  }

  function resolveModerationAuth(ctx) {
    if (ctx.admin?.isAdmin) {
      return { modOpts: { admin: ctx.admin.actor }, actorEd25519Seed: ctx.admin.actor.ed25519 };
    }
    if (ctx.moderator?.isActive && ctx.moderator?.actor) {
      return { modOpts: { moderator: ctx.moderator.actor }, actorEd25519Seed: ctx.moderator.actor.ed25519 };
    }
    throw new Error('Active administrator or moderator standing is required.');
  }

  async function toggleModerationHide({ objectKind, objectId, shouldHide }) {
    const ctx = getContext();
    if (!ctx?.session || !ctx?.identity) throw new Error('Session not ready');
    const ep = String(ctx.targetEpoch);
    const { modOpts } = resolveModerationAuth(ctx);
    await ctx.session.submitModeration({
      action: {
        kind: shouldHide ? 'HideObject' : 'UnhideObject',
        epoch: ep,
        object_kind: objectKind,
        object_id: objectId,
        reason: shouldHide ? 'hidden by moderator' : 'restored by moderator',
      },
      ...modOpts,
    });
    await ctx.runtime.sync();
    await fetchBoardData({ force: true });
  }

  async function toggleServerMute({ targetPersonaPkHex, targetClaimSeq, shouldMute }) {
    const ctx = getContext();
    if (!ctx?.session) throw new Error('Session not ready');
    const { modOpts } = resolveModerationAuth(ctx);
    const action = buildServerMuteAction({
      epoch: ctx.targetEpoch,
      targetPersonaPkHex,
      targetClaimSeq,
      op: shouldMute ? ServerMuteOp.Mute : ServerMuteOp.Unmute,
    });
    await ctx.session.submitModeration({ action, ...modOpts });
    await ctx.runtime.sync();
    statusMessage = shouldMute ? 'Handle muted by moderation.' : 'Handle unmuted by moderation.';
  }

  async function submitServerBan({ targetPersonaPkHex, targetClaimSeq }) {
    const ctx = getContext();
    if (!ctx?.session || !ctx?.protocolState) throw new Error('Session not ready');
    const claim = ctx.protocolState.claims?.get?.(BigInt(targetClaimSeq));
    if (!claim) throw new Error('Target claim is not present in verified state log.');
    const { modOpts, actorEd25519Seed } = resolveModerationAuth(ctx);
    const banSlotIndex = Array.isArray(ctx.protocolState.globalBans) ? ctx.protocolState.globalBans.length : 0;
    const action = buildBanHandleTagAction({
      deploymentId: ctx.config.deploymentId,
      epoch: ctx.targetEpoch,
      targetClaimSeq,
      targetTag: claim.tag,
      targetPersonaPkHex,
      banSlotIndex,
      actorEd25519Seed,
    });
    await ctx.session.submitModeration({ action, ...modOpts });
    await ctx.runtime.sync();
    statusMessage = 'Handle tag banned. Eviction takes effect at the next term rollover.';
  }

  function isOwnBoardItem(item, viewerPkHex, ctx) {
    if (item?.anonEditPkHex && ctx?.vaultRecord?.entropyHex && ctx?.config?.deploymentId) {
      try {
        const derived = deriveAnonEditKeypair({
          entropy: hexToBytes(ctx.vaultRecord.entropyHex),
          deploymentId: ctx.config.deploymentId,
          epoch: BigInt(item.epoch ?? ctx.targetEpoch),
          objectId: item.objectId,
        });
        return derived.publicKeyHex === item.anonEditPkHex;
      } catch {
        return false;
      }
    }
    const pk = item?.authorPkHex ?? item?.senderPkHex ?? '';
    return Boolean(pk && pk === viewerPkHex);
  }

  function buildAuthorControl({ item, viewerPkHex, mutedSet, ctx }) {
    const isAnon = item?.attribution === AttributionMode.Anonymous;
    const isSelf = isOwnBoardItem(item, viewerPkHex, ctx);
    if (isAnon) {
      return el('span', {
        className: 'outline-author-self',
        textContent: isSelf ? 'Anonymous (you)' : 'Anonymous',
      });
    }
    const pk = item.authorPkHex ?? item.senderPkHex ?? '';
    const label = formatAuthorLabel(item);
    const claimSeq = item.authorClaimSeq ?? item.senderClaimSeq ?? null;
    const protocolState = ctx?.protocolState ?? null;
    const targetModStatus = resolvePersonaModeratorStatus({ protocolState, personaPkHex: pk });
    const targetServerMuted = isServerMutedPersona({ protocolState, personaPkHex: pk });
    const displaySuffix = `${targetModStatus.isActive ? ' · mod' : ''}${targetServerMuted ? ' · muted' : ''}`;
    // Never expose self-targeted actions on the viewer's own handle.
    if (isSelf) {
      return el('span', { className: 'outline-author-self', textContent: `${label}${displaySuffix} (you)` });
    }
    const menuKey = `${item.objectId}:${pk}`;
    const isOpen = openHandleMenuKey === menuKey;
    const isMuted = mutedSet.has(pk);
    const viewerIsAdmin = Boolean(ctx?.admin?.isAdmin);
    const viewerIsMod = Boolean(ctx?.moderator?.isActive);
    const canSoloGov = viewerIsAdmin && Number(protocolState?.adminSet?.threshold_m ?? 1) === 1;
    const canServerModerateTarget = Boolean(
      claimSeq && (viewerIsAdmin || (viewerIsMod && !targetModStatus.isActive)),
    );

    const wrap = el('span', { className: 'handle-menu-wrap' }, [
      el('button', {
        type: 'button',
        className: 'handle-trigger',
        'aria-expanded': isOpen ? 'true' : 'false',
        textContent: `${label}${displaySuffix}`,
        onClick: ev => {
          ev.stopPropagation();
          openHandleMenuKey = isOpen ? null : menuKey;
          render();
        },
      }),
    ]);

    if (isOpen) {
      const menuItems = [
        el('span', { className: 'handle-menu-title', textContent: label }),
        onDirectMessage
          ? el('button', {
            type: 'button',
            role: 'menuitem',
            'aria-label': `Direct message ${label}`,
            textContent: 'Direct message',
            onClick: ev => {
              ev.stopPropagation();
              openHandleMenuKey = null;
              onDirectMessage(pk);
            },
          })
          : null,
        el('button', {
          type: 'button',
          role: 'menuitem',
          'aria-label': isMuted ? `Unmute ${label} locally` : `Mute ${label} locally`,
          textContent: isMuted ? 'Unmute (local)' : 'Mute (local)',
          onClick: ev => {
            ev.stopPropagation();
            openHandleMenuKey = null;
            void runBusy(isMuted ? `Unmuting ${label}…` : `Muting ${label}…`, async () => {
              await onToggleMute(pk, !isMuted);
            });
          },
        }),
      ];

      if (canSoloGov && targetModStatus.isAccepted) {
        menuItems.push(el('button', {
          type: 'button',
          role: 'menuitem',
          className: targetModStatus.isActive ? 'handle-menu-danger' : '',
          'aria-label': targetModStatus.isActive ? `Remove moderator ${label}` : `Appoint moderator ${label}`,
          textContent: targetModStatus.isActive ? 'Remove moderator' : 'Appoint moderator',
          onClick: ev => {
            ev.stopPropagation();
            openHandleMenuKey = null;
            const op = targetModStatus.isActive ? ModeratorRosterOp.Revoke : ModeratorRosterOp.Appoint;
            pendingConfirm = {
              key: `global`,
              title: targetModStatus.isActive ? `Remove moderator ${label}` : `Appoint moderator ${label}`,
              does: targetModStatus.isActive
                ? `Removes ${label} from the community moderator roster.`
                : `Grants ${label} community moderation permissions.`,
              confirmLabel: targetModStatus.isActive ? 'Remove moderator' : 'Appoint moderator',
              tone: targetModStatus.isActive ? ConfirmTone.Danger : ConfirmTone.Normal,
              run: () => runBusy(
                targetModStatus.isActive ? `Removing moderator ${label}…` : `Appointing moderator ${label}…`,
                async () => {
                  const nextRoster = buildNextModeratorRoster({
                    protocolState,
                    targetModPkHex: targetModStatus.acceptedModPkHex,
                    op,
                  });
                  await ctx.session.submitGovernance({
                    payload: { kind: 'SetModeratorRoster', moderators: nextRoster },
                    admins: [ctx.admin.actor],
                  });
                  await ctx.runtime.sync();
                  statusMessage = targetModStatus.isActive
                    ? `Removed moderator ${label}.`
                    : `Appointed ${label} as moderator.`;
                },
              ),
            };
            render();
          },
        }));
      }

      if (canServerModerateTarget) {
        menuItems.push(el('button', {
          type: 'button',
          role: 'menuitem',
          className: targetServerMuted ? '' : 'handle-menu-danger',
          'aria-label': targetServerMuted ? `Server unmute ${label}` : `Server mute ${label}`,
          textContent: targetServerMuted ? 'Server unmute' : 'Server mute',
          onClick: ev => {
            ev.stopPropagation();
            openHandleMenuKey = null;
            pendingConfirm = {
              key: `global`,
              title: targetServerMuted ? `Server unmute ${label}` : `Server mute ${label}`,
              does: targetServerMuted
                ? `Publishes a signed UnmutePersona leaf for ${label}.`
                : `Publishes a signed MutePersona leaf for ${label} visible to all members.`,
              confirmLabel: targetServerMuted ? 'Confirm unmute' : 'Confirm server mute',
              tone: targetServerMuted ? ConfirmTone.Normal : ConfirmTone.Danger,
              run: () => runBusy(
                targetServerMuted ? `Unmuting ${label}…` : `Muting ${label}…`,
                () => toggleServerMute({
                  targetPersonaPkHex: pk,
                  targetClaimSeq: claimSeq,
                  shouldMute: !targetServerMuted,
                }),
              ),
            };
            render();
          },
        }));
        menuItems.push(el('button', {
          type: 'button',
          role: 'menuitem',
          className: 'handle-menu-danger',
          'aria-label': `Ban ${label}`,
          textContent: 'Ban member',
          onClick: ev => {
            ev.stopPropagation();
            openHandleMenuKey = null;
            pendingConfirm = {
              key: `global`,
              title: `Ban ${label}`,
              does: `Publishes a cryptographic BanHandleTag leaf for ${label}. They will be excluded from the next term’s roll and receive zero future community keys.`,
              finalNote: 'Reversing a ban requires an administrator quorum RevokeBan governance action.',
              confirmLabel: `Ban ${label}`,
              tone: ConfirmTone.Danger,
              run: () => runBusy(
                `Banning ${label}…`,
                () => submitServerBan({ targetPersonaPkHex: pk, targetClaimSeq: claimSeq }),
              ),
            };
            render();
          },
        }));
      }

      wrap.appendChild(el('span', { className: 'handle-menu', role: 'menu' }, menuItems));
    }
    return wrap;
  }

  function buildInlineComposer({ mode, post, comment = null, categories, linkPolicy, disabled }) {
    const isPostEdit = mode === 'edit_post';
    const isCommentEdit = mode === 'edit_comment';
    const isPrivateReply = mode === 'private_reply';

    const subjectInput = isPostEdit
      ? el('input', {
        type: 'text',
        maxlength: String(MAX_SUBJECT_LEN),
        placeholder: 'Subject',
      })
      : null;
    if (subjectInput) subjectInput.value = post.subject;

    const categorySelect = isPostEdit
      ? el('select', {}, categories.map(cat => {
        const opt = el('option', { value: cat, textContent: cat });
        if (cat === post.category) opt.selected = true;
        return opt;
      }))
      : null;

    const bodyInput = el('textarea', {
      rows: '3',
      maxlength: String(MAX_BODY_LEN),
      placeholder: isPrivateReply
        ? `Private reply to ${formatAuthorLabel(post)} (readable only by the post author)…`
        : (isPostEdit || isCommentEdit ? 'Update text…' : 'Write a reply (plain text, end-to-end encrypted)…'),
    });
    if (isPostEdit) bodyInput.value = post.body;
    else if (isCommentEdit && comment) bodyInput.value = comment.body;

    const ctxForReply = getContext();
    const replySettings = getCommunitySettings() ?? defaultCommunitySettings(ctxForReply?.config);
    const replyAllowAnon = isPrivateReply && replySettings.postingPolicy === PostingPolicy.AllowAnonymous;
    const replyAttrSelect = replyAllowAnon
      ? el('select', { id: 'private-reply-attribution', disabled }, [
        el('option', {
          value: AttributionMode.Handle,
          textContent: (ctxForReply?.view?.handle || ctxForReply?.vaultRecord?.handle)
            ? `@${ctxForReply.view?.handle || ctxForReply.vaultRecord?.handle}`
            : 'Your handle',
        }),
        el('option', { value: AttributionMode.Anonymous, textContent: 'No handle (anonymous)' }),
      ])
      : null;

    const submitLabel = isPostEdit
      ? 'Save post edit'
      : (isCommentEdit ? 'Save reply edit' : (isPrivateReply ? 'Send private reply' : 'Post reply'));

    const actionsRow = el('div', { className: 'actions' }, [
      el('button', {
        type: 'button',
        className: 'compact',
        disabled,
        textContent: submitLabel,
        onClick: () => void runBusy(
          isPrivateReply ? 'Encrypting private reply (X-Wing) & proving membership…' : 'Generating membership proof & encrypting…',
          async () => {
            if (isPrivateReply) {
              await publishPrivateReply({
                post,
                body: bodyInput.value,
                attribution: replyAttrSelect ? replyAttrSelect.value : AttributionMode.Handle,
                guard,
              });
            } else if (isPostEdit) {
              await publishBoardOp({
                kind: BoardContentKind.Board,
                op: BoardOp.EditPost,
                anonTargetObjectId: post.anonEditPkHex ? post.objectId : null,
                fields: {
                  targetObjectId: post.objectId,
                  subject: subjectInput.value,
                  category: categorySelect.value,
                  body: bodyInput.value,
                },
                guard,
              });
            } else if (isCommentEdit && comment) {
              await publishBoardOp({
                kind: BoardContentKind.Comments,
                op: BoardOp.EditComment,
                targetHash: post.objectId,
                fields: {
                  targetObjectId: comment.objectId,
                  body: bodyInput.value,
                },
                guard,
              });
            } else {
              await publishBoardOp({
                kind: BoardContentKind.Comments,
                op: BoardOp.CreateComment,
                targetHash: post.objectId,
                fields: {
                  body: bodyInput.value,
                  parentCommentId: comment ? comment.objectId : null,
                },
                guard,
              });
            }
            activeInline = null;
          },
        ),
      }),
      el('button', {
        type: 'button',
        className: 'ghost compact',
        disabled,
        textContent: 'Cancel',
        onClick: () => {
          activeInline = null;
          render();
        },
      }),
    ]);

    const container = el('div', { className: 'inline-composer stack' }, [
      isPostEdit ? el('div', { className: 'compose-grid' }, [subjectInput, categorySelect]) : null,
      replyAttrSelect ? el('label', {}, ['Reply as', replyAttrSelect]) : null,
      bodyInput,
      actionsRow,
    ]);

    const guard = attachLinkGuard({
      container,
      fields: [subjectInput, bodyInput],
      policy: linkPolicy,
      surface: isPrivateReply ? LinkSurface.Message : LinkSurface.Board,
      insertBefore: actionsRow,
    });

    return container;
  }

  function buildCommentNode({ post, comment, viewerPkHex, isModerator, mutedSet, categories, linkPolicy, disabled, ctx }) {
    const itemCursorKey = `comment:${comment.objectId}`;
    const isCursor = cursorKey === itemCursorKey;
    const depthClass = `depth-${Math.max(0, Math.min(6, Number(comment.depth) || 0))}`;

    if (comment.visibility === BoardVisibility.DeletedByAuthor) {
      return el('div', { className: `comment-item ${depthClass}` }, [
        el('span', { className: 'deleted-comment', textContent: '[deleted by author]' }),
      ]);
    }
    if (comment.visibility === BoardVisibility.HiddenByMod) {
      return el('div', { className: `comment-item ${depthClass}` }, [
        el('div', { className: 'outline-footer' }, [
          el('span', { className: 'outline-meta', textContent: '[hidden by moderator]' }),
          isModerator
            ? el('button', {
              type: 'button',
              disabled,
              textContent: 'Unhide',
              onClick: () => {
                pendingConfirm = {
                  key: `comment:${comment.objectId}`,
                  title: 'Restore hidden reply',
                  does: 'Makes this reply visible to members again.',
                  confirmLabel: 'Restore reply',
                  tone: ConfirmTone.Normal,
                  run: () => runBusy('Restoring comment…', () => toggleModerationHide({
                    objectKind: 'Comment',
                    objectId: comment.objectId,
                    shouldHide: false,
                  })),
                };
                render();
              },
            })
            : null,
        ]),
        pendingConfirm?.key === `comment:${comment.objectId}`
          ? buildInlineConfirmCard({
            ...pendingConfirm,
            disabled,
            onConfirm: () => { const fn = pendingConfirm.run; pendingConfirm = null; void fn(); },
            onCancel: () => { pendingConfirm = null; render(); },
          })
          : null,
      ]);
    }
    if (comment.visibility === BoardVisibility.MutedByViewer) {
      return el('div', { className: `comment-item ${depthClass}` }, [
        el('div', { className: 'outline-footer' }, [
          el('span', { className: 'outline-meta' }, [
            '[muted] ',
            buildAuthorControl({ item: comment, viewerPkHex, mutedSet, ctx }),
          ]),
        ]),
      ]);
    }

    const isExpanded = expandedComments.has(comment.objectId);
    const isOwn = comment.authorPkHex === viewerPkHex;
    const isReplying = activeInline?.kind === 'reply_comment' && activeInline.targetId === comment.objectId;
    const isEditing = activeInline?.kind === 'edit_comment' && activeInline.targetId === comment.objectId;

    const itemEl = el('div', {
      className: `comment-item ${depthClass}${isExpanded ? ' is-expanded' : ''}${isCursor ? ' is-cursor' : ''}`,
    }, [
      el('button', {
        type: 'button',
        className: 'outline-toggle comment-toggle',
        'data-cursor-key': itemCursorKey,
        'aria-expanded': isExpanded ? 'true' : 'false',
        onClick: () => {
          cursorKey = itemCursorKey;
          if (isExpanded) expandedComments.delete(comment.objectId);
          else expandedComments.add(comment.objectId);
          render();
        },
      }, [
        el('span', { className: 'comment-author', textContent: formatAuthorLabel(comment) }),
        !isExpanded ? el('span', { className: 'comment-preview', textContent: comment.body.replace(/\s+/gu, ' ') }) : null,
        el('span', { className: 'post-meta', textContent: formatTimestamp(comment.createdAt) }),
      ]),
    ]);

    const isArchivedTerm = Boolean(post.isArchivedTerm);
    if (isExpanded) {
      itemEl.appendChild(el('p', { className: 'outline-body', textContent: comment.body }));
      const footerActions = [
        el('span', { className: 'outline-meta' }, [
          buildAuthorControl({ item: comment, viewerPkHex, mutedSet, ctx }),
          comment.editedAt ? ' · edited' : '',
        ]),
      ];
      if (!isArchivedTerm) {
        footerActions.push(el('button', {
          type: 'button',
          disabled,
          textContent: 'Reply',
          onClick: () => {
            activeInline = { kind: 'reply_comment', postId: post.objectId, targetId: comment.objectId };
            render();
          },
        }));
      }
      if (isOwn && !isArchivedTerm) {
        footerActions.push(
          el('button', {
            type: 'button',
            disabled,
            textContent: 'Edit',
            onClick: () => {
              activeInline = { kind: 'edit_comment', postId: post.objectId, targetId: comment.objectId };
              render();
            },
          }),
          el('button', {
            type: 'button',
            disabled,
            textContent: 'Delete',
            onClick: () => {
              pendingConfirm = {
                key: `comment:${comment.objectId}`,
                title: 'Delete reply',
                does: 'Marks this reply as deleted for all members.',
                finalNote: 'This cannot be undone.',
                confirmLabel: 'Delete reply',
                tone: ConfirmTone.Danger,
                run: () => runBusy('Deleting reply…', async () => {
                  await publishBoardOp({
                    kind: BoardContentKind.Comments,
                    op: BoardOp.DeleteComment,
                    targetHash: post.objectId,
                    fields: { targetObjectId: comment.objectId },
                  });
                }),
              };
              render();
            },
          }),
        );
      }
      if (isModerator && !isArchivedTerm) {
        footerActions.push(el('button', {
          type: 'button',
          disabled,
          textContent: 'Hide',
          onClick: () => {
            pendingConfirm = {
              key: `comment:${comment.objectId}`,
              title: 'Hide reply',
              does: 'Hides this reply from the board for all members via a signed moderation leaf.',
              confirmLabel: 'Hide reply',
              tone: ConfirmTone.Danger,
              run: () => runBusy('Hiding reply…', () => toggleModerationHide({
                objectKind: 'Comment',
                objectId: comment.objectId,
                shouldHide: true,
              })),
            };
            render();
          },
        }));
      }
      itemEl.appendChild(el('div', { className: 'outline-footer' }, footerActions));

      if (pendingConfirm?.key === `comment:${comment.objectId}`) {
        itemEl.appendChild(buildInlineConfirmCard({
          ...pendingConfirm,
          disabled,
          onConfirm: () => { const fn = pendingConfirm.run; pendingConfirm = null; void fn(); },
          onCancel: () => { pendingConfirm = null; render(); },
        }));
      }

      if (isReplying || isEditing) {
        itemEl.appendChild(buildInlineComposer({
          mode: isEditing ? 'edit_comment' : 'reply_comment',
          post,
          comment,
          categories,
          linkPolicy,
          disabled,
        }));
      }
    }
    return itemEl;
  }

  function buildPostNode({ post, viewerPkHex, isModerator, mutedSet, categories, linkPolicy, disabled, ctx }) {
    const itemCursorKey = `post:${post.objectId}`;
    const isCursor = cursorKey === itemCursorKey;

    if (post.visibility === BoardVisibility.DeletedByAuthor) {
      return el('article', { className: 'board-item' }, [
        el('span', { className: 'deleted-comment', textContent: '[post deleted by author]' }),
      ]);
    }
    if (post.visibility === BoardVisibility.HiddenByMod) {
      return el('article', { className: 'board-item' }, [
        el('div', { className: 'outline-footer outline-footer-flush' }, [
          el('span', { className: 'outline-meta', textContent: '[post hidden by moderator]' }),
          isModerator
            ? el('button', {
              type: 'button',
              disabled,
              textContent: 'Unhide',
              onClick: () => {
                pendingConfirm = {
                  key: `post:${post.objectId}`,
                  title: 'Restore hidden post',
                  does: 'Makes this post visible to members again.',
                  confirmLabel: 'Restore post',
                  tone: ConfirmTone.Normal,
                  run: () => runBusy('Restoring post…', () => toggleModerationHide({
                    objectKind: 'Post',
                    objectId: post.objectId,
                    shouldHide: false,
                  })),
                };
                render();
              },
            })
            : null,
        ]),
        pendingConfirm?.key === `post:${post.objectId}`
          ? buildInlineConfirmCard({
            ...pendingConfirm,
            disabled,
            onConfirm: () => { const fn = pendingConfirm.run; pendingConfirm = null; void fn(); },
            onCancel: () => { pendingConfirm = null; render(); },
          })
          : null,
      ]);
    }
    if (post.visibility === BoardVisibility.MutedByViewer) {
      return el('article', { className: 'board-item' }, [
        el('div', { className: 'outline-footer outline-footer-flush' }, [
          el('span', { className: 'outline-meta' }, [
            'Muted post by ',
            buildAuthorControl({ item: post, viewerPkHex, mutedSet, ctx }),
          ]),
        ]),
      ]);
    }

    const isExpanded = expandedPosts.has(post.objectId);
    const isOwn = isOwnBoardItem(post, viewerPkHex, ctx);
    const isArchivedTerm = Boolean(post.isArchivedTerm);
    const isReplying = activeInline?.kind === 'reply_post' && activeInline.postId === post.objectId;
    const isEditing = activeInline?.kind === 'edit_post' && activeInline.postId === post.objectId;
    const isPrivateReplying = activeInline?.kind === 'private_reply' && activeInline.postId === post.objectId;

    const article = el('article', {
      className: `board-item${isExpanded ? ' is-expanded' : ''}${isCursor ? ' is-cursor' : ''}`,
    }, [
      el('button', {
        type: 'button',
        className: 'outline-toggle post-toggle',
        'data-cursor-key': itemCursorKey,
        'aria-expanded': isExpanded ? 'true' : 'false',
        onClick: () => {
          cursorKey = itemCursorKey;
          if (isExpanded) expandedPosts.delete(post.objectId);
          else {
            expandedPosts.add(post.objectId);
            for (const c of post.comments) expandedComments.add(c.objectId);
          }
          render();
        },
      }, [
        el('span', { className: 'post-subject' }, [
          el('strong', { textContent: post.subject }),
          el('span', {
            className: 'reply-count',
            textContent: post.visibleReplyCount > 0 ? `[${post.visibleReplyCount}]` : '',
          }),
        ]),
        el('span', {
          className: 'post-meta',
          textContent: `${isArchivedTerm ? `Term ${post.epoch} · ` : ''}${post.category} · ${formatAuthorLabel(post)} · ${formatTimestamp(post.createdAt)}`,
        }),
      ]),
    ]);

    if (isExpanded) {
      article.appendChild(el('p', { className: 'outline-body', textContent: post.body }));
      const footerActions = [
        el('span', { className: 'outline-meta' }, [
          buildAuthorControl({ item: post, viewerPkHex, mutedSet, ctx }),
          ` · ${post.category}`,
          isArchivedTerm ? ` · Term ${post.epoch} (archive)` : '',
          post.editedAt ? ' · edited' : '',
        ]),
      ];
      if (!isArchivedTerm) {
        footerActions.push(el('button', {
          type: 'button',
          disabled,
          textContent: 'Reply',
          onClick: () => {
            activeInline = { kind: 'reply_post', postId: post.objectId };
            render();
          },
        }));
      }
      if (!isOwn && !isArchivedTerm) {
        footerActions.push(el('button', {
          type: 'button',
          disabled,
          textContent: 'Private reply',
          onClick: () => {
            activeInline = { kind: 'private_reply', postId: post.objectId };
            render();
          },
        }));
      }
      if (isOwn && !isArchivedTerm) {
        footerActions.push(
          el('button', {
            type: 'button',
            disabled,
            textContent: 'Edit',
            onClick: () => {
              activeInline = { kind: 'edit_post', postId: post.objectId };
              render();
            },
          }),
          el('button', {
            type: 'button',
            disabled,
            textContent: 'Delete',
            onClick: () => {
              pendingConfirm = {
                key: `post:${post.objectId}`,
                title: 'Delete post',
                does: 'Marks this post as deleted for all members.',
                finalNote: 'This cannot be undone.',
                confirmLabel: 'Delete post',
                tone: ConfirmTone.Danger,
                run: () => runBusy('Deleting post…', async () => {
                  await publishBoardOp({
                    kind: BoardContentKind.Board,
                    op: BoardOp.DeletePost,
                    anonTargetObjectId: post.anonEditPkHex ? post.objectId : null,
                    fields: { targetObjectId: post.objectId },
                  });
                }),
              };
              render();
            },
          }),
        );
      }
      if (isModerator && !isArchivedTerm) {
        footerActions.push(el('button', {
          type: 'button',
          disabled,
          textContent: 'Hide',
          onClick: () => {
            pendingConfirm = {
              key: `post:${post.objectId}`,
              title: 'Hide post',
              does: 'Hides this post from the board for all members via a signed moderation leaf.',
              confirmLabel: 'Hide post',
              tone: ConfirmTone.Danger,
              run: () => runBusy('Hiding post…', () => toggleModerationHide({
                objectKind: 'Post',
                objectId: post.objectId,
                shouldHide: true,
              })),
            };
            render();
          },
        }));
      }
      article.appendChild(el('div', { className: 'outline-footer' }, footerActions));

      if (pendingConfirm?.key === `post:${post.objectId}`) {
        article.appendChild(buildInlineConfirmCard({
          ...pendingConfirm,
          disabled,
          onConfirm: () => { const fn = pendingConfirm.run; pendingConfirm = null; void fn(); },
          onCancel: () => { pendingConfirm = null; render(); },
        }));
      }

      if (isReplying || isEditing || isPrivateReplying) {
        article.appendChild(buildInlineComposer({
          mode: isEditing ? 'edit_post' : (isPrivateReplying ? 'private_reply' : 'reply_post'),
          post,
          categories,
          linkPolicy,
          disabled,
        }));
      }

      if (post.comments.length > 0) {
        article.appendChild(el('div', { className: 'thread-rail' }, post.comments.map(comment => (
          buildCommentNode({ post, comment, viewerPkHex, isModerator, mutedSet, categories, linkPolicy, disabled, ctx })
        ))));
      }
    }

    return article;
  }

  function syncCursorHighlight(scroll = false) {
    if (!rootEl) return [];
    const toggles = [...rootEl.querySelectorAll('.outline-toggle[data-cursor-key]')];
    for (const toggle of toggles) {
      const isActive = toggle.dataset.cursorKey === cursorKey;
      toggle.parentElement?.classList.toggle('is-cursor', isActive);
      if (isActive && scroll) toggle.parentElement?.scrollIntoView({ block: 'nearest' });
    }
    return toggles;
  }

  function moveCursor(move) {
    if (!rootEl) return;
    const toggles = [...rootEl.querySelectorAll('.outline-toggle[data-cursor-key]')];
    const current = toggles.findIndex(t => t.dataset.cursorKey === cursorKey);
    const next = nextOutlineIndex(toggles.length, current, move);
    if (next < 0) return;
    cursorKey = toggles[next].dataset.cursorKey;
    syncCursorHighlight(true);
  }

  function activeCursorToggle() {
    if (!rootEl) return null;
    const toggles = [...rootEl.querySelectorAll('.outline-toggle[data-cursor-key]')];
    if (!toggles.length) return null;
    const found = toggles.find(t => t.dataset.cursorKey === cursorKey);
    if (found) return found;
    cursorKey = toggles[0].dataset.cursorKey;
    syncCursorHighlight(true);
    return toggles[0];
  }

  function clickCursorFooterAction(label) {
    const toggle = activeCursorToggle();
    const container = toggle?.parentElement;
    if (!container) return;
    const match = [...container.querySelectorAll(':scope > .outline-footer button')]
      .find(btn => btn.textContent === label);
    match?.click();
  }

  function onKeyDown(ev) {
    if (!active || ev.metaKey || ev.ctrlKey || ev.altKey) return;
    if (ev.key === 'Escape') {
      pendingG = false;
      clearTimeout(pendingGTimer);
      if (openHandleMenuKey || activeInline || pendingConfirm || showComposer || showShortcuts) {
        openHandleMenuKey = null;
        activeInline = null;
        pendingConfirm = null;
        showComposer = false;
        showShortcuts = false;
        render();
      }
      return;
    }
    if (isTypingTarget(ev.target)) return;

    if (ev.key === 'g') {
      ev.preventDefault();
      if (pendingG) {
        pendingG = false;
        clearTimeout(pendingGTimer);
        moveCursor('first');
      } else {
        pendingG = true;
        clearTimeout(pendingGTimer);
        pendingGTimer = window.setTimeout(() => { pendingG = false; }, 800);
      }
      return;
    }
    pendingG = false;
    clearTimeout(pendingGTimer);

    switch (ev.key) {
      case '?':
        ev.preventDefault();
        showShortcuts = !showShortcuts;
        render();
        break;
      case 'j':
      case 'ArrowDown':
        ev.preventDefault();
        moveCursor('down');
        break;
      case 'k':
      case 'ArrowUp':
        ev.preventDefault();
        moveCursor('up');
        break;
      case 'G':
        ev.preventDefault();
        moveCursor('last');
        break;
      case 'o':
      case 'l':
      case 'Enter': {
        if (ev.key === 'Enter' && ev.target instanceof Element && ev.target.closest('button, a')) return;
        const toggle = activeCursorToggle();
        if (!toggle) return;
        if (ev.key === 'l' && toggle.getAttribute('aria-expanded') === 'true') return;
        ev.preventDefault();
        toggle.click();
        break;
      }
      case 'h': {
        const toggle = activeCursorToggle();
        if (toggle && toggle.getAttribute('aria-expanded') === 'true') {
          ev.preventDefault();
          toggle.click();
        }
        break;
      }
      case 'r': {
        ev.preventDefault();
        const toggle = activeCursorToggle();
        if (!toggle) return;
        if (toggle.getAttribute('aria-expanded') !== 'true') toggle.click();
        clickCursorFooterAction('Reply');
        break;
      }
      case 'e': {
        ev.preventDefault();
        const toggle = activeCursorToggle();
        if (!toggle) return;
        if (toggle.getAttribute('aria-expanded') !== 'true') toggle.click();
        clickCursorFooterAction('Edit');
        break;
      }
      case 'n':
        ev.preventDefault();
        showComposer = !showComposer;
        render();
        if (showComposer) rootEl?.querySelector('#composer-subject')?.focus?.();
        break;
      case 'R':
        ev.preventDefault();
        void fetchBoardData({ force: true });
        break;
      default:
        break;
    }
  }

  function onDocumentClick(ev) {
    if (!openHandleMenuKey) return;
    if (ev.target instanceof Element && ev.target.closest('.handle-menu-wrap')) return;
    openHandleMenuKey = null;
    render();
  }

  document.addEventListener('keydown', onKeyDown);
  document.addEventListener('click', onDocumentClick);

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
    const categories = Array.isArray(ctx.config.categories) && ctx.config.categories.length > 0
      ? ctx.config.categories
      : ['General'];
    const linkPolicy = ctx.config.links === LinkPolicy.Disallow ? LinkPolicy.Disallow : LinkPolicy.Plain;
    const viewerPkHex = ctx.identity?.personaPk0Hex ?? '';
    const isModerator = Boolean(ctx.admin?.isAdmin || ctx.moderator?.isActive);
    const mutedSet = new Set(ctx.vaultRecord?.mutedPks ?? []);
    const threads = epochBatches
      .flatMap(batch => projectBoardThreads({
        postItems: batch.postItems,
        commentItems: batch.commentItems,
        mutedPks: mutedSet,
        categoryFilter: selectedCategory,
      }).map(thread => ({
        ...thread,
        epoch: batch.epoch,
        isArchivedTerm: batch.isArchivedTerm,
      })))
      .sort((a, b) => (b.createdAt - a.createdAt) || b.objectId.localeCompare(a.objectId));
    const postSubjectById = new Map(threads.map(t => [t.objectId, t.subject]));

    const children = [
      el('div', { className: 'view-head' }, [
        el('div', {}, [
          el('span', { className: 'eyebrow', textContent: `01 / Among members · Term ${ctx.targetEpoch}` }),
          el('h2', { textContent: 'Boards' }),
        ]),
        el('div', { className: 'view-actions' }, [
          el('button', {
            id: 'btn-new-post',
            type: 'button',
            'aria-expanded': showComposer ? 'true' : 'false',
            disabled,
            textContent: showComposer ? 'Close composer' : '+ New post',
            onClick: () => {
              showComposer = !showComposer;
              render();
              if (showComposer) rootEl?.querySelector('#composer-subject')?.focus?.();
            },
          }),
          el('button', {
            id: 'btn-toggle-shortcuts',
            type: 'button',
            className: 'ghost compact',
            'aria-expanded': showShortcuts ? 'true' : 'false',
            title: 'Keyboard shortcuts (?)',
            textContent: '? Keys',
            onClick: () => {
              showShortcuts = !showShortcuts;
              render();
            },
          }),
          el('button', {
            id: 'btn-refresh-board',
            type: 'button',
            className: 'ghost compact',
            disabled,
            textContent: 'Refresh',
            onClick: () => void fetchBoardData({ force: true }),
          }),
        ]),
      ]),
    ];

    const effectiveSettings = getCommunitySettings() ?? defaultCommunitySettings(ctx.config);
    const allowAnon = effectiveSettings.postingPolicy === PostingPolicy.AllowAnonymous;
    const viewerHandle = ctx.view?.handle || ctx.vaultRecord?.handle || null;
    const hasHandle = Boolean(viewerHandle);
    const canPublishPosts = allowAnon || hasHandle;
    const maxTabNum = ctx.config.features?.jobs ? '6' : (ctx.admin?.isAdmin ? '5' : '4');

    if (showShortcuts) {
      children.push(el('div', { className: 'shortcuts-drawer', role: 'note' }, [
        el('code', { textContent: 'j' }), '/', el('code', { textContent: 'k' }), ' move · ',
        el('code', { textContent: 'o' }), '/', el('code', { textContent: 'Enter' }), ' toggle · ',
        el('code', { textContent: 'h' }), ' collapse · ',
        el('code', { textContent: 'r' }), ' reply · ',
        el('code', { textContent: 'e' }), ' edit · ',
        el('code', { textContent: 'n' }), ' new post · ',
        el('code', { textContent: 'gg' }), '/', el('code', { textContent: 'G' }), ' top/bottom · ',
        el('code', { textContent: 'R' }), ' refresh · ',
        el('code', { textContent: '1' }), '–', el('code', { textContent: maxTabNum }), ' tabs · ',
        el('code', { textContent: 'Esc' }), ' close',
      ]));
    }

    // Dismissible community notice (MOTD) from live encrypted settings or config.motd
    const motdText = typeof effectiveSettings.motd === 'string' ? effectiveSettings.motd.trim() : '';
    if (motdText) {
      let dismissed = false;
      let dismissKey = null;
      try {
        dismissKey = motdDismissalKey(ctx.config.deploymentId, motdText);
        dismissed = localStorage.getItem(dismissKey) === '1';
      } catch {
        dismissed = false;
      }
      if (!dismissed) {
        children.push(el('aside', { id: 'board-motd', className: 'motd-banner', 'aria-label': 'Community notice' }, [
          el('div', { className: 'motd-head' }, [
            el('span', { className: 'eyebrow', textContent: 'Notice' }),
            el('button', {
              id: 'board-motd-dismiss',
              type: 'button',
              className: 'ghost compact',
              textContent: 'Dismiss',
              onClick: () => {
                if (dismissKey) {
                  try { localStorage.setItem(dismissKey, '1'); } catch { /* Ignore unavailable localStorage. */ }
                }
                render();
              },
            }),
          ]),
          el('p', { id: 'board-motd-body', className: 'motd-body', textContent: motdText }),
        ]));
      }
    }

    // Handle onboarding nudge when viewer has not claimed a @handle yet
    if (!hasHandle) {
      children.push(el('section', { id: 'handle-onboarding-banner', className: 'card handle-onboarding', 'aria-live': 'polite' }, [
        el('div', { className: 'panel-body field-row' }, [
          el('p', {
            className: 'hint',
            textContent: allowAnon
              ? 'You have not chosen a @handle yet. Claim one in Membership to post under a handle, or post as “No handle”.'
              : 'Choose a @handle in Membership before posting on Boards.',
          }),
          onOpenMembership
            ? el('button', {
              id: 'board-claim-handle-cta',
              type: 'button',
              className: 'secondary compact',
              textContent: 'Choose @handle',
              onClick: () => onOpenMembership(),
            })
            : null,
        ]),
      ]));
    }

    if (pendingConfirm?.key === 'global') {
      children.push(buildInlineConfirmCard({
        ...pendingConfirm,
        disabled,
        onConfirm: () => { const fn = pendingConfirm.run; pendingConfirm = null; void fn(); },
        onCancel: () => { pendingConfirm = null; render(); },
      }));
    }

    if (statusMessage) {
      children.push(el('p', { className: 'notice', role: 'status', textContent: statusMessage }));
    }
    if (errorMessage) {
      children.push(el('p', { className: 'notice error', role: 'alert', textContent: errorMessage }));
    }
    if (busyMessage) {
      children.push(buildStatusRow(busyMessage));
    } else if (loading) {
      children.push(buildStatusRow('Decrypting & verifying board posts…'));
    }

    if (showComposer) {
      const subjectInput = el('input', {
        id: 'composer-subject',
        type: 'text',
        maxlength: String(MAX_SUBJECT_LEN),
        placeholder: 'Clear, scannable subject line',
      });
      const categorySelect = el('select', { id: 'composer-category' }, categories.map(cat => (
        el('option', { value: cat, textContent: cat })
      )));
      if (selectedCategory && categories.includes(selectedCategory)) {
        categorySelect.value = selectedCategory;
      }
      const bodyInput = el('textarea', {
        id: 'composer-body',
        rows: '5',
        maxlength: String(MAX_BODY_LEN),
        placeholder: 'Write your post (plain text, end-to-end encrypted)',
      });
      const attrSelect = allowAnon
        ? el('select', { id: 'post-attribution', disabled }, [
          ...(hasHandle
            ? [el('option', { value: AttributionMode.Handle, textContent: `@${viewerHandle}` })]
            : []),
          el('option', { value: AttributionMode.Anonymous, textContent: 'No handle (anonymous)' }),
        ])
        : null;
      const actionsRow = el('div', { className: 'actions' }, [
        el('button', {
          id: 'btn-submit-post',
          type: 'button',
          disabled: disabled || !canPublishPosts,
          textContent: 'Publish post',
          onClick: () => void runBusy('Generating membership proof & encrypting post…', async () => {
            const isAnonPost = attrSelect?.value === AttributionMode.Anonymous;
            const newId = await publishBoardOp({
              kind: BoardContentKind.Board,
              op: BoardOp.CreatePost,
              anonymous: isAnonPost,
              fields: {
                subject: subjectInput.value,
                category: categorySelect.value,
                body: bodyInput.value,
              },
              guard: composeGuard,
            });
            expandedPosts.add(newId);
            cursorKey = `post:${newId}`;
            showComposer = false;
          }),
        }),
      ]);
      const bodyContainer = el('div', { className: 'panel-body stack' }, [
        el('div', { className: 'compose-grid' }, [
          el('label', {}, ['Title', subjectInput]),
          el('label', {}, ['Category', categorySelect]),
        ]),
        attrSelect ? el('label', {}, ['Post as', attrSelect]) : null,
        !canPublishPosts
          ? el('p', { id: 'post-policy-note', className: 'hint', textContent: 'A @handle is required to post in this community. Claim one in Membership first.' })
          : null,
        el('label', {}, ['Post', bodyInput]),
        actionsRow,
        el('p', {
          className: 'hint audience',
          textContent: 'Readable by every member of this term. The server stores only ciphertext and verifies zero-knowledge membership proofs.',
        }),
      ]);
      const composeGuard = attachLinkGuard({
        container: bodyContainer,
        fields: [subjectInput, bodyInput],
        policy: linkPolicy,
        surface: LinkSurface.Board,
        insertBefore: actionsRow,
      });

      children.push(el('section', { className: 'compose-panel' }, [
        el('div', { className: 'panel-head' }, [
          el('h3', { textContent: 'New post' }),
          el('button', {
            type: 'button',
            className: 'ghost compact',
            textContent: 'Close',
            onClick: () => {
              showComposer = false;
              render();
            },
          }),
        ]),
        bodyContainer,
      ]));
    }

    // Category filter bar
    children.push(el('div', { className: 'filter-bar' }, [
      el('div', { className: 'filters', role: 'group', 'aria-label': 'Filter by category' }, [
        el('button', {
          type: 'button',
          'aria-pressed': selectedCategory === null ? 'true' : 'false',
          textContent: 'All',
          onClick: () => {
            selectedCategory = null;
            render();
          },
        }),
        ...categories.map(cat => el('button', {
          type: 'button',
          'aria-pressed': selectedCategory === cat ? 'true' : 'false',
          textContent: cat,
          onClick: () => {
            selectedCategory = cat;
            render();
          },
        })),
      ]),
    ]));

    // Board outline frame
    const outlineChildren = threads.length > 0
      ? threads.map(post => buildPostNode({ post, viewerPkHex, isModerator, mutedSet, categories, linkPolicy, disabled, ctx }))
      : [el('p', {
        className: 'hint',
        textContent: loading
          ? 'Loading encrypted threads…'
          : (selectedCategory ? `No posts in ${selectedCategory} yet.` : 'No posts yet. Click "+ New post" (or press n) to start the first thread.'),
      })];

    children.push(el('section', { className: 'board-frame' }, [
      el('div', { className: 'board-head', 'aria-hidden': 'true' }, [
        el('span', { className: 'eyebrow', textContent: 'Subject' }),
        el('span', { className: 'eyebrow', textContent: 'Category · Author' }),
      ]),
      el('div', { className: 'board-outline' }, outlineChildren),
    ]));

    // Private replies to your posts (v1 parity card with unread indicator)
    const { unreadCount: unreadRepliesCount, unreadIds: unreadReplyIds } = countUnreadPrivateReplies({
      privateReplies,
      seenReplyIds: ctx.vaultRecord?.seenReplyIds ?? [],
    });
    updateBoardBadge();

    const responseNodes = privateReplies.length > 0
      ? privateReplies.map(reply => el('div', { className: 'feed-item' }, [
        el('h3', {
          textContent: `${unreadReplyIds.has(reply.objectId) ? '● ' : ''}Re: ${postSubjectById.get(reply.postObjectId) ?? 'Your post'}`,
        }),
        el('p', { className: 'outline-body outline-body-compact', textContent: reply.body }),
        el('div', { className: 'outline-footer outline-footer-tight' }, [
          el('span', { className: 'outline-meta' }, [
            'From ',
            buildAuthorControl({ item: reply, viewerPkHex, mutedSet, ctx }),
            ` · ${formatTimestamp(reply.createdAt)}`,
          ]),
        ]),
      ]))
      : [el('p', { className: 'hint', textContent: 'No private replies yet.' })];

    children.push(el('section', { className: 'card' }, [
      el('div', { className: 'panel-head' }, [
        el('h3', { textContent: 'Private replies to your posts' }),
        unreadRepliesCount > 0 && onMarkRepliesSeen
          ? el('button', {
            id: 'btn-mark-replies-read',
            type: 'button',
            className: 'ghost compact',
            textContent: `Mark ${unreadRepliesCount} read`,
            onClick: () => void onMarkRepliesSeen([...unreadReplyIds]).then(() => {
              updateBoardBadge();
              render();
            }),
          })
          : el('span', { className: 'eyebrow', textContent: 'Readable by you alone' }),
      ]),
      el('div', { className: 'panel-body' }, [
        el('div', { className: 'feed' }, responseNodes),
      ]),
    ]));

    rootEl.replaceChildren(...children);
  }

  return {
    setActive(isActive) {
      active = Boolean(isActive);
      if (active) {
        void fetchBoardData();
      } else {
        statusMessage = null;
        errorMessage = null;
        pendingConfirm = null;
        render();
      }
    },
    async refresh({ force = false } = {}) {
      if (active || force) {
        await fetchBoardData({ force });
      } else {
        render();
      }
    },
    dispose() {
      document.removeEventListener('keydown', onKeyDown);
      document.removeEventListener('click', onDocumentClick);
      clearTimeout(pendingGTimer);
      active = false;
      pendingConfirm = null;
      epochBatches = [];
      privateReplies = [];
      loadedEpochKey = null;
      updateBoardBadge();
      if (rootEl) {
        rootEl.hidden = true;
        rootEl.replaceChildren();
      }
    },
  };
}
