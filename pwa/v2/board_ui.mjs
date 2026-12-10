import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { deriveEpochKemKeypair, deriveReadToken } from '../../sdk/v2/crypto.mjs';
import { LinkPolicy, LinkSurface } from '../../sdk/v2/links.mjs';
import { decodeBase64 } from '../../sdk/v2/tlog.mjs';
import {
  BoardContentKind,
  BoardOp,
  BoardVisibility,
  MAX_BODY_LEN,
  MAX_SUBJECT_LEN,
  nextOutlineIndex,
  openAndVerifyBoardItem,
  openAndVerifyPrivateReply,
  projectBoardThreads,
  sealBoardPayload,
  sealPrivateReply,
} from './board.mjs';
import { attachLinkGuard } from './link_guard.mjs';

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
  if (item.authorHandle) return `@${item.authorHandle}`;
  if (item.senderHandle) return `@${item.senderHandle}`;
  const pk = item.authorPkHex ?? item.senderPkHex ?? '';
  return `key:${pk.slice(0, 8)}`;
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
  onToggleMute,
  onDirectMessage = null,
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
    const count = privateReplies.length;
    badgeEl.textContent = count > 0 ? String(count) : '';
    badgeEl.hidden = count === 0;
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
          if (opened.ok) verifiedPosts.push(opened.item);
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
        const ownPostIds = new Set(
          verifiedPosts
            .filter(p => p.op === BoardOp.CreatePost && ownPks.has(p.authorPkHex))
            .map(p => p.objectId),
        );
        if (ownPostIds.size > 0 && rawResponses.length > 0) {
          const kemKeypair = deriveEpochKemKeypair(entropy, ctx.config.deploymentId, ep);
          for (const rawResp of rawResponses) {
            const targetId = typeof rawResp?.target_hash === 'string' ? rawResp.target_hash.toLowerCase() : '';
            if (!ownPostIds.has(targetId)) continue;
            const opened = await openAndVerifyPrivateReply({
              rawItem: rawResp,
              recipientSecretKey: kemKeypair.secretKey,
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
      updateBoardBadge();
    } catch (err) {
      errorMessage = err?.message || String(err);
    } finally {
      loading = false;
      render();
    }
  }

  async function publishBoardOp({ kind, op, fields, targetHash = null, guard = null }) {
    const ctx = getContext();
    if (!ctx?.session || !ctx?.config || !ctx?.boardKeyHex || !ctx?.identity || !ctx?.standing?.confirmedClaimSeq) {
      throw new Error('Board session or verified claim is not ready.');
    }
    guard?.assertAllowed?.();
    const ep = BigInt(ctx.targetEpoch);
    const objectId = randomHex32();
    const boardKey = hexToBytes(ctx.boardKeyHex);
    const ciphertext = await sealBoardPayload({
      boardKey,
      deploymentId: ctx.config.deploymentId,
      epoch: ep,
      kind,
      objectId,
      targetHash,
      op,
      fields,
      authorClaimSeq: ctx.standing.confirmedClaimSeq,
      personaSeed: ctx.identity.personaSeed0,
    });
    await ctx.session.postContent(kind, {
      epoch: ep,
      claimSeq: BigInt(ctx.standing.confirmedClaimSeq),
      personaSeed: ctx.identity.personaSeed0,
      entropy: hexToBytes(ctx.vaultRecord.entropyHex),
      ciphertext,
      objectId,
      targetHash,
      credential: makeReadToken(ctx),
    });
    await fetchBoardData({ force: true });
    return objectId;
  }

  async function publishPrivateReply({ post, body, guard = null }) {
    const ctx = getContext();
    if (!ctx?.session || !ctx?.config || !ctx?.identity || !ctx?.standing?.confirmedClaimSeq) {
      throw new Error('Board session or verified claim is not ready.');
    }
    guard?.assertAllowed?.();
    const ep = BigInt(ctx.targetEpoch);
    const recipientClaim = ctx.protocolState?.claims?.get(BigInt(post.authorClaimSeq));
    if (!recipientClaim?.kemPubE) {
      throw new Error('Post author encryption key is unavailable.');
    }
    const recipientKemPub = decodeBase64(recipientClaim.kemPubE);
    const objectId = randomHex32();
    const ciphertext = await sealPrivateReply({
      recipientKemPub,
      deploymentId: ctx.config.deploymentId,
      epoch: ep,
      objectId,
      postObjectId: post.objectId,
      body,
      senderClaimSeq: ctx.standing.confirmedClaimSeq,
      personaSeed: ctx.identity.personaSeed0,
    });
    await ctx.session.postContent(BoardContentKind.Responses, {
      epoch: ep,
      claimSeq: BigInt(ctx.standing.confirmedClaimSeq),
      personaSeed: ctx.identity.personaSeed0,
      entropy: hexToBytes(ctx.vaultRecord.entropyHex),
      ciphertext,
      objectId,
      targetHash: post.objectId,
      credential: makeReadToken(ctx),
    });
    statusMessage = 'Private reply sent (end-to-end encrypted to the post author).';
  }

  async function toggleModerationHide({ objectKind, objectId, shouldHide }) {
    const ctx = getContext();
    if (!ctx?.session || !ctx?.identity) throw new Error('Session not ready');
    const ep = String(ctx.targetEpoch);
    const modOpts = ctx.admin?.isAdmin
      ? { admin: ctx.admin.actor }
      : { moderatorSeed: ctx.identity.personaSeed0 };
    await ctx.session.submitModeration({
      action: {
        kind: shouldHide ? 'HideObject' : 'UnhideObject',
        epoch: ep,
        object_kind: objectKind,
        object_id: objectId,
      },
      ...modOpts,
    });
    await ctx.runtime.sync();
    await fetchBoardData({ force: true });
  }

  function buildAuthorControl({ item, viewerPkHex, mutedSet }) {
    const label = formatAuthorLabel(item);
    const pk = item.authorPkHex ?? item.senderPkHex ?? '';
    const isSelf = pk === viewerPkHex;
    // Never expose self-targeted actions on the viewer's own handle.
    if (isSelf) {
      return el('span', { className: 'outline-author-self', textContent: `${label} (you)` });
    }
    const menuKey = `${item.objectId}:${pk}`;
    const isOpen = openHandleMenuKey === menuKey;
    const isMuted = mutedSet.has(pk);

    const wrap = el('span', { className: 'handle-menu-wrap' }, [
      el('button', {
        type: 'button',
        className: 'handle-trigger',
        'aria-expanded': isOpen ? 'true' : 'false',
        textContent: label,
        onClick: ev => {
          ev.stopPropagation();
          openHandleMenuKey = isOpen ? null : menuKey;
          render();
        },
      }),
    ]);

    if (isOpen) {
      wrap.appendChild(el('span', { className: 'handle-menu', role: 'menu' }, [
        onDirectMessage
          ? el('button', {
            type: 'button',
            role: 'menuitem',
            textContent: `Direct message ${label}`,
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
          textContent: isMuted ? `Unmute ${label}` : `Mute ${label}`,
          onClick: ev => {
            ev.stopPropagation();
            openHandleMenuKey = null;
            void runBusy(isMuted ? `Unmuting ${label}…` : `Muting ${label}…`, async () => {
              await onToggleMute(pk, !isMuted);
            });
          },
        }),
      ]));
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
              await publishPrivateReply({ post, body: bodyInput.value, guard });
            } else if (isPostEdit) {
              await publishBoardOp({
                kind: BoardContentKind.Board,
                op: BoardOp.EditPost,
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

  function buildCommentNode({ post, comment, viewerPkHex, isModerator, mutedSet, categories, linkPolicy, disabled }) {
    const itemCursorKey = `comment:${comment.objectId}`;
    const isCursor = cursorKey === itemCursorKey;

    if (comment.visibility === BoardVisibility.DeletedByAuthor) {
      return el('div', { className: 'comment-item', style: `--depth: ${comment.depth}` }, [
        el('span', { className: 'deleted-comment', textContent: '[deleted by author]' }),
      ]);
    }
    if (comment.visibility === BoardVisibility.HiddenByMod) {
      return el('div', { className: 'comment-item', style: `--depth: ${comment.depth}` }, [
        el('div', { className: 'outline-footer' }, [
          el('span', { className: 'outline-meta', textContent: '[hidden by moderator]' }),
          isModerator
            ? el('button', {
              type: 'button',
              disabled,
              textContent: 'Unhide',
              onClick: () => void runBusy('Restoring comment…', () => toggleModerationHide({
                objectKind: 'Comment',
                objectId: comment.objectId,
                shouldHide: false,
              })),
            })
            : null,
        ]),
      ]);
    }
    if (comment.visibility === BoardVisibility.MutedByViewer) {
      return el('div', { className: 'comment-item', style: `--depth: ${comment.depth}` }, [
        el('div', { className: 'outline-footer' }, [
          el('span', { className: 'outline-meta' }, [
            '[muted] ',
            buildAuthorControl({ item: comment, viewerPkHex, mutedSet }),
          ]),
        ]),
      ]);
    }

    const isExpanded = expandedComments.has(comment.objectId);
    const isOwn = comment.authorPkHex === viewerPkHex;
    const isReplying = activeInline?.kind === 'reply_comment' && activeInline.targetId === comment.objectId;
    const isEditing = activeInline?.kind === 'edit_comment' && activeInline.targetId === comment.objectId;

    const itemEl = el('div', {
      className: `comment-item${isExpanded ? ' is-expanded' : ''}${isCursor ? ' is-cursor' : ''}`,
      style: `--depth: ${comment.depth}`,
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
          buildAuthorControl({ item: comment, viewerPkHex, mutedSet }),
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
            onClick: () => void runBusy('Deleting reply…', async () => {
              await publishBoardOp({
                kind: BoardContentKind.Comments,
                op: BoardOp.DeleteComment,
                targetHash: post.objectId,
                fields: { targetObjectId: comment.objectId },
              });
            }),
          }),
        );
      }
      if (isModerator && !isArchivedTerm) {
        footerActions.push(el('button', {
          type: 'button',
          disabled,
          textContent: 'Hide',
          onClick: () => void runBusy('Hiding reply…', () => toggleModerationHide({
            objectKind: 'Comment',
            objectId: comment.objectId,
            shouldHide: true,
          })),
        }));
      }
      itemEl.appendChild(el('div', { className: 'outline-footer' }, footerActions));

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

  function buildPostNode({ post, viewerPkHex, isModerator, mutedSet, categories, linkPolicy, disabled }) {
    const itemCursorKey = `post:${post.objectId}`;
    const isCursor = cursorKey === itemCursorKey;

    if (post.visibility === BoardVisibility.DeletedByAuthor) {
      return el('article', { className: 'board-item' }, [
        el('span', { className: 'deleted-comment', textContent: '[post deleted by author]' }),
      ]);
    }
    if (post.visibility === BoardVisibility.HiddenByMod) {
      return el('article', { className: 'board-item' }, [
        el('div', { className: 'outline-footer', style: 'padding: 10px 16px; margin: 0; border-top: 0;' }, [
          el('span', { className: 'outline-meta', textContent: '[post hidden by moderator]' }),
          isModerator
            ? el('button', {
              type: 'button',
              disabled,
              textContent: 'Unhide',
              onClick: () => void runBusy('Restoring post…', () => toggleModerationHide({
                objectKind: 'Post',
                objectId: post.objectId,
                shouldHide: false,
              })),
            })
            : null,
        ]),
      ]);
    }
    if (post.visibility === BoardVisibility.MutedByViewer) {
      return el('article', { className: 'board-item' }, [
        el('div', { className: 'outline-footer', style: 'padding: 10px 16px; margin: 0; border-top: 0;' }, [
          el('span', { className: 'outline-meta' }, [
            'Muted post by ',
            buildAuthorControl({ item: post, viewerPkHex, mutedSet }),
          ]),
        ]),
      ]);
    }

    const isExpanded = expandedPosts.has(post.objectId);
    const isOwn = post.authorPkHex === viewerPkHex;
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
          buildAuthorControl({ item: post, viewerPkHex, mutedSet }),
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
            onClick: () => void runBusy('Deleting post…', async () => {
              await publishBoardOp({
                kind: BoardContentKind.Board,
                op: BoardOp.DeletePost,
                fields: { targetObjectId: post.objectId },
              });
            }),
          }),
        );
      }
      if (isModerator && !isArchivedTerm) {
        footerActions.push(el('button', {
          type: 'button',
          disabled,
          textContent: 'Hide',
          onClick: () => void runBusy('Hiding post…', () => toggleModerationHide({
            objectKind: 'Post',
            objectId: post.objectId,
            shouldHide: true,
          })),
        }));
      }
      article.appendChild(el('div', { className: 'outline-footer' }, footerActions));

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
          buildCommentNode({ post, comment, viewerPkHex, isModerator, mutedSet, categories, linkPolicy, disabled })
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
      if (openHandleMenuKey || activeInline || showComposer || showShortcuts) {
        openHandleMenuKey = null;
        activeInline = null;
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

  document.addEventListener('keydown', onKeyDown);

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
    const isModerator = Boolean(ctx.admin?.isAdmin || ctx.protocolState?.activeModerators?.has?.(viewerPkHex));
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
        el('code', { textContent: '1' }), '–', el('code', { textContent: '4' }), ' tabs · ',
        el('code', { textContent: 'Esc' }), ' close',
      ]));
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
      const actionsRow = el('div', { className: 'actions' }, [
        el('button', {
          id: 'btn-submit-post',
          type: 'button',
          disabled,
          textContent: 'Publish post',
          onClick: () => void runBusy('Generating membership proof & encrypting post…', async () => {
            const newId = await publishBoardOp({
              kind: BoardContentKind.Board,
              op: BoardOp.CreatePost,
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
      ? threads.map(post => buildPostNode({ post, viewerPkHex, isModerator, mutedSet, categories, linkPolicy, disabled }))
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

    // Private replies to your posts (v1 parity card)
    const responseNodes = privateReplies.length > 0
      ? privateReplies.map(reply => el('div', { className: 'feed-item' }, [
        el('h3', { textContent: `Re: ${postSubjectById.get(reply.postObjectId) ?? 'Your post'}` }),
        el('p', { className: 'outline-body', style: 'margin: 6px 0;', textContent: reply.body }),
        el('div', { className: 'outline-footer', style: 'margin: 0;' }, [
          el('span', { className: 'outline-meta' }, [
            'From ',
            buildAuthorControl({ item: reply, viewerPkHex, mutedSet }),
            ` · ${formatTimestamp(reply.createdAt)}`,
          ]),
        ]),
      ]))
      : [el('p', { className: 'hint', textContent: 'No private replies yet.' })];

    children.push(el('section', { className: 'card' }, [
      el('div', { className: 'panel-head' }, [
        el('h3', { textContent: 'Private replies to your posts' }),
        el('span', { className: 'eyebrow', textContent: 'Readable by you alone' }),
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
        render();
      }
    },
    refresh({ force = false } = {}) {
      if (active) {
        void fetchBoardData({ force });
      } else {
        render();
      }
    },
    dispose() {
      document.removeEventListener('keydown', onKeyDown);
      clearTimeout(pendingGTimer);
      active = false;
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
