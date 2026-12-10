import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { deriveReadToken } from '../../sdk/v2/crypto.mjs';
import {
  BoardContentKind,
  BoardOp,
  BoardVisibility,
  hasDisallowedLink,
  MAX_BODY_LEN,
  MAX_SUBJECT_LEN,
  openAndVerifyBoardItem,
  projectBoardThreads,
  sealBoardPayload,
} from './board.mjs';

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
  return `key:${item.authorPkHex.slice(0, 8)}`;
}

function buildStatusRow(text) {
  return el('div', { className: 'onboarding-status', role: 'status' }, [
    el('span', { className: 'onboarding-spinner', 'aria-hidden': 'true' }),
    el('span', { textContent: text }),
  ]);
}

/**
 * Mounts the v2 Encrypted Board UI (`#board-root`).
 * Strictly separates content actions (`Reply`, `Edit`, `Delete` on content footers)
 * from person actions (`Mute` / `Unmute` inside non-self `@handle` author menus).
 */
export function mountBoardController({
  rootEl,
  getContext,
  onToggleMute,
}) {
  let active = false;
  let loading = false;
  let busyMessage = null;
  let errorMessage = null;
  let showComposer = false;
  let selectedCategory = null;
  let expandedPosts = new Set();
  let expandedComments = new Set();
  // Active inline action: { kind: 'reply_post' | 'reply_comment' | 'edit_post' | 'edit_comment', postId, targetId? }
  let activeInline = null;
  // Open author menu key: `${objectId}:${authorPkHex}`
  let openHandleMenuKey = null;
  let postItems = [];
  let commentItems = [];
  let loadedEpochKey = null;

  function makeReadToken(ctx) {
    const token = deriveReadToken(hexToBytes(ctx.boardKeyHex), ctx.config.deploymentId, BigInt(ctx.targetEpoch));
    return { kind: 'read-token', token };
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

  async function fetchBoardData({ force = false } = {}) {
    const ctx = getContext();
    if (!ctx?.session || !ctx?.config || !ctx?.boardKeyHex || !ctx?.targetEpoch) {
      postItems = [];
      commentItems = [];
      loadedEpochKey = null;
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
      const ep = BigInt(ctx.targetEpoch);
      const boardKey = hexToBytes(ctx.boardKeyHex);
      const credential = makeReadToken(ctx);
      const [rawPosts, rawComments] = await Promise.all([
        ctx.session.readAllContent({ epoch: ep, kind: BoardContentKind.Board, credential }),
        ctx.session.readAllContent({ epoch: ep, kind: BoardContentKind.Comments, credential }),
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
      postItems = verifiedPosts;
      commentItems = verifiedComments;
      loadedEpochKey = epochKey;
    } catch (err) {
      errorMessage = err?.message || String(err);
    } finally {
      loading = false;
      render();
    }
  }

  async function publishBoardOp({ kind, op, fields, targetHash = null }) {
    const ctx = getContext();
    if (!ctx?.session || !ctx?.config || !ctx?.boardKeyHex || !ctx?.identity || !ctx?.standing?.confirmedClaimSeq) {
      throw new Error('Board session or verified claim is not ready.');
    }
    const linkPolicy = ctx.config.links ?? 'plain';
    for (const val of [fields.subject, fields.body]) {
      if (val && hasDisallowedLink(val, linkPolicy)) {
        throw new Error('Links are disallowed by this community policy.');
      }
    }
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

  function buildAuthorControl({ item, viewerPkHex, mutedSet }) {
    const label = formatAuthorLabel(item);
    const isSelf = item.authorPkHex === viewerPkHex;
    // Never expose self-targeted moderation/mute actions on the viewer's own handle.
    if (isSelf) {
      return el('span', { className: 'outline-author-self', textContent: `${label} (you)` });
    }
    const menuKey = `${item.objectId}:${item.authorPkHex}`;
    const isOpen = openHandleMenuKey === menuKey;
    const isMuted = mutedSet.has(item.authorPkHex);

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
        el('button', {
          type: 'button',
          role: 'menuitem',
          textContent: isMuted ? `Unmute ${label}` : `Mute ${label}`,
          onClick: ev => {
            ev.stopPropagation();
            openHandleMenuKey = null;
            void runBusy(isMuted ? `Unmuting ${label}…` : `Muting ${label}…`, async () => {
              await onToggleMute(item.authorPkHex, !isMuted);
            });
          },
        }),
      ]));
    }
    return wrap;
  }

  function buildInlineComposer({ mode, post, comment = null, categories, disabled }) {
    const isPostEdit = mode === 'edit_post';
    const isCommentEdit = mode === 'edit_comment';
    const subjectInput = isPostEdit
      ? el('input', {
        type: 'text',
        maxlength: String(MAX_SUBJECT_LEN),
        value: post.subject,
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
      placeholder: isPostEdit || isCommentEdit ? 'Update text…' : 'Write a reply (plain text, end-to-end encrypted)…',
    });
    if (isPostEdit) bodyInput.value = post.body;
    else if (isCommentEdit && comment) bodyInput.value = comment.body;

    const submitLabel = isPostEdit
      ? 'Save post edit'
      : (isCommentEdit ? 'Save reply edit' : 'Post reply');

    return el('div', { className: 'inline-composer stack' }, [
      isPostEdit ? el('div', { className: 'compose-grid' }, [subjectInput, categorySelect]) : null,
      bodyInput,
      el('div', { className: 'actions' }, [
        el('button', {
          type: 'button',
          className: 'compact',
          disabled,
          textContent: submitLabel,
          onClick: () => void runBusy('Generating membership proof & encrypting…', async () => {
            if (isPostEdit) {
              await publishBoardOp({
                kind: BoardContentKind.Board,
                op: BoardOp.EditPost,
                fields: {
                  targetObjectId: post.objectId,
                  subject: subjectInput.value,
                  category: categorySelect.value,
                  body: bodyInput.value,
                },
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
              });
            }
            activeInline = null;
          }),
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
      ]),
    ]);
  }

  function buildCommentNode({ post, comment, viewerPkHex, mutedSet, categories, disabled }) {
    if (comment.visibility === BoardVisibility.DeletedByAuthor) {
      return el('div', { className: 'comment-item', style: `--depth: ${comment.depth}` }, [
        el('span', { className: 'deleted-comment', textContent: '[deleted by author]' }),
      ]);
    }
    if (comment.visibility === BoardVisibility.HiddenByMod) {
      return el('div', { className: 'comment-item', style: `--depth: ${comment.depth}` }, [
        el('span', { className: 'deleted-comment', textContent: '[hidden by moderator]' }),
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
      className: `comment-item${isExpanded ? ' is-expanded' : ''}`,
      style: `--depth: ${comment.depth}`,
    }, [
      el('button', {
        type: 'button',
        className: 'outline-toggle comment-toggle',
        'aria-expanded': isExpanded ? 'true' : 'false',
        onClick: () => {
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

    if (isExpanded) {
      itemEl.appendChild(el('p', { className: 'outline-body', textContent: comment.body }));
      const footerActions = [
        el('span', { className: 'outline-meta' }, [
          buildAuthorControl({ item: comment, viewerPkHex, mutedSet }),
          comment.editedAt ? ' · edited' : '',
        ]),
        el('button', {
          type: 'button',
          disabled,
          textContent: 'Reply',
          onClick: () => {
            activeInline = { kind: 'reply_comment', postId: post.objectId, targetId: comment.objectId };
            render();
          },
        }),
      ];
      if (isOwn) {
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
      itemEl.appendChild(el('div', { className: 'outline-footer' }, footerActions));

      if (isReplying || isEditing) {
        itemEl.appendChild(buildInlineComposer({
          mode: isEditing ? 'edit_comment' : 'reply_comment',
          post,
          comment,
          categories,
          disabled,
        }));
      }
    }
    return itemEl;
  }

  function buildPostNode({ post, viewerPkHex, mutedSet, categories, disabled }) {
    if (post.visibility === BoardVisibility.DeletedByAuthor) {
      return el('article', { className: 'board-item' }, [
        el('span', { className: 'deleted-comment', textContent: '[post deleted by author]' }),
      ]);
    }
    if (post.visibility === BoardVisibility.HiddenByMod) {
      return el('article', { className: 'board-item' }, [
        el('span', { className: 'deleted-comment', textContent: '[post hidden by moderator]' }),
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
    const isReplying = activeInline?.kind === 'reply_post' && activeInline.postId === post.objectId;
    const isEditing = activeInline?.kind === 'edit_post' && activeInline.postId === post.objectId;

    const article = el('article', { className: `board-item${isExpanded ? ' is-expanded' : ''}` }, [
      el('button', {
        type: 'button',
        className: 'outline-toggle post-toggle',
        'aria-expanded': isExpanded ? 'true' : 'false',
        onClick: () => {
          if (isExpanded) expandedPosts.delete(post.objectId);
          else {
            expandedPosts.add(post.objectId);
            // Expand comments by default so conversation is readable immediately.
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
          textContent: `${post.category} · ${formatAuthorLabel(post)} · ${formatTimestamp(post.createdAt)}`,
        }),
      ]),
    ]);

    if (isExpanded) {
      article.appendChild(el('p', { className: 'outline-body', textContent: post.body }));
      const footerActions = [
        el('span', { className: 'outline-meta' }, [
          buildAuthorControl({ item: post, viewerPkHex, mutedSet }),
          ` · ${post.category}`,
          post.editedAt ? ' · edited' : '',
        ]),
        el('button', {
          type: 'button',
          disabled,
          textContent: 'Reply',
          onClick: () => {
            activeInline = { kind: 'reply_post', postId: post.objectId };
            render();
          },
        }),
      ];
      if (isOwn) {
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
      article.appendChild(el('div', { className: 'outline-footer' }, footerActions));

      if (isReplying || isEditing) {
        article.appendChild(buildInlineComposer({
          mode: isEditing ? 'edit_post' : 'reply_post',
          post,
          categories,
          disabled,
        }));
      }

      if (post.comments.length > 0) {
        article.appendChild(el('div', { className: 'thread-rail' }, post.comments.map(comment => (
          buildCommentNode({ post, comment, viewerPkHex, mutedSet, categories, disabled })
        ))));
      }
    }

    return article;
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
    const categories = Array.isArray(ctx.config.categories) && ctx.config.categories.length > 0
      ? ctx.config.categories
      : ['General'];
    const viewerPkHex = ctx.identity?.personaPk0Hex ?? '';
    const mutedSet = new Set(ctx.vaultRecord?.mutedPks ?? []);
    const threads = projectBoardThreads({
      postItems,
      commentItems,
      mutedPks: mutedSet,
      categoryFilter: selectedCategory,
    });

    const children = [
      el('div', { className: 'view-head' }, [
        el('div', {}, [
          el('span', { className: 'eyebrow', textContent: `Epoch ${ctx.targetEpoch} · End-to-end encrypted` }),
          el('h2', { textContent: 'Community Board' }),
        ]),
        el('div', { className: 'actions' }, [
          el('button', {
            id: 'btn-new-post',
            type: 'button',
            className: 'compact',
            disabled,
            textContent: showComposer ? 'Close composer' : 'New post',
            onClick: () => {
              showComposer = !showComposer;
              render();
            },
          }),
          el('button', {
            id: 'btn-refresh-board',
            type: 'button',
            className: 'secondary compact',
            disabled,
            textContent: 'Refresh',
            onClick: () => void fetchBoardData({ force: true }),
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
      children.push(buildStatusRow('Decrypting & verifying board posts…'));
    }

    if (showComposer) {
      const subjectInput = el('input', {
        id: 'composer-subject',
        type: 'text',
        maxlength: String(MAX_SUBJECT_LEN),
        placeholder: 'Subject (plain text)',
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
        placeholder: 'Write your message (plain text, encrypted with the community board key)…',
      });
      children.push(el('div', { className: 'compose-panel' }, [
        el('div', { className: 'panel-body stack' }, [
          el('div', { className: 'compose-grid' }, [subjectInput, categorySelect]),
          bodyInput,
          el('div', { className: 'actions' }, [
            el('button', {
              id: 'btn-submit-post',
              type: 'button',
              disabled,
              textContent: 'Publish encrypted post',
              onClick: () => void runBusy('Generating membership proof & encrypting post…', async () => {
                const newId = await publishBoardOp({
                  kind: BoardContentKind.Board,
                  op: BoardOp.CreatePost,
                  fields: {
                    subject: subjectInput.value,
                    category: categorySelect.value,
                    body: bodyInput.value,
                  },
                });
                expandedPosts.add(newId);
                showComposer = false;
              }),
            }),
          ]),
        ]),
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
      ? threads.map(post => buildPostNode({ post, viewerPkHex, mutedSet, categories, disabled }))
      : [el('p', {
        className: 'hint',
        textContent: loading
          ? 'Loading encrypted threads…'
          : (selectedCategory ? `No posts in ${selectedCategory} yet.` : 'No posts yet. Click "New post" to start the first encrypted thread.'),
      })];

    children.push(el('div', { className: 'board-frame' }, [
      el('div', { className: 'board-head eyebrow' }, [
        el('span', { textContent: 'Thread' }),
        el('span', { textContent: 'Author & time' }),
      ]),
      el('div', { className: 'board-outline' }, outlineChildren),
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
      active = false;
      postItems = [];
      commentItems = [];
      loadedEpochKey = null;
      if (rootEl) {
        rootEl.hidden = true;
        rootEl.replaceChildren();
      }
    },
  };
}
