import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { deriveReadToken } from '../../sdk/v2/crypto.mjs';
import { LinkPolicy, LinkSurface } from '../../sdk/v2/links.mjs';
import { resolvePersonaModeratorStatus } from './admin.mjs';
import { buildHiddenObjectsSet, isServerMutedPersona } from './unread.mjs';
import { buildInlineConfirmCard, ConfirmTone } from './confirm.mjs';
import { attachLinkGuard } from './link_guard.mjs';
import { ReportReason, ReportTargetKind } from './reports.mjs';
import { buildInlineReportForm, submitAbuseReport } from './reports_ui.mjs';
import {
  MAX_POLL_OPTIONS,
  MAX_POLL_QUESTION_LEN,
  MIN_POLL_OPTIONS,
  openAndVerifyPollItem,
  sealPollBallot,
  sealPollPayload,
  tallySealedPoll,
} from './polls.mjs';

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

function formatAuthorLabel(poll) {
  if (poll.authorHandle) return `@${poll.authorHandle}`;
  return `key:${poll.authorPkHex.slice(0, 8)}`;
}

/**
 * Mounts the v1-parity Polls UI (`3 Polls`) backed by v2 `postContent('polls')`,
 * anonymous Semaphore ZK `votePoll`, and WASM-verified `PollSeal` tallies.
 */
export function mountPollsController({
  rootEl,
  getContext,
  onRecordVote,
}) {
  let active = false;
  let loading = false;
  let busyMessage = null;
  let errorMessage = null;
  let statusMessage = null;
  let pendingConfirm = null;
  let pendingReportPollId = null;
  let polls = [];
  let loadedKey = null;
  const selectedChoiceByPoll = new Map();

  function makeReadToken(ctx) {
    const token = deriveReadToken(hexToBytes(ctx.boardKeyHex), ctx.config.deploymentId, BigInt(ctx.targetEpoch));
    return { kind: 'read-token', token };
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

  async function fetchPolls({ force = false } = {}) {
    const ctx = getContext();
    if (!ctx?.session || !ctx?.config || !ctx?.boardKeyHex || !ctx?.targetEpoch) {
      polls = [];
      loadedKey = null;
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
      let epochKeyPairs = [[liveEp, liveKey]];
      try {
        if (typeof ctx.protocolState?.unwrapBackchainKeys === 'function') {
          const unwrapped = ctx.protocolState.unwrapBackchainKeys(liveEp, liveKey);
          if (unwrapped instanceof Map && unwrapped.size > 0) {
            epochKeyPairs = [...unwrapped.entries()].sort((a, b) => (b[0] > a[0] ? 1 : (b[0] < a[0] ? -1 : 0)));
          }
        }
      } catch {
        // Fall back to current term key only.
      }

      const sealedMap = ctx.protocolState?.sealedPolls instanceof Map ? ctx.protocolState.sealedPolls : new Map();
      const hiddenObjects = buildHiddenObjectsSet(ctx.protocolState);
      let anyTruncated = false;
      const verified = [];
      for (const [ep, boardKey] of epochKeyPairs) {
        const rawPolls = await ctx.session.readAllContent({ epoch: ep, kind: 'polls', credential }).catch(() => []);
        if (rawPolls?.truncated) anyTruncated = true;
        for (const rawItem of rawPolls) {
          const opened = await openAndVerifyPollItem({
            rawItem,
            boardKey,
            deploymentId: ctx.config.deploymentId,
            epoch: ep,
            protocolState: ctx.protocolState,
            hiddenObjects,
            resolvedHandles: ctx.resolvedHandles,
          });
          if (!opened.ok) continue;
          const poll = opened.poll;
          const sealedEntry = sealedMap.get(poll.pollId) ?? null;
          let tally = null;
          if (sealedEntry) {
            const votes = Array.isArray(sealedEntry) ? sealedEntry : (sealedEntry.votes ?? []);
            tally = await tallySealedPoll({
              poll,
              sealedVotes: votes,
              boardKey,
              deploymentId: ctx.config.deploymentId,
              epoch: ep,
            });
          }
          verified.push({
            ...poll,
            epoch: String(ep),
            isArchivedTerm: ep !== liveEp,
            sealed: Boolean(sealedEntry),
            tally,
          });
        }
      }
      polls = verified.sort((a, b) => (b.createdAt - a.createdAt) || b.pollId.localeCompare(a.pollId));
      if (anyTruncated) {
        statusMessage = 'Poll pages exceeded the 64-page client fetch limit for this term; newer polls past page 64 are not shown.';
      }
      loadedKey = cacheKey;
    } catch (err) {
      errorMessage = err?.message || String(err);
    } finally {
      loading = false;
      render();
    }
  }

  async function toggleHidePoll(pollId, shouldHide) {
    const ctx = getContext();
    if (!ctx?.session || !ctx?.identity) throw new Error('Session not ready');
    let modOpts;
    if (ctx.admin?.isAdmin) {
      modOpts = { admin: ctx.admin.actor };
    } else if (ctx.moderator?.isActive && ctx.moderator?.actor) {
      modOpts = { moderator: ctx.moderator.actor };
    } else {
      throw new Error('Active administrator or moderator standing is required.');
    }
    await ctx.session.submitModeration({
      action: {
        kind: shouldHide ? 'HideObject' : 'UnhideObject',
        epoch: String(ctx.targetEpoch),
        object_kind: 'Poll',
        object_id: pollId,
        reason: shouldHide ? 'hidden by moderator' : 'restored by moderator',
      },
      ...modOpts,
    });
    await ctx.runtime.sync();
    await fetchPolls({ force: true });
  }

  function buildPollCard({ poll, ctx, isModerator, viewerServerMuted, votedChoice, disabled }) {
    if (poll.modHidden) {
      return el('article', { className: 'feed-item' }, [
        el('div', { className: 'outline-footer outline-footer-flush' }, [
          el('span', { className: 'outline-meta', textContent: '[poll hidden by moderator]' }),
          isModerator
            ? el('button', {
              type: 'button',
              disabled,
              textContent: 'Unhide',
              onClick: () => {
                pendingConfirm = {
                  key: `poll:${poll.pollId}`,
                  title: 'Restore hidden poll',
                  does: 'Makes this poll visible to members again.',
                  confirmLabel: 'Restore poll',
                  tone: ConfirmTone.Normal,
                  run: () => runBusy('Restoring poll…', () => toggleHidePoll(poll.pollId, false)),
                };
                render();
              },
            })
            : null,
        ]),
        pendingConfirm?.key === `poll:${poll.pollId}`
          ? buildInlineConfirmCard({
            ...pendingConfirm,
            disabled,
            onConfirm: () => { const fn = pendingConfirm.run; pendingConfirm = null; void fn(); },
            onCancel: () => { pendingConfirm = null; render(); },
          })
          : null,
      ]);
    }

    const authorIsMod = resolvePersonaModeratorStatus({
      protocolState: ctx.protocolState,
      personaPkHex: poll.authorPkHex,
    }).isActive;
    const bodyNodes = [
      el('h3', { textContent: poll.question }),
      el('p', {
        className: 'hint',
        textContent: `Term ${poll.epoch} · By ${formatAuthorLabel(poll)}${authorIsMod ? ' · mod' : ''} · ${poll.sealed ? `Closed · ${poll.tally?.totalValid ?? 0} verified votes` : (poll.isArchivedTerm ? 'Closed (archive)' : 'Open for anonymous voting')}`,
      }),
    ];

    if (poll.sealed && poll.tally) {
      const total = poll.tally.totalValid;
      const list = el('div', { className: 'stack' }, poll.options.map((opt, idx) => {
        const count = poll.tally.counts[idx] ?? 0;
        const pct = total > 0 ? Math.round((count / total) * 100) : 0;
        const chosen = votedChoice === idx;
        return el('div', { className: 'stack' }, [
          el('div', { className: 'field-row' }, [
            el('span', { textContent: chosen ? `${opt} (your vote)` : opt }),
            el('strong', { textContent: `${count} (${pct}%)` }),
          ]),
          el('progress', { className: 'poll-progress', max: '100', value: String(pct) }),
        ]);
      }));
      bodyNodes.push(list);
    } else if (poll.isArchivedTerm) {
      bodyNodes.push(el('p', {
        className: 'hint',
        textContent: 'Voting closed when this term ended.',
      }));
    } else if (votedChoice !== null) {
      bodyNodes.push(el('div', { className: 'stack' }, [
        el('p', {
          className: 'notice',
          role: 'status',
          textContent: `Anonymous vote recorded for “${poll.options[votedChoice] ?? 'option'}”. Results unlock when this term closes and the poll seals.`,
        }),
      ]));
    } else {
      let selectedIdx = selectedChoiceByPoll.has(poll.pollId) ? selectedChoiceByPoll.get(poll.pollId) : null;
      const radioName = `poll-${poll.pollId}`;
      const voteBtn = el('button', {
        type: 'button',
        className: 'compact',
        disabled: disabled || selectedIdx === null,
        textContent: 'Cast anonymous vote',
      });
      const optionsStack = el('div', { className: 'stack' }, poll.options.map((opt, idx) => {
        const radio = el('input', { type: 'radio', name: radioName, value: String(idx) });
        if (selectedIdx === idx) radio.checked = true;
        radio.addEventListener('change', () => {
          selectedIdx = idx;
          selectedChoiceByPoll.set(poll.pollId, idx);
          voteBtn.disabled = disabled;
        });
        return el('label', { className: 'onboarding-check' }, [
          radio,
          el('span', { textContent: opt }),
        ]);
      }));
      voteBtn.addEventListener('click', () => {
        if (selectedIdx === null) return;
        const choice = selectedIdx;
        const optionLabel = poll.options[choice] ?? `Option ${choice + 1}`;
        pendingConfirm = {
          key: `vote:${poll.pollId}`,
          title: 'Cast anonymous vote',
          does: `Casts your one anonymous vote in “${poll.question}” for “${optionLabel}”.`,
          finalNote: 'A vote cannot be changed or withdrawn.',
          confirmLabel: `Confirm vote for “${optionLabel}”`,
          tone: ConfirmTone.Normal,
          run: () => runBusy('Generating anonymous membership proof & casting vote…', async () => {
            const ep = BigInt(ctx.targetEpoch);
            const boardKey = hexToBytes(ctx.boardKeyHex);
            const encryptedChoice = await sealPollBallot({
              boardKey,
              deploymentId: ctx.config.deploymentId,
              epoch: ep,
              pollId: poll.pollId,
              choiceIndex: choice,
              optionCount: poll.options.length,
            });
            await ctx.session.votePoll({
              epoch: ep,
              pollId: poll.pollId,
              encryptedChoice,
              entropy: hexToBytes(ctx.vaultRecord.entropyHex),
              credential: makeReadToken(ctx),
            });
            selectedChoiceByPoll.delete(poll.pollId);
            await onRecordVote(poll.pollId, choice);
            statusMessage = 'Anonymous vote cast (one vote per member enforced by zero-knowledge nullifier).';
          }),
        };
        render();
      });
      bodyNodes.push(optionsStack, el('div', { className: 'actions' }, [voteBtn]));
      if (pendingConfirm?.key === `vote:${poll.pollId}`) {
        bodyNodes.push(buildInlineConfirmCard({
          ...pendingConfirm,
          disabled,
          onConfirm: () => { const fn = pendingConfirm.run; pendingConfirm = null; void fn(); },
          onCancel: () => { pendingConfirm = null; render(); },
        }));
      }
    }

    const isOwnPoll = Boolean(poll.authorPkHex && ctx.identity?.personaPk0Hex && poll.authorPkHex === ctx.identity.personaPk0Hex);
    const pollFooterBtns = [];
    if (!isOwnPoll && !poll.isArchivedTerm) {
      pollFooterBtns.push(el('button', {
        type: 'button',
        disabled: disabled || viewerServerMuted,
        textContent: 'Report',
        onClick: () => {
          pendingReportPollId = pendingReportPollId === poll.pollId ? null : poll.pollId;
          render();
        },
      }));
    }
    if (isModerator) {
      pollFooterBtns.push(el('button', {
        type: 'button',
        disabled,
        textContent: 'Hide',
        onClick: () => {
          pendingConfirm = {
            key: `poll:${poll.pollId}`,
            title: 'Hide poll',
            does: 'Hides this poll from all members. Moderators can restore it later.',
            confirmLabel: 'Hide poll',
            tone: ConfirmTone.Danger,
            run: () => runBusy('Hiding poll…', () => toggleHidePoll(poll.pollId, true)),
          };
          render();
        },
      }));
    }
    if (pollFooterBtns.length > 0) {
      bodyNodes.push(el('div', { className: 'outline-footer outline-footer-spaced' }, [
        el('span', { className: 'outline-meta', textContent: isModerator ? 'Moderator' : '' }),
        ...pollFooterBtns,
      ]));
    }

    if (pendingReportPollId === poll.pollId) {
      bodyNodes.push(buildInlineReportForm({
        targetLabel: `poll “${poll.question}”`,
        defaultReason: ReportReason.Policy,
        allowAnonymous: true,
        disabled: disabled || viewerServerMuted,
        onCancel: () => { pendingReportPollId = null; render(); },
        onSubmit: async ({ reason, note, anonymous }) => {
          await runBusy('Encrypting abuse report to moderators…', async () => {
            await submitAbuseReport({
              ctx,
              targetKind: ReportTargetKind.Poll,
              targetId: poll.pollId,
              targetEpoch: String(poll.epoch ?? ctx.targetEpoch),
              targetAuthorPkHex: poll.authorPkHex ?? null,
              targetAuthorClaimSeq: poll.authorClaimSeq ?? null,
              targetAuthorHandle: poll.authorHandle ?? null,
              targetSnippet: poll.question.slice(0, 200),
              reason,
              note,
              anonymous,
            });
            pendingReportPollId = null;
            statusMessage = 'Encrypted abuse report sent to community moderators.';
          });
        },
      }));
    }

    if (pendingConfirm?.key === `poll:${poll.pollId}`) {
      bodyNodes.push(buildInlineConfirmCard({
        ...pendingConfirm,
        disabled,
        onConfirm: () => { const fn = pendingConfirm.run; pendingConfirm = null; void fn(); },
        onCancel: () => { pendingConfirm = null; render(); },
      }));
    }

    return el('article', { className: 'feed-item stack' }, bodyNodes);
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
    const viewerServerMuted = isServerMutedPersona({
      protocolState: ctx.protocolState,
      personaPkHex: ctx.identity?.personaPk0Hex,
    });
    const isModerator = Boolean(ctx.admin?.isAdmin || ctx.moderator?.isActive);
    const linkPolicy = ctx.config.links === LinkPolicy.Disallow ? LinkPolicy.Disallow : LinkPolicy.Plain;
    const votedMap = ctx.vaultRecord?.votedPolls ?? {};

    const children = [
      el('div', { className: 'view-head' }, [
        el('div', {}, [
          el('span', { className: 'eyebrow', textContent: `03 / One vote per member · Term ${ctx.targetEpoch}` }),
          el('h2', { textContent: 'Polls' }),
        ]),
        el('div', { className: 'view-actions' }, [
          el('button', {
            id: 'btn-refresh-polls',
            type: 'button',
            className: 'ghost compact',
            disabled,
            textContent: 'Refresh',
            onClick: () => void fetchPolls({ force: true }),
          }),
        ]),
      ]),
    ];

    if (viewerServerMuted) {
      children.push(el('p', {
        id: 'polls-server-muted-banner',
        className: 'notice error',
        role: 'status',
        textContent: 'Your handle is muted by moderation for this term. Creating new polls is disabled until unmuted.',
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
      children.push(buildStatusRow('Decrypting polls & checking verified tallies…'));
    }

    // Left column: Active polls
    const pollNodes = polls.length > 0
      ? polls.map(poll => buildPollCard({
        poll,
        ctx,
        isModerator,
        viewerServerMuted,
        votedChoice: Object.hasOwn(votedMap, poll.pollId) ? votedMap[poll.pollId] : null,
        disabled,
      }))
      : [el('p', { className: 'hint', textContent: loading ? 'Loading polls…' : 'No polls in this term yet.' })];

    const listCard = el('section', { className: 'card' }, [
      el('div', { className: 'panel-head' }, [el('h3', { textContent: 'Community polls' })]),
      el('div', { className: 'panel-body' }, [
        el('div', { className: 'feed' }, pollNodes),
      ]),
    ]);

    // Right column: New poll composer
    const questionInput = el('input', {
      id: 'new-poll-question',
      type: 'text',
      maxlength: String(MAX_POLL_QUESTION_LEN),
      placeholder: 'What should we decide?',
    });
    const optionsInput = el('textarea', {
      id: 'new-poll-options',
      rows: '5',
      placeholder: `One option per line (${MIN_POLL_OPTIONS}–${MAX_POLL_OPTIONS} options)`,
    });
    const publishBtn = el('button', {
      id: 'btn-publish-poll',
      type: 'button',
      disabled: disabled || viewerServerMuted,
      textContent: 'Publish poll',
      onClick: () => void runBusy('Generating membership proof & publishing encrypted poll…', async () => {
        pollGuard.assertAllowed();
        const ep = BigInt(ctx.targetEpoch);
        const pollId = randomHex32();
        const options = optionsInput.value.split('\n').map(l => l.trim()).filter(Boolean);
        const ciphertext = await sealPollPayload({
          boardKey: hexToBytes(ctx.boardKeyHex),
          deploymentId: ctx.config.deploymentId,
          epoch: ep,
          pollId,
          question: questionInput.value,
          options,
          authorClaimSeq: ctx.standing.confirmedClaimSeq,
          personaSeed: ctx.identity.personaSeed0,
        });
        await ctx.session.postContent('polls', {
          epoch: ep,
          claimSeq: BigInt(ctx.standing.confirmedClaimSeq),
          personaSeed: ctx.identity.personaSeed0,
          entropy: hexToBytes(ctx.vaultRecord.entropyHex),
          ciphertext,
          objectId: pollId,
          targetHash: null,
          credential: makeReadToken(ctx),
        });
        questionInput.value = '';
        optionsInput.value = '';
        statusMessage = 'Encrypted poll published.';
        await fetchPolls({ force: true });
      }),
    });

    const composerBody = el('div', { className: 'panel-body stack' }, [
      el('label', {}, ['Question', questionInput]),
      el('label', {}, ['Options', optionsInput]),
      publishBtn,
      el('p', {
        className: 'hint audience',
        textContent: 'Readable by every member of this term. Votes are counted with zero-knowledge membership proofs that do not identify the voter.',
      }),
    ]);
    const pollGuard = attachLinkGuard({
      container: composerBody,
      fields: [questionInput, optionsInput],
      policy: linkPolicy,
      surface: LinkSurface.Board,
      insertBefore: publishBtn,
    });

    const composerCard = el('section', { className: 'card' }, [
      el('div', { className: 'panel-head' }, [el('h3', { textContent: 'New poll' })]),
      composerBody,
    ]);

    children.push(el('div', { className: 'panel-grid polls-grid' }, [listCard, composerCard]));
    rootEl.replaceChildren(...children);
  }

  return {
    setActive(isActive) {
      active = Boolean(isActive);
      if (active) {
        void fetchPolls();
      } else {
        statusMessage = null;
        errorMessage = null;
        pendingConfirm = null;
        render();
      }
    },
    refresh({ force = false } = {}) {
      if (active) {
        void fetchPolls({ force });
      } else {
        render();
      }
    },
    dispose() {
      active = false;
      pendingConfirm = null;
      polls = [];
      loadedKey = null;
      if (rootEl) {
        rootEl.hidden = true;
        rootEl.replaceChildren();
      }
    },
  };
}
