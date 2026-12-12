import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { pickRandomAnonContentSlot } from '../../sdk/v2/client.mjs';
import {
  deriveAdminKemKeypair,
  deriveEpochKemKeypair,
  deriveReadToken,
} from '../../sdk/v2/crypto.mjs';
import {
  AuthorModerationPolicy,
  BoardContentKind,
  openAndVerifyBoardItem,
  projectBoardThreads,
} from './board.mjs';
import { PostingPolicy } from './community_settings.mjs';
import { buildInlineConfirmCard, ConfirmTone } from './confirm.mjs';
import { openAndVerifyJobListing, projectJobListings } from './jobs.mjs';
import { openAndVerifyPollItem } from './polls.mjs';
import {
  buildVerifiedTargetsIndex,
  collectStewardRecipients,
  deriveReportsTargetHash,
  EvidenceVerification,
  MAX_REPORT_NOTE_LEN,
  openAndVerifyReportItem,
  projectAbuseReports,
  ReportAttribution,
  ReportOp,
  ReportReason,
  reportReasonLabel,
  ReportResolution,
  ReportTargetKind,
  reportTargetKindLabel,
  resolveOnLogPrimaryClaim,
  resolveVerifiedReportTarget,
  sealAbuseReport,
  sealReportResolution,
  TargetVerification,
} from './reports.mjs';
import {
  buildBanHandleTagAction,
  buildHiddenObjectsSet,
  buildServerMuteAction,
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
    else if (key === 'disabled') node.disabled = Boolean(val);
    else if (key === 'checked') node.checked = Boolean(val);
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

function makeReadToken(ctx) {
  const token = deriveReadToken(hexToBytes(ctx.boardKeyHex), ctx.config.deploymentId, BigInt(ctx.targetEpoch));
  return { kind: 'read-token', token };
}

/**
 * Encrypts and submits an abuse report to all community Admins and active Moderators via `content/responses`.
 */
export async function submitAbuseReport({
  ctx,
  targetKind,
  targetId,
  targetEpoch = null,
  targetAuthorPkHex = null,
  targetAuthorClaimSeq = null,
  targetAuthorHandle = null,
  targetSnippet = '',
  reason,
  note = '',
  contactEvidence = null,
  anonymous = false,
}) {
  if (!ctx?.session || !ctx?.config || !ctx?.identity || !ctx?.standing?.confirmedClaimSeq || !ctx?.vaultRecord || !ctx?.boardKeyHex) {
    throw new Error('Membership session is not ready to submit a report.');
  }
  const ep = BigInt(ctx.targetEpoch);
  const recipients = collectStewardRecipients({
    protocolState: ctx.protocolState,
    targetEpoch: ep,
    excludePersonaPkHex: targetAuthorPkHex,
  });
  if (recipients.length === 0) {
    throw new Error('No administrator or moderator encryption keys are available to receive this report.');
  }
  const objectId = randomHex32();
  const targetHash = deriveReportsTargetHash(ctx.config.deploymentId, ep);
  const ciphertext = await sealAbuseReport({
    boardKey: hexToBytes(ctx.boardKeyHex),
    recipients,
    deploymentId: ctx.config.deploymentId,
    epoch: ep,
    objectId,
    targetKind,
    targetId,
    targetEpoch: targetEpoch ?? ep,
    targetAuthorPkHex,
    reason,
    note,
    contactEvidence,
    reporterAttribution: anonymous ? ReportAttribution.Anonymous : ReportAttribution.Handle,
    reporterClaimSeq: anonymous ? null : ctx.standing.confirmedClaimSeq,
    reporterSeed: anonymous ? null : ctx.identity.personaSeed0,
  });
  if (anonymous) {
    // Anonymous abuse reports authenticate strictly via Semaphore membership (zero claim_seq on the wire).
    // Burn the chosen slot locally BEFORE sending so even a 500 or dropped response never re-draws it.
    const slotBucket = `${String(ep)}:responses`;
    const usedSlots = ctx.vaultRecord?.anonUsedSlots?.[slotBucket] ?? [];
    const anonSlot = pickRandomAnonContentSlot(usedSlots);
    await ctx.recordAnonUsedSlot?.(ep, 'responses', anonSlot);
    try {
      await ctx.session.postAnonymousContent('responses', {
        epoch: ep,
        entropy: hexToBytes(ctx.vaultRecord.entropyHex),
        ciphertext,
        objectId,
        targetHash,
        anonSlot,
        credential: makeReadToken(ctx),
      });
    } catch (err) {
      if (err?.status === 409) {
        throw new Error('That anonymous slot was already used (for example on another device). You can submit again to try a different slot.');
      }
      throw err;
    }
  } else {
    await ctx.session.postContent('responses', {
      epoch: ep,
      claimSeq: BigInt(ctx.standing.confirmedClaimSeq),
      personaSeed: ctx.identity.personaSeed0,
      entropy: hexToBytes(ctx.vaultRecord.entropyHex),
      ciphertext,
      objectId,
      targetHash,
      credential: makeReadToken(ctx),
    });
  }
  return { objectId };
}

/**
 * Reusable inline Report Abuse form embedded inside Messages, Boards, Polls, and Roles.
 */
export function buildInlineReportForm({
  targetLabel,
  defaultReason = ReportReason.Harassment,
  allowAnonymous = true,
  hasSignedEvidence = false,
  disabled = false,
  onSubmit,
  onCancel,
}) {
  const reasonOptions = [
    ...(defaultReason === ReportReason.FakeContact ? [ReportReason.FakeContact] : []),
    ReportReason.Harassment,
    ReportReason.Spam,
    ReportReason.Doxxing,
    ReportReason.Policy,
    ...(defaultReason !== ReportReason.FakeContact ? [ReportReason.FakeContact] : []),
    ReportReason.Other,
  ];
  const reasonSelect = el('select', { id: 'report-reason-select', disabled }, reasonOptions.map(r => {
    const opt = el('option', { value: r, textContent: reportReasonLabel(r) });
    if (r === defaultReason) opt.selected = true;
    return opt;
  }));
  const noteInput = el('textarea', {
    id: 'report-note-input',
    rows: '2',
    maxlength: String(MAX_REPORT_NOTE_LEN),
    disabled,
    placeholder: hasSignedEvidence
      ? 'Optional context (the peer’s signed contact details will be attached automatically for cryptographic verification)…'
      : 'Optional context for community moderators (end-to-end encrypted)…',
  });
  const anonCheck = allowAnonymous
    ? el('input', { id: 'report-anon-checkbox', type: 'checkbox', disabled })
    : null;

  return el('div', { className: 'notice stack inline-confirmation', id: 'inline-report-form', role: 'region', 'aria-label': 'Report abuse' }, [
    el('strong', { textContent: `Report ${targetLabel}` }),
    hasSignedEvidence
      ? el('p', {
        className: 'hint',
        textContent: 'Includes the peer’s signed contact packet so moderators can verify what they sent. End-to-end encrypted to administrators and active moderators.',
      })
      : el('p', {
        className: 'hint',
        textContent: 'End-to-end encrypted so only community administrators and active moderators can read it.',
      }),
    el('label', {}, ['Reason', reasonSelect]),
    el('label', {}, ['Details (optional)', noteInput]),
    anonCheck
      ? el('label', { className: 'onboarding-check' }, [
        anonCheck,
        el('span', { textContent: 'Submit anonymously (hide my @handle from moderators)' }),
      ])
      : null,
    el('div', { className: 'actions' }, [
      el('button', {
        id: 'btn-submit-report',
        type: 'button',
        className: 'danger compact',
        disabled,
        textContent: 'Send encrypted report',
        onClick: () => void onSubmit({
          reason: reasonSelect.value,
          note: noteInput.value,
          anonymous: Boolean(anonCheck?.checked),
        }),
      }),
      el('button', {
        id: 'btn-cancel-report',
        type: 'button',
        className: 'ghost compact',
        disabled,
        textContent: 'Cancel',
        onClick: () => onCancel?.(),
      }),
    ]),
  ]);
}

function resolveStewardAuth(ctx) {
  if (ctx?.admin?.isAdmin && ctx.admin.actor) {
    return {
      kind: 'admin',
      modOpts: { admin: ctx.admin.actor },
      resolverKind: 'admin',
      resolverAdminIndex: ctx.admin.index,
      resolverSeed: ctx.admin.actor.ed25519,
      actorEd25519Seed: ctx.admin.actor.ed25519,
    };
  }
  if (ctx?.moderator?.isActive && ctx.moderator.actor) {
    return {
      kind: 'moderator',
      modOpts: { moderator: ctx.moderator.actor },
      resolverKind: 'moderator',
      resolverAdminIndex: null,
      resolverSeed: ctx.moderator.actor.ed25519,
      actorEd25519Seed: ctx.moderator.actor.ed25519,
    };
  }
  return null;
}

function resolveTargetClaim(protocolState, report) {
  if (!report?.targetAuthorPkHex) return null;
  const found = resolveOnLogPrimaryClaim({
    protocolState,
    personaPkHex: report.targetAuthorPkHex,
    preferredEpoch: report.targetEpoch ?? null,
  });
  return found ? { seq: found.claimSeq, claim: found.claim } : null;
}

function mapReportTargetToHideKind(targetKind) {
  switch (targetKind) {
    case ReportTargetKind.Post:
    case ReportTargetKind.Listing:
      return 'Post';
    case ReportTargetKind.Comment:
      return 'Comment';
    case ReportTargetKind.Poll:
      return 'Poll';
    default:
      return null;
  }
}

/**
 * Reusable Abuse Reports Triage Queue mounted inside `Administration` (for Admins)
 * and `Membership` (for non-Admin active Moderators).
 */
export function createReportsQueueController({ getContext, onChange = () => {}, onModerationApplied = async () => {} }) {
  let loading = false;
  let busyMessage = null;
  let statusMessage = null;
  let errorMessage = null;
  let verifiedItems = [];
  let loadedKey = null;
  let pendingConfirm = null;

  async function runBusy(label, fn) {
    busyMessage = label;
    errorMessage = null;
    statusMessage = null;
    onChange();
    try {
      await fn();
    } catch (err) {
      errorMessage = err?.message || String(err);
    } finally {
      busyMessage = null;
      onChange();
    }
  }

  async function fetchReports({ force = false } = {}) {
    const ctx = getContext();
    const steward = resolveStewardAuth(ctx);
    if (!steward || !ctx?.session || !ctx?.config || !ctx?.boardKeyHex || !ctx?.targetEpoch || !ctx?.vaultRecord) {
      verifiedItems = [];
      loadedKey = null;
      return;
    }
    const cacheKey = `${ctx.config.deploymentId}:${ctx.targetEpoch}:${ctx.identity?.personaPk0Hex ?? ''}:${String(ctx.protocolState?.treeSize ?? 0)}`;
    if (!force && loadedKey === cacheKey) return;
    loading = true;
    errorMessage = null;
    onChange();
    try {
      const liveEp = BigInt(ctx.targetEpoch);
      const initialEp = BigInt(ctx.config?.genesis?.initial_epoch ?? 1);
      const liveBoardKey = hexToBytes(ctx.boardKeyHex);
      const entropy = hexToBytes(ctx.vaultRecord.entropyHex);
      const adminKem = ctx.admin?.isAdmin ? deriveAdminKemKeypair(entropy, ctx.config.deploymentId) : null;

      let unwrappedKeys = null;
      try {
        if (typeof ctx.protocolState?.unwrapBackchainKeys === 'function') {
          unwrappedKeys = ctx.protocolState.unwrapBackchainKeys(liveEp, liveBoardKey);
        }
      } catch {
        unwrappedKeys = null;
      }

      // Check both liveEp and liveEp - 1n so open reports submitted right before rollover stay in triage.
      const reportEpochs = [liveEp];
      if (liveEp > initialEp) {
        reportEpochs.push(liveEp - 1n);
      }
      const boardKeysMap = ctx.vaultRecord?.boardKeys ?? {};
      const keyBytesForEpoch = targetEp => {
        if (targetEp === liveEp) return liveBoardKey;
        if (unwrappedKeys instanceof Map && unwrappedKeys.has(targetEp)) {
          return unwrappedKeys.get(targetEp);
        }
        const hex = boardKeysMap[String(targetEp)];
        return hex ? hexToBytes(hex) : null;
      };

      const initialItems = [];
      let anyTruncated = false;
      const contentEpochs = new Set();
      for (const repEp of reportEpochs) {
        const repBoardKey = keyBytesForEpoch(repEp);
        if (!repBoardKey) continue;
        const repCred = {
          kind: 'read-token',
          token: deriveReadToken(repBoardKey, ctx.config.deploymentId, repEp),
        };
        const rawItems = await ctx.session.readAllContent({ epoch: repEp, kind: 'responses', credential: repCred }).catch(() => []);
        if (rawItems?.truncated) anyTruncated = true;
        const stewardKeys = [];
        if (adminKem && ctx.admin.index >= 0) {
          stewardKeys.push({ id: `admin:${ctx.admin.index}`, secretKey: adminKem.secretKey });
        }
        if (ctx.moderator?.isActive && ctx.identity?.personaPk0Hex) {
          const epochKem = deriveEpochKemKeypair(entropy, ctx.config.deploymentId, repEp);
          stewardKeys.push({ id: `mod:${ctx.identity.personaPk0Hex.toLowerCase()}`, secretKey: epochKem.secretKey });
        }
        for (const rawItem of rawItems) {
          // Isolate each report row so one malformed/throwing item can never blank the steward queue.
          let opened;
          try {
            opened = await openAndVerifyReportItem({
              rawItem,
              boardKey: repBoardKey,
              stewardKeys,
              deploymentId: ctx.config.deploymentId,
              epoch: repEp,
              protocolState: ctx.protocolState,
              resolvedHandles: ctx.resolvedHandles,
            });
          } catch {
            continue;
          }
          if (opened?.ok) {
            initialItems.push(opened.item);
            if (
              opened.item.op === ReportOp.SubmitReport
              && (
                opened.item.targetKind === ReportTargetKind.Post
                || opened.item.targetKind === ReportTargetKind.Comment
                || opened.item.targetKind === ReportTargetKind.Poll
                || opened.item.targetKind === ReportTargetKind.Listing
              )
            ) {
              contentEpochs.add(String(opened.item.targetEpoch || repEp));
            }
          }
        }
      }

      // Locally decrypt & verify reported content objects so triage never trusts reporter-asserted fields.
      const verifiedPosts = [];
      const verifiedComments = [];
      const verifiedPolls = [];
      const verifiedListings = [];
      for (const epStr of contentEpochs) {
        let targetEp;
        try {
          targetEp = BigInt(epStr);
        } catch {
          continue;
        }
        const targetBoardKey = keyBytesForEpoch(targetEp);
        if (!targetBoardKey) continue;
        const epCred = {
          kind: 'read-token',
          token: deriveReadToken(targetBoardKey, ctx.config.deploymentId, targetEp),
        };
        const [rawBoard, rawComments, rawPolls] = await Promise.all([
          ctx.session.readAllContent({ epoch: targetEp, kind: 'board', credential: epCred }).catch(() => []),
          ctx.session.readAllContent({ epoch: targetEp, kind: 'comments', credential: epCred }).catch(() => []),
          ctx.session.readAllContent({ epoch: targetEp, kind: 'polls', credential: epCred }).catch(() => []),
        ]);
        if (rawBoard?.truncated || rawComments?.truncated || rawPolls?.truncated) {
          anyTruncated = true;
        }
        const hiddenObjects = buildHiddenObjectsSet(ctx.protocolState);
        const openedBoard = [];
        const openedJobs = [];
        for (const item of rawBoard) {
          try {
            // Steward audit explicitly inspects reported items regardless of current postingPolicy.
            const b = await openAndVerifyBoardItem({
              rawItem: item,
              kind: BoardContentKind.Board,
              boardKey: targetBoardKey,
              deploymentId: ctx.config.deploymentId,
              epoch: targetEp,
              protocolState: ctx.protocolState,
              hiddenObjects,
              resolvedHandles: ctx.resolvedHandles,
              authorModerationPolicy: AuthorModerationPolicy.IncludeForStewardAudit,
              postingPolicy: PostingPolicy.AllowAnonymous,
            });
            if (b.ok) {
              openedBoard.push(b.item);
              continue;
            }
            const j = await openAndVerifyJobListing({
              rawItem: item,
              boardKey: targetBoardKey,
              deploymentId: ctx.config.deploymentId,
              epoch: targetEp,
              protocolState: ctx.protocolState,
              hiddenObjects,
              resolvedHandles: ctx.resolvedHandles,
              authorModerationPolicy: AuthorModerationPolicy.IncludeForStewardAudit,
              postingPolicy: PostingPolicy.AllowAnonymous,
            });
            if (j.ok) openedJobs.push(j.item);
          } catch { /* Skip malformed item. */ }
        }
        const openedComments = [];
        for (const item of rawComments) {
          try {
            const c = await openAndVerifyBoardItem({
              rawItem: item,
              kind: BoardContentKind.Comments,
              boardKey: targetBoardKey,
              deploymentId: ctx.config.deploymentId,
              epoch: targetEp,
              protocolState: ctx.protocolState,
              hiddenObjects,
              resolvedHandles: ctx.resolvedHandles,
              authorModerationPolicy: AuthorModerationPolicy.IncludeForStewardAudit,
              postingPolicy: PostingPolicy.AllowAnonymous,
            });
            if (c.ok) openedComments.push(c.item);
          } catch { /* Skip malformed item. */ }
        }
        const threads = projectBoardThreads({
          postItems: openedBoard,
          commentItems: openedComments,
          mutedPks: [],
        });
        for (const t of threads) {
          verifiedPosts.push({ ...t, epoch: epStr });
          for (const c of t.comments ?? []) {
            verifiedComments.push({ ...c, epoch: epStr });
          }
        }
        for (const item of rawPolls) {
          try {
            const p = await openAndVerifyPollItem({
              rawItem: item,
              boardKey: targetBoardKey,
              deploymentId: ctx.config.deploymentId,
              epoch: targetEp,
              protocolState: ctx.protocolState,
              resolvedHandles: ctx.resolvedHandles,
              authorModerationPolicy: AuthorModerationPolicy.IncludeForStewardAudit,
            });
            if (p.ok) verifiedPolls.push({ ...p.poll, epoch: epStr });
          } catch { /* Skip malformed item. */ }
        }
        const listings = projectJobListings({ items: openedJobs, mutedPks: [] });
        for (const l of listings) {
          verifiedListings.push({ ...l, epoch: epStr });
        }
      }

      const verifiedTargets = buildVerifiedTargetsIndex({
        posts: verifiedPosts,
        comments: verifiedComments,
        polls: verifiedPolls,
        listings: verifiedListings,
      });
      const openedList = [];
      for (const item of initialItems) {
        if (item.op !== ReportOp.SubmitReport) {
          openedList.push(item);
          continue;
        }
        try {
          openedList.push({
            ...item,
            ...resolveVerifiedReportTarget({
              report: item,
              verifiedTargets,
              protocolState: ctx.protocolState,
              resolvedHandles: ctx.resolvedHandles,
            }),
          });
        } catch { /* Skip malformed target resolution. */ }
      }
      verifiedItems = openedList;
      if (anyTruncated) {
        statusMessage = 'Some report or target pages exceeded the 64-page client fetch limit for this term; newer items past page 64 are not shown.';
      }
      loadedKey = cacheKey;
    } catch (err) {
      errorMessage = err?.message || String(err);
    } finally {
      loading = false;
      onChange();
    }
  }

  async function publishResolution({ reportObjectId, resolution, note = '', excludePersonaPkHex = null }) {
    const ctx = getContext();
    const steward = resolveStewardAuth(ctx);
    if (!ctx?.session || !ctx?.config || !ctx?.protocolState || !steward) {
      throw new Error('Steward session is not ready to resolve report.');
    }
    const ep = BigInt(ctx.targetEpoch);
    const recipients = collectStewardRecipients({
      protocolState: ctx.protocolState,
      targetEpoch: ep,
      excludePersonaPkHex,
    });
    const objectId = randomHex32();
    const ciphertext = await sealReportResolution({
      boardKey: hexToBytes(ctx.boardKeyHex),
      recipients,
      deploymentId: ctx.config.deploymentId,
      epoch: ep,
      objectId,
      reportObjectId,
      resolution,
      note,
      resolverKind: steward.resolverKind,
      resolverAdminIndex: steward.resolverAdminIndex,
      resolverSeed: steward.resolverSeed,
    });
    await ctx.session.postContent('responses', {
      epoch: ep,
      claimSeq: BigInt(ctx.standing.confirmedClaimSeq),
      personaSeed: ctx.identity.personaSeed0,
      entropy: hexToBytes(ctx.vaultRecord.entropyHex),
      ciphertext,
      objectId,
      targetHash: deriveReportsTargetHash(ctx.config.deploymentId, ep),
      credential: makeReadToken(ctx),
    });
    await fetchReports({ force: true });
  }

  function buildReportCard({ report, ctx, steward, disabled }) {
    const isVerifiedTarget = report.targetVerification !== TargetVerification.Unverified;
    const authorLabel = !isVerifiedTarget
      ? 'Unverified target'
      : (report.targetAuthorHandle
        ? `@${report.targetAuthorHandle}`
        : (report.targetAuthorPkHex ? `key:${report.targetAuthorPkHex.slice(0, 10)}…` : 'Anonymous author'));
    const isAnonymousReport = report.reporterAttribution === ReportAttribution.Anonymous;
    const reporterLabel = isAnonymousReport
      ? 'Anonymous (unauthenticated member)'
      : (report.reporterHandle ? `@${report.reporterHandle}` : `claim #${report.reporterClaimSeq}`);

    const hideKind = mapReportTargetToHideKind(report.targetKind);
    const targetClaim = isVerifiedTarget ? resolveTargetClaim(ctx.protocolState, report) : null;
    const alreadyMuted = isVerifiedTarget && report.targetAuthorPkHex
      ? isServerMutedPersona({ protocolState: ctx.protocolState, personaPkHex: report.targetAuthorPkHex })
      : false;

    const evidenceNodes = [];
    if (report.evidenceStatus === EvidenceVerification.VerifiedSignedContact && report.contactEvidence) {
      const ev = report.contactEvidence;
      evidenceNodes.push(
        el('div', { className: 'reveal-packet', id: `report-evidence-${report.objectId.slice(0, 8)}` }, [
          el('div', { className: 'field-row' }, [
            el('span', { className: 'badge standing', textContent: 'Verified signed contact evidence' }),
            el('span', { className: 'hint', textContent: `Term ${ev.epoch} · Ed25519 verified` }),
          ]),
          el('div', { className: 'reveal-packet-row' }, [
            el('span', { className: 'eyebrow', textContent: 'Deposited name' }),
            el('p', { textContent: ev.name }),
          ]),
          el('div', { className: 'reveal-packet-row' }, [
            el('span', { className: 'eyebrow', textContent: 'Deposited contact' }),
            el('p', { textContent: ev.contact }),
          ]),
          ev.note
            ? el('div', { className: 'reveal-packet-row' }, [
              el('span', { className: 'eyebrow', textContent: 'Deposited note' }),
              el('p', { textContent: ev.note }),
            ])
            : null,
        ]),
      );
    } else if (report.evidenceStatus === EvidenceVerification.InvalidSignedContact) {
      evidenceNodes.push(el('p', {
        className: 'notice error',
        textContent: 'Warning: attached contact signature failed cryptographic verification and cannot be trusted.',
      }));
    }

    const actions = [];
    if (!report.resolved) {
      if (report.targetVerification === TargetVerification.VerifiedObject && hideKind && /^[0-9a-f]{64}$/u.test(report.targetId)) {
        actions.push(el('button', {
          type: 'button',
          className: 'secondary compact',
          disabled,
          textContent: `Hide ${reportTargetKindLabel(report.targetKind).toLowerCase()}`,
          onClick: () => {
            pendingConfirm = {
              key: `rep:${report.objectId}`,
              title: `Hide reported ${reportTargetKindLabel(report.targetKind).toLowerCase()}`,
              does: `Hides ${authorLabel}’s ${reportTargetKindLabel(report.targetKind).toLowerCase()} from all members and marks this report resolved.`,
              confirmLabel: 'Hide & resolve',
              tone: ConfirmTone.Danger,
              run: () => runBusy('Hiding reported item & resolving…', async () => {
                const liveCtx = getContext();
                const liveSteward = resolveStewardAuth(liveCtx);
                await liveCtx.session.submitModeration({
                  action: {
                    kind: 'HideObject',
                    epoch: String(report.targetEpoch || liveCtx.targetEpoch),
                    object_kind: hideKind,
                    object_id: report.targetId,
                    reason: `reported: ${report.reason}`,
                  },
                  ...liveSteward.modOpts,
                });
                await liveCtx.runtime.sync();
                await publishResolution({
                  reportObjectId: report.objectId,
                  resolution: ReportResolution.ActionTaken,
                  note: 'Hidden by moderation',
                  excludePersonaPkHex: report.targetAuthorPkHex,
                });
                await onModerationApplied();
                statusMessage = 'Reported item hidden and report marked resolved.';
              }),
            };
            onChange();
          },
        }));
      }

      if (targetClaim && report.targetAuthorPkHex && !alreadyMuted && report.targetAuthorPkHex !== ctx.identity?.personaPk0Hex) {
        actions.push(el('button', {
          type: 'button',
          className: 'secondary compact',
          disabled,
          textContent: `Server mute ${authorLabel}`,
          onClick: () => {
            pendingConfirm = {
              key: `rep:${report.objectId}`,
              title: `Server mute ${authorLabel}`,
              does: `Mutes ${authorLabel} for the current term (or until unmuted), and marks this report resolved. Use Ban to exclude a member across future terms.`,
              confirmLabel: `Mute ${authorLabel}`,
              tone: ConfirmTone.Danger,
              run: () => runBusy(`Server muting ${authorLabel}…`, async () => {
                const liveCtx = getContext();
                const liveSteward = resolveStewardAuth(liveCtx);
                const action = buildServerMuteAction({
                  epoch: String(liveCtx.targetEpoch),
                  targetPersonaPkHex: report.targetAuthorPkHex,
                  targetClaimSeq: targetClaim.seq,
                  op: ServerMuteOp.Mute,
                  reason: `reported: ${report.reason}`,
                });
                await liveCtx.session.submitModeration({ action, ...liveSteward.modOpts });
                await liveCtx.runtime.sync();
                await publishResolution({
                  reportObjectId: report.objectId,
                  resolution: ReportResolution.ActionTaken,
                  note: `Server muted ${authorLabel}`,
                  excludePersonaPkHex: report.targetAuthorPkHex,
                });
                await onModerationApplied();
                statusMessage = `${authorLabel} server muted and report resolved.`;
              }),
            };
            onChange();
          },
        }));
      }

      if (targetClaim && targetClaim.claim.tag != null && report.targetAuthorPkHex && report.targetAuthorPkHex !== ctx.identity?.personaPk0Hex) {
        actions.push(el('button', {
          type: 'button',
          className: 'danger compact',
          disabled,
          textContent: `Ban ${authorLabel}`,
          onClick: () => {
            pendingConfirm = {
              key: `rep:${report.objectId}`,
              title: `Ban ${authorLabel} from community`,
              does: `Bans ${authorLabel} from the community (read-only for this term and excluded from future terms), then marks this report resolved.`,
              finalNote: 'Only an administrator can later reverse a ban.',
              confirmLabel: `Ban ${authorLabel}`,
              tone: ConfirmTone.Danger,
              run: () => runBusy(`Banning ${authorLabel}…`, async () => {
                const liveCtx = getContext();
                const liveSteward = resolveStewardAuth(liveCtx);
                const action = buildBanHandleTagAction({
                  deploymentId: liveCtx.config.deploymentId,
                  epoch: String(liveCtx.targetEpoch),
                  targetClaimSeq: targetClaim.seq,
                  targetTag: targetClaim.claim.tag,
                  targetPersonaPkHex: report.targetAuthorPkHex,
                  banSlotIndex: liveCtx.protocolState?.globalBans?.length ?? 0,
                  actorEd25519Seed: liveSteward.actorEd25519Seed,
                  reason: `reported: ${report.reason}`,
                });
                await liveCtx.session.submitModeration({ action, ...liveSteward.modOpts });
                await liveCtx.runtime.sync();
                await publishResolution({
                  reportObjectId: report.objectId,
                  resolution: ReportResolution.ActionTaken,
                  note: `Banned ${authorLabel}`,
                  excludePersonaPkHex: report.targetAuthorPkHex,
                });
                await onModerationApplied();
                statusMessage = `${authorLabel} banned and report resolved.`;
              }),
            };
            onChange();
          },
        }));
      }

      actions.push(el('button', {
        type: 'button',
        className: 'ghost compact',
        disabled,
        textContent: 'Dismiss',
        onClick: () => void runBusy('Dismissing report…', async () => {
          await publishResolution({
            reportObjectId: report.objectId,
            resolution: ReportResolution.Dismissed,
            note: 'Dismissed by moderation',
            excludePersonaPkHex: report.targetAuthorPkHex,
          });
          statusMessage = 'Report dismissed.';
        }),
      }));
    }

    return el('article', { className: 'feed-item stack' }, [
      el('div', { className: 'field-row' }, [
        el('div', { className: 'actions' }, [
          el('span', { className: `badge ${report.resolved ? 'neutral' : 'danger'}`, textContent: reportReasonLabel(report.reason) }),
          el('span', { className: 'badge neutral', textContent: reportTargetKindLabel(report.targetKind) }),
          isAnonymousReport
            ? el('span', { className: 'badge neutral', textContent: 'Unauthenticated report' })
            : null,
          !isVerifiedTarget
            ? el('span', { className: 'badge danger', textContent: 'Unverified target' })
            : null,
        ]),
        el('span', { className: 'hint', textContent: formatTimestamp(report.createdAt) }),
      ]),
      el('p', {
        className: 'hint',
        textContent: `Target: ${authorLabel} · Reported by: ${reporterLabel}`,
      }),
      !isVerifiedTarget && report.evidenceStatus !== EvidenceVerification.InvalidSignedContact
        ? el('p', {
          className: 'notice error',
          textContent: 'Unverified target: reported item or contact evidence could not be verified against community records. One-click moderation actions are disabled.',
        })
        : null,
      report.targetVerification === TargetVerification.VerifiedObject && report.verifiedSnippet
        ? el('blockquote', { className: 'hint wrap', textContent: `“${report.verifiedSnippet}”` })
        : null,
      report.note
        ? el('p', { className: 'wrap', textContent: `Reporter note: ${report.note}` })
        : null,
      ...evidenceNodes,
      report.resolved
        ? el('p', {
          className: 'hint',
          textContent: (() => {
            const resolverLabel = report.resolvedByKind === 'admin'
              ? (report.resolvedByAdminIndex != null ? `Admin #${Number(report.resolvedByAdminIndex) + 1}` : 'Admin')
              : (report.resolvedByHandle
                ? `@${report.resolvedByHandle}`
                : (report.resolvedByPkHex ? `mod:${report.resolvedByPkHex.slice(0, 8)}…` : 'Moderator'));
            return `Resolved by ${resolverLabel} (${report.resolution === ReportResolution.ActionTaken ? 'action taken' : 'dismissed'})${report.resolutionNote ? ` · ${report.resolutionNote}` : ''}`;
          })(),
        })
        : el('div', { className: 'actions' }, actions),
      pendingConfirm?.key === `rep:${report.objectId}`
        ? buildInlineConfirmCard({
          ...pendingConfirm,
          disabled,
          onConfirm: () => { const fn = pendingConfirm.run; pendingConfirm = null; void fn(); },
          onCancel: () => { pendingConfirm = null; onChange(); },
        })
        : null,
    ]);
  }

  return {
    refresh(opts = {}) {
      return fetchReports(opts);
    },
    reset() {
      verifiedItems = [];
      loadedKey = null;
      pendingConfirm = null;
      statusMessage = null;
      errorMessage = null;
    },
    buildSection() {
      const ctx = getContext();
      const steward = resolveStewardAuth(ctx);
      if (!steward) return null;
      const cacheKey = `${ctx.config?.deploymentId ?? ''}:${ctx.targetEpoch ?? ''}:${ctx.identity?.personaPk0Hex ?? ''}:${String(ctx.protocolState?.treeSize ?? 0)}`;
      if (loadedKey !== cacheKey && !loading) {
        queueMicrotask(() => void fetchReports());
      }
      const disabled = Boolean(busyMessage || loading);
      const { openReports, resolvedReports } = projectAbuseReports({ items: verifiedItems });
      return el('section', { className: 'card', id: 'abuse-reports-card' }, [
        el('div', { className: 'panel-head' }, [
          el('h3', { textContent: 'Abuse reports' }),
          el('div', { className: 'actions' }, [
            el('span', {
              id: 'abuse-reports-count',
              className: `badge ${openReports.length > 0 ? 'danger' : 'neutral'}`,
              textContent: `${openReports.length} open`,
            }),
            el('button', {
              id: 'btn-refresh-reports',
              type: 'button',
              className: 'ghost compact',
              disabled,
              textContent: loading ? 'Refreshing…' : 'Refresh',
              onClick: () => void fetchReports({ force: true }),
            }),
          ]),
        ]),
        el('div', { className: 'panel-body stack' }, [
          statusMessage ? el('p', { className: 'notice', role: 'status', textContent: statusMessage }) : null,
          errorMessage ? el('p', { className: 'notice error', role: 'alert', textContent: errorMessage }) : null,
          busyMessage ? el('p', { className: 'hint', textContent: busyMessage }) : null,
          openReports.length > 0
            ? el('div', { className: 'feed' }, openReports.map(report => buildReportCard({ report, ctx, steward, disabled })))
            : el('p', { className: 'hint', textContent: loading ? 'Decrypting reports…' : 'No open abuse reports.' }),
          resolvedReports.length > 0
            ? el('details', { className: 'divider' }, [
              el('summary', { textContent: `Resolved reports (${resolvedReports.length})` }),
              el('div', { className: 'feed details-body' }, resolvedReports.map(report => buildReportCard({ report, ctx, steward, disabled }))),
            ])
            : null,
        ]),
      ]);
    },
  };
}
