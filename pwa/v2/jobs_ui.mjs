import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { deriveEpochKemKeypair, deriveReadToken } from '../../sdk/v2/crypto.mjs';
import { LinkPolicy, LinkSurface } from '../../sdk/v2/links.mjs';
import { decodeBase64 } from '../../sdk/v2/tlog.mjs';
import { BoardContentKind, deriveAnonEditKeypair, deriveAnonReplyKemKeypair } from './board.mjs';
import { PostingPolicy } from './community_settings.mjs';
import { buildInlineConfirmCard, ConfirmTone } from './confirm.mjs';
import {
  Availability,
  availabilityLabel,
  ExperienceBand,
  experienceLabel,
  filterJobCards,
  formatRevealPacket,
  JOB_TRACKS,
  JobCardKind,
  JobsOp,
  JobStatus,
  jobStatusLabel,
  JobVisibility,
  MAX_JOB_BODY_LEN,
  MAX_JOB_REPLY_LEN,
  MAX_JOB_TITLE_LEN,
  openAndVerifyJobListing,
  openAndVerifyJobReply,
  projectJobListings,
  sealJobListing,
  sealJobReply,
  WorkType,
  workTypeLabel,
} from './jobs.mjs';
import { attachLinkGuard } from './link_guard.mjs';
import { ReportReason, ReportTargetKind } from './reports.mjs';
import { buildInlineReportForm, submitAbuseReport } from './reports_ui.mjs';
import { buildHiddenObjectsSet, countUnreadPrivateReplies, isServerMutedPersona } from './unread.mjs';

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [key, val] of Object.entries(attrs)) {
    if (val === undefined || val === null || val === false) continue;
    if (key === 'className') node.className = val;
    else if (key === 'textContent') node.textContent = val;
    else if (key === 'hidden') node.hidden = Boolean(val);
    else if (key === 'checked') node.checked = Boolean(val);
    else if (key === 'selected') node.selected = Boolean(val);
    else if (key === 'disabled') node.disabled = Boolean(val);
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
  const bytes = new Uint8Array(32);
  globalThis.crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}

function formatTime(secs) {
  if (!Number.isFinite(secs) || secs <= 0) return '';
  try {
    return new Date(secs * 1000).toLocaleString(undefined, {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return '';
  }
}

function buildStatusRow(text) {
  return el('div', { className: 'onboarding-status', role: 'status' }, [
    el('span', { className: 'onboarding-spinner', 'aria-hidden': 'true' }),
    el('span', { textContent: text }),
  ]);
}

function buildSelect(options, selectedValue, { includeAllLabel = null, onChange = null, disabled = false, id = undefined } = {}) {
  const nodes = [];
  if (includeAllLabel !== null) {
    nodes.push(el('option', { value: '', textContent: includeAllLabel, selected: selectedValue === '' }));
  }
  for (const [value, label] of options) {
    nodes.push(el('option', { value, textContent: label, selected: selectedValue === value }));
  }
  return el('select', { id, disabled, onChange }, nodes);
}

/**
 * Mounts the feature-flagged `6 Roles` tab (`#jobs-root`), powered by domain-separated
 * AES-256-GCM listings on the `board` feed and X-Wing private replies on `responses`.
 */
export function mountJobsController({
  rootEl,
  badgeEl = null,
  getContext,
  getCommunitySettings = () => null,
  onDirectMessage = () => {},
  onMarkJobsRepliesSeen = async () => {},
}) {
  let active = false;
  let loading = false;
  let busyMessage = null;
  let errorMessage = null;
  let statusMessage = null;
  let loadedEpochKey = null;

  let verifiedItems = [];
  let jobReplies = [];

  let subviewKind = JobCardKind.Talent;
  let openComposerKind = null; // null | JobCardKind.Talent | JobCardKind.Role
  let filterQuery = '';
  let filterTrack = '';
  let filterExperience = '';
  let filterWorkType = '';
  let showClosed = false;

  let editingListingId = null;
  let replyingListingId = null;
  let reportingListingId = null;
  let pendingConfirm = null;

  function makeReadToken(ctx) {
    const token = deriveReadToken(hexToBytes(ctx.boardKeyHex), ctx.config.deploymentId, BigInt(ctx.targetEpoch));
    return { kind: 'read-token', token };
  }

  function resolveEpochBoardKeys(ctx) {
    const out = new Map();
    const targetEp = BigInt(ctx.targetEpoch);
    out.set(targetEp, hexToBytes(ctx.boardKeyHex));
    if (ctx.vaultRecord?.boardKeys && typeof ctx.vaultRecord.boardKeys === 'object') {
      for (const [epStr, hexKey] of Object.entries(ctx.vaultRecord.boardKeys)) {
        if (typeof hexKey === 'string' && /^[0-9a-f]{64}$/u.test(hexKey)) {
          out.set(BigInt(epStr), hexToBytes(hexKey));
        }
      }
    }
    try {
      const unwrapped = ctx.protocolState?.unwrapBackchainKeys?.(targetEp, hexToBytes(ctx.boardKeyHex));
      if (unwrapped instanceof Map) {
        for (const [ep, keyBytes] of unwrapped.entries()) {
          if (!out.has(ep)) out.set(ep, keyBytes);
        }
      }
    } catch { /* Back-chain keys optional on Term 1. */ }
    return [...out.entries()].sort((a, b) => (a[0] < b[0] ? -1 : (a[0] > b[0] ? 1 : 0)));
  }

  function updateJobsBadge() {
    if (!badgeEl) return;
    const ctx = getContext();
    const seenIds = ctx?.vaultRecord?.seenJobsReplyIds ?? [];
    const { unreadCount } = countUnreadPrivateReplies({ privateReplies: jobReplies, seenReplyIds: seenIds });
    badgeEl.textContent = unreadCount > 0 ? String(unreadCount) : '';
    badgeEl.hidden = unreadCount === 0;
  }

  async function fetchJobsData({ force = false } = {}) {
    const ctx = getContext();
    if (!ctx?.session || !ctx?.config || !ctx?.boardKeyHex || !ctx?.targetEpoch || !ctx?.vaultRecord) {
      verifiedItems = [];
      jobReplies = [];
      loadedEpochKey = null;
      updateJobsBadge();
      render();
      return;
    }
    if (!ctx.config.features?.jobs) {
      verifiedItems = [];
      jobReplies = [];
      updateJobsBadge();
      render();
      return;
    }
    const settings = getCommunitySettings();
    const effectivePostingPolicy = settings?.postingPolicy ?? PostingPolicy.HandleRequired;
    const settingsUpdatedAt = settings?.updatedAtMs ?? 0;
    const epochKey = `${ctx.config.deploymentId}:${ctx.targetEpoch}:${String(ctx.protocolState?.treeSize ?? 0)}:${effectivePostingPolicy}:${String(settingsUpdatedAt)}`;
    if (!force && loadedEpochKey === epochKey) {
      render();
      return;
    }
    loading = true;
    errorMessage = null;
    render();
    try {
      const credential = makeReadToken(ctx);
      const epochKeyPairs = resolveEpochBoardKeys(ctx);
      const entropy = hexToBytes(ctx.vaultRecord.entropyHex);
      const allListings = [];
      const allReplies = [];

      const ownPks = new Set(
        [ctx.identity?.personaPk0Hex, ctx.identity?.persistentPersonaPk0Hex].filter(Boolean),
      );

      let anyTruncated = false;
      const hiddenObjects = buildHiddenObjectsSet(ctx.protocolState);
      for (const [ep, boardKey] of epochKeyPairs) {
        const [rawBoard, rawResponses] = await Promise.all([
          ctx.session.readAllContent({ epoch: ep, kind: BoardContentKind.Board, credential }),
          ctx.session.readAllContent({ epoch: ep, kind: BoardContentKind.Responses, credential }),
        ]);
        if (rawBoard?.truncated || rawResponses?.truncated) {
          anyTruncated = true;
        }

        const epochOwnListingIds = new Set();
        const epochOwnAnonListingIds = new Set();
        for (const rawItem of rawBoard) {
          const opened = await openAndVerifyJobListing({
            rawItem,
            boardKey,
            deploymentId: ctx.config.deploymentId,
            epoch: ep,
            protocolState: ctx.protocolState,
            hiddenObjects,
            resolvedHandles: ctx.resolvedHandles,
            postingPolicy: effectivePostingPolicy,
          });
          if (opened.ok) {
            allListings.push(opened.item);
            if (opened.item.op === JobsOp.CreateListing) {
              if (opened.item.anonEditPkHex) {
                const derived = deriveAnonEditKeypair({
                  entropy,
                  deploymentId: ctx.config.deploymentId,
                  epoch: ep,
                  objectId: opened.item.objectId,
                });
                if (derived.publicKeyHex === opened.item.anonEditPkHex) {
                  epochOwnAnonListingIds.add(opened.item.objectId);
                }
              } else if (ownPks.has(opened.item.authorPkHex)) {
                epochOwnListingIds.add(opened.item.objectId);
              }
            }
          }
        }

        if ((epochOwnListingIds.size > 0 || epochOwnAnonListingIds.size > 0) && rawResponses.length > 0) {
          const kemKeypair = epochOwnListingIds.size > 0 ? deriveEpochKemKeypair(entropy, ctx.config.deploymentId, ep) : null;
          for (const rawResp of rawResponses) {
            const targetId = typeof rawResp?.target_hash === 'string' ? rawResp.target_hash.toLowerCase() : '';
            let recipientSecretKey = null;
            if (epochOwnAnonListingIds.has(targetId)) {
              recipientSecretKey = deriveAnonReplyKemKeypair({
                entropy,
                deploymentId: ctx.config.deploymentId,
                epoch: ep,
                objectId: targetId,
              }).secretKey;
            } else if (epochOwnListingIds.has(targetId) && kemKeypair) {
              recipientSecretKey = kemKeypair.secretKey;
            } else {
              continue;
            }
            const opened = await openAndVerifyJobReply({
              rawItem: rawResp,
              boardKey,
              recipientSecretKey,
              deploymentId: ctx.config.deploymentId,
              epoch: ep,
              protocolState: ctx.protocolState,
              resolvedHandles: ctx.resolvedHandles,
              postingPolicy: effectivePostingPolicy,
            });
            if (opened.ok) {
              allReplies.push(opened.reply);
            }
          }
        }
      }

      verifiedItems = allListings;
      jobReplies = allReplies.sort((a, b) => (b.createdAt - a.createdAt) || b.objectId.localeCompare(a.objectId));
      if (anyTruncated) {
        statusMessage = 'Some Roles pages exceeded the 64-page client fetch limit for this term; newer listings or replies past page 64 are not shown.';
      }
      loadedEpochKey = epochKey;
      updateJobsBadge();
    } catch (err) {
      errorMessage = err?.message || String(err);
    } finally {
      loading = false;
      render();
    }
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

  async function publishJobOp({ op, fields, anonymous = false, anonTargetObjectId = null }) {
    const ctx = getContext();
    if (!ctx?.session || !ctx?.config || !ctx?.boardKeyHex || !ctx?.identity || !ctx?.standing?.confirmedClaimSeq) {
      throw new Error('Claim your membership persona before posting to Roles.');
    }
    const ep = BigInt(ctx.targetEpoch);
    const objectId = randomHex32();
    const entropy = hexToBytes(ctx.vaultRecord.entropyHex);
    let sealArgs;
    const isAnonymousWrite = Boolean((anonymous && op === JobsOp.CreateListing) || anonTargetObjectId);
    if (anonymous && op === JobsOp.CreateListing) {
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
    const ciphertext = await sealJobListing({
      boardKey: hexToBytes(ctx.boardKeyHex),
      deploymentId: ctx.config.deploymentId,
      epoch: ep,
      objectId,
      op,
      fields,
      ...sealArgs,
    });
    if (isAnonymousWrite) {
      // Persist the chosen slot AFTER proof generation succeeds and BEFORE transmitting over the wire.
      const slotBucket = `${String(ep)}:${BoardContentKind.Board}`;
      const usedSlots = ctx.vaultRecord?.anonUsedSlots?.[slotBucket] ?? [];
      try {
        await ctx.session.postAnonymousContent(BoardContentKind.Board, {
          epoch: ep,
          entropy,
          ciphertext,
          objectId,
          targetHash: null,
          usedSlots,
          onBeforeSend: async ({ anonSlot }) => {
            if (typeof ctx.recordAnonUsedSlot === 'function') {
              await ctx.recordAnonUsedSlot(ep, BoardContentKind.Board, anonSlot);
            }
          },
          credential: makeReadToken(ctx),
        });
      } catch (err) {
        if (err?.status === 409) {
          throw new Error('That anonymous slot was already used (for example on another device). You can submit again to try a different slot and fresh listing ID.');
        }
        throw err;
      }
    } else {
      await ctx.session.postContent(BoardContentKind.Board, {
        epoch: ep,
        claimSeq: BigInt(ctx.standing.confirmedClaimSeq),
        personaSeed: ctx.identity.personaSeed0,
        entropy,
        ciphertext,
        objectId,
        targetHash: null,
        credential: makeReadToken(ctx),
      });
    }
    await fetchJobsData({ force: true });
    return objectId;
  }

  async function publishJobReply({ listing, body, reveal, attribution }) {
    const ctx = getContext();
    if (!ctx?.session || !ctx?.config || !ctx?.identity || !ctx?.standing?.confirmedClaimSeq) {
      throw new Error('Claim your membership persona before replying.');
    }
    const ep = BigInt(ctx.targetEpoch);
    const entropy = hexToBytes(ctx.vaultRecord.entropyHex);
    let recipientKemPub;
    if (listing.anonKemPub) {
      recipientKemPub = decodeBase64(listing.anonKemPub);
    } else {
      const recipientClaim = listing.authorClaimSeq != null
        ? ctx.protocolState?.claims?.get(BigInt(listing.authorClaimSeq))
        : null;
      if (!recipientClaim?.kemPubE) {
        throw new Error('Listing author encryption key is unavailable.');
      }
      recipientKemPub = decodeBase64(recipientClaim.kemPubE);
    }
    const objectId = randomHex32();
    const isAnonSender = attribution === 'anonymous';
    const anonSender = isAnonSender
      ? deriveAnonEditKeypair({ entropy, deploymentId: ctx.config.deploymentId, epoch: ep, objectId })
      : null;
    const ciphertext = await sealJobReply({
      boardKey: hexToBytes(ctx.boardKeyHex),
      recipientKemPub,
      deploymentId: ctx.config.deploymentId,
      epoch: ep,
      objectId,
      listingObjectId: listing.objectId,
      body,
      reveal,
      ...(isAnonSender
        ? { anonSenderSeed: anonSender.seed }
        : {
          attribution,
          senderClaimSeq: ctx.standing.confirmedClaimSeq,
          personaSeed: ctx.identity.personaSeed0,
        }),
    });
    if (isAnonSender) {
      // Persist the chosen slot AFTER proof generation succeeds and BEFORE transmitting over the wire.
      const slotBucket = `${String(ep)}:${BoardContentKind.Responses}`;
      const usedSlots = ctx.vaultRecord?.anonUsedSlots?.[slotBucket] ?? [];
      try {
        await ctx.session.postAnonymousContent(BoardContentKind.Responses, {
          epoch: ep,
          entropy,
          ciphertext,
          objectId,
          targetHash: listing.objectId,
          usedSlots,
          onBeforeSend: async ({ anonSlot }) => {
            if (typeof ctx.recordAnonUsedSlot === 'function') {
              await ctx.recordAnonUsedSlot(ep, BoardContentKind.Responses, anonSlot);
            }
          },
          credential: makeReadToken(ctx),
        });
      } catch (err) {
        if (err?.status === 409) {
          throw new Error('That anonymous slot was already used (for example on another device). You can submit again to try a different slot and fresh reply ID.');
        }
        throw err;
      }
    } else {
      await ctx.session.postContent(BoardContentKind.Responses, {
        epoch: ep,
        claimSeq: BigInt(ctx.standing.confirmedClaimSeq),
        personaSeed: ctx.identity.personaSeed0,
        entropy,
        ciphertext,
        objectId,
        targetHash: listing.objectId,
        credential: makeReadToken(ctx),
      });
    }
    statusMessage = 'Private reply sent (end-to-end encrypted to the listing author).';
  }

  function buildListingForm({ kind, initial = null, onCancel, onSubmitLabel, onSave, disabled, ctx }) {
    const isRole = kind === JobCardKind.Role;
    const settings = getCommunitySettings();
    const allowAnon = settings?.postingPolicy === PostingPolicy.AllowAnonymous;

    const titleInput = el('input', {
      type: 'text',
      maxlength: String(MAX_JOB_TITLE_LEN),
      required: 'true',
      disabled,
      placeholder: isRole ? 'e.g. Senior Policy Counsel' : 'e.g. Campaign Data Engineer · 6 yrs',
    });
    titleInput.value = initial?.title ?? '';

    const trackSelect = buildSelect(
      JOB_TRACKS.map(t => [t, t]),
      initial?.job?.track ?? JOB_TRACKS[0],
      { disabled },
    );
    const expSelect = buildSelect(
      Object.values(ExperienceBand).map(v => [v, experienceLabel(v)]),
      initial?.job?.experience ?? ExperienceBand.Mid,
      { disabled },
    );
    const workSelect = buildSelect(
      Object.values(WorkType).map(v => [v, workTypeLabel(v)]),
      initial?.job?.work_type ?? WorkType.FullTime,
      { disabled },
    );
    const availSelect = isRole
      ? null
      : buildSelect(
        Object.values(Availability).map(v => [v, availabilityLabel(v)]),
        initial?.job?.availability ?? Availability.Open,
        { disabled },
      );

    const locationInput = el('input', {
      type: 'text',
      maxlength: '80',
      required: 'true',
      disabled,
      placeholder: 'e.g. Washington, DC / Remote',
    });
    locationInput.value = initial?.job?.location ?? '';

    const compInput = isRole
      ? el('input', {
        type: 'text',
        maxlength: '80',
        disabled,
        placeholder: 'Optional (e.g. $130k–$160k)',
      })
      : null;
    if (compInput) compInput.value = initial?.job?.compensation ?? '';

    const skillsInput = el('input', {
      type: 'text',
      maxlength: '240',
      required: 'true',
      disabled,
      placeholder: 'Comma-separated (e.g. python, polling, sql)',
    });
    skillsInput.value = initial?.job?.skills ? initial.job.skills.join(', ') : '';

    const bodyInput = el('textarea', {
      rows: '4',
      maxlength: String(MAX_JOB_BODY_LEN),
      required: 'true',
      disabled,
      placeholder: isRole
        ? 'Describe the role, responsibilities, and timeline.'
        : 'Summarize your experience, focus areas, and what you are looking for.',
    });
    bodyInput.value = initial?.body ?? '';

    const viewerHandle = ctx.view?.handle || ctx.vaultRecord?.handle || null;
    const attrSelect = (!initial && allowAnon)
      ? buildSelect(
        [
          ['handle', viewerHandle ? `@${viewerHandle}` : 'Your handle'],
          ['anonymous', 'No handle (anonymous)'],
        ],
        'handle',
        { disabled },
      )
      : null;

    const actionsRow = el('div', { className: 'actions' }, [
      el('button', { type: 'submit', disabled, textContent: onSubmitLabel }),
      el('button', { type: 'button', className: 'ghost compact', disabled, textContent: 'Cancel', onClick: onCancel }),
    ]);

    const form = el('form', {
      className: 'stack',
      onSubmit: ev => {
        ev.preventDefault();
        if (disabled) return;
        try {
          linkGuard.assertAllowed();
        } catch (err) {
          errorMessage = err?.message || String(err);
          render();
          return;
        }
        const job = {
          v: 1,
          kind,
          track: trackSelect.value,
          experience: expSelect.value,
          work_type: workSelect.value,
          location: locationInput.value,
          skills: skillsInput.value,
          status: initial?.job?.status ?? JobStatus.Open,
          ...(isRole
            ? (compInput.value.trim() ? { compensation: compInput.value.trim() } : {})
            : { availability: availSelect.value }),
        };
        void onSave({
          title: titleInput.value,
          body: bodyInput.value,
          job,
          attribution: attrSelect ? attrSelect.value : 'handle',
        });
      },
    }, [
      el('label', {}, [isRole ? 'Role title' : 'Profile headline', titleInput]),
      el('div', { className: 'jobs-form-grid' }, [
        el('label', {}, ['Track', trackSelect]),
        el('label', {}, ['Experience', expSelect]),
        el('label', {}, ['Work type', workSelect]),
        isRole
          ? el('label', {}, ['Compensation (optional)', compInput])
          : el('label', {}, ['Availability', availSelect]),
      ]),
      el('div', { className: 'jobs-form-grid' }, [
        el('label', {}, ['Location', locationInput]),
        el('label', {}, ['Skills (1–12, comma-separated)', skillsInput]),
      ]),
      attrSelect ? el('label', {}, ['List as', attrSelect]) : null,
      el('label', {}, [isRole ? 'Role details' : 'Background summary', bodyInput]),
      actionsRow,
    ]);
    const linkGuard = attachLinkGuard({
      container: form,
      fields: [titleInput, bodyInput, locationInput],
      policy: ctx.config.links === LinkPolicy.Disallow ? LinkPolicy.Disallow : LinkPolicy.Plain,
      surface: LinkSurface.Board,
      insertBefore: actionsRow,
    });
    return form;
  }

  function render() {
    if (!rootEl) return;
    const ctx = getContext();
    if (!active || !ctx?.session || !ctx?.config || !ctx?.config.features?.jobs || !ctx?.boardKeyHex) {
      rootEl.hidden = true;
      rootEl.replaceChildren();
      return;
    }

    rootEl.hidden = false;
    const disabled = Boolean(busyMessage);
    const settings = getCommunitySettings();
    const allowAnon = settings?.postingPolicy === PostingPolicy.AllowAnonymous;
    const viewerHandle = ctx.view?.handle || ctx.vaultRecord?.handle || null;
    const viewerServerMuted = isServerMutedPersona({
      protocolState: ctx.protocolState,
      personaPkHex: ctx.identity?.personaPk0Hex,
    });
    if (viewerServerMuted && openComposerKind) openComposerKind = null;
    const canWrite = Boolean(ctx.standing?.confirmedClaimSeq) && !viewerServerMuted && (allowAnon || Boolean(viewerHandle));
    const isAdmin = Boolean(ctx.admin?.isAdmin);
    const isMod = Boolean(ctx.moderator?.isActive);
    const canModerate = isAdmin || isMod;

    const mutedSet = new Set(ctx.vaultRecord?.mutedPks ?? []);
    const allListings = projectJobListings({ items: verifiedItems, mutedPks: mutedSet });
    const visibility = showClosed ? JobVisibility.IncludeClosed : JobVisibility.ActiveOnly;

    const talentCount = filterJobCards(allListings, { kind: JobCardKind.Talent, visibility }).filter(l => !l.modHidden).length;
    const roleCount = filterJobCards(allListings, { kind: JobCardKind.Role, visibility }).filter(l => !l.modHidden).length;
    const visibleListings = filterJobCards(allListings, {
      kind: subviewKind,
      track: filterTrack,
      experience: filterExperience,
      workType: filterWorkType,
      query: filterQuery,
      visibility,
    });

    const ownPks = new Set(
      [ctx.identity?.personaPk0Hex, ctx.identity?.persistentPersonaPk0Hex].filter(Boolean),
    );
    const listingTitleById = new Map(allListings.map(l => [l.objectId, l.title]));

    const head = el('div', { className: 'view-head' }, [
      el('div', {}, [
        el('span', { className: 'eyebrow', textContent: '04 / Blind talent & roles' }),
        el('h2', { textContent: 'Roles and talent' }),
      ]),
      el('div', { className: 'view-actions' }, [
        el('button', {
          id: 'jobs-toggle-talent',
          type: 'button',
          className: openComposerKind === JobCardKind.Talent ? 'secondary' : '',
          disabled: disabled || !canWrite,
          textContent: openComposerKind === JobCardKind.Talent ? 'Close form' : '+ List a profile',
          onClick: () => {
            openComposerKind = openComposerKind === JobCardKind.Talent ? null : JobCardKind.Talent;
            render();
          },
        }),
        el('button', {
          id: 'jobs-toggle-role',
          type: 'button',
          className: openComposerKind === JobCardKind.Role ? '' : 'secondary',
          disabled: disabled || !canWrite,
          textContent: openComposerKind === JobCardKind.Role ? 'Close form' : '+ Post an open role',
          onClick: () => {
            openComposerKind = openComposerKind === JobCardKind.Role ? null : JobCardKind.Role;
            render();
          },
        }),
        el('button', {
          id: 'jobs-refresh',
          type: 'button',
          className: 'ghost compact',
          disabled: disabled || loading,
          textContent: loading ? 'Refreshing…' : 'Refresh',
          onClick: () => void fetchJobsData({ force: true }),
        }),
      ]),
    ]);

    const notices = [];
    if (statusMessage) notices.push(el('p', { className: 'notice', role: 'status', textContent: statusMessage }));
    if (errorMessage) notices.push(el('p', { className: 'notice error', role: 'alert', textContent: errorMessage }));
    if (busyMessage) notices.push(buildStatusRow(busyMessage));
    if (viewerServerMuted) {
      notices.push(el('p', {
        id: 'jobs-server-muted-banner',
        className: 'notice error',
        role: 'status',
        textContent: 'Your handle is muted by moderation for this term. Posting and replying in Roles are disabled until unmuted.',
      }));
    } else if (!canWrite) {
      notices.push(el('p', {
        className: 'notice',
        textContent: 'Claim a @handle in Membership before posting profiles or roles.',
      }));
    }

    const subviewBar = el('div', { className: 'actions' }, [
      el('button', {
        id: 'jobs-subview-talent',
        type: 'button',
        className: subviewKind === JobCardKind.Talent ? '' : 'secondary',
        'aria-pressed': subviewKind === JobCardKind.Talent ? 'true' : 'false',
        textContent: `Profiles (${talentCount})`,
        onClick: () => {
          subviewKind = JobCardKind.Talent;
          render();
        },
      }),
      el('button', {
        id: 'jobs-subview-roles',
        type: 'button',
        className: subviewKind === JobCardKind.Role ? '' : 'secondary',
        'aria-pressed': subviewKind === JobCardKind.Role ? 'true' : 'false',
        textContent: `Roles (${roleCount})`,
        onClick: () => {
          subviewKind = JobCardKind.Role;
          render();
        },
      }),
    ]);

    const composerSection = openComposerKind
      ? el('section', { className: 'compose-panel' }, [
        el('div', { className: 'panel-head' }, [
          el('h3', { textContent: openComposerKind === JobCardKind.Role ? 'Post an open role' : 'List a profile' }),
        ]),
        el('div', { className: 'panel-body' }, [
          buildListingForm({
            kind: openComposerKind,
            disabled,
            ctx,
            onSubmitLabel: openComposerKind === JobCardKind.Role ? 'Publish role' : 'Publish profile',
            onCancel: () => {
              openComposerKind = null;
              render();
            },
            onSave: async fields => {
              const targetKind = openComposerKind;
              const isAnonListing = fields.attribution === 'anonymous';
              await runBusy('Encrypting & publishing listing…', async () => {
                await publishJobOp({ op: JobsOp.CreateListing, fields, anonymous: isAnonListing });
                openComposerKind = null;
                subviewKind = targetKind;
                statusMessage = targetKind === JobCardKind.Role ? 'Open role published.' : 'Profile published.';
              });
            },
          }),
        ]),
      ])
      : null;

    // Filter bar
    const searchInput = el('input', {
      id: 'jobs-search',
      type: 'search',
      autocomplete: 'off',
      spellcheck: 'false',
      placeholder: 'e.g. python, polling, counsel, remote',
      onInput: ev => {
        filterQuery = ev.target.value;
        render();
      },
    });
    searchInput.value = filterQuery;

    const filterCard = el('section', { className: 'card' }, [
      el('div', { className: 'panel-body jobs-filters', id: 'jobs-filters' }, [
        el('label', {}, ['Search skills or keywords', searchInput]),
        el('label', {}, [
          'Track',
          buildSelect(JOB_TRACKS.map(t => [t, t]), filterTrack, {
            includeAllLabel: 'All tracks',
            onChange: ev => {
              filterTrack = ev.target.value;
              render();
            },
          }),
        ]),
        el('label', {}, [
          'Experience',
          buildSelect(Object.values(ExperienceBand).map(v => [v, experienceLabel(v)]), filterExperience, {
            includeAllLabel: 'Any experience',
            onChange: ev => {
              filterExperience = ev.target.value;
              render();
            },
          }),
        ]),
        el('label', {}, [
          'Work type',
          buildSelect(Object.values(WorkType).map(v => [v, workTypeLabel(v)]), filterWorkType, {
            includeAllLabel: 'Any work type',
            onChange: ev => {
              filterWorkType = ev.target.value;
              render();
            },
          }),
        ]),
        el('label', { className: 'jobs-closed-toggle' }, [
          el('input', {
            type: 'checkbox',
            id: 'jobs-show-closed',
            checked: showClosed,
            onChange: ev => {
              showClosed = Boolean(ev.target.checked);
              render();
            },
          }),
          el('span', { textContent: 'Show filled / paused' }),
        ]),
      ]),
    ]);

    // Listing feed
    const viewerEntropy = ctx.vaultRecord?.entropyHex ? hexToBytes(ctx.vaultRecord.entropyHex) : null;
    const isOwnListing = listing => {
      if (listing.anonEditPkHex && viewerEntropy) {
        try {
          const derived = deriveAnonEditKeypair({
            entropy: viewerEntropy,
            deploymentId: ctx.config.deploymentId,
            epoch: BigInt(listing.epoch ?? ctx.targetEpoch),
            objectId: listing.objectId,
          });
          return derived.publicKeyHex === listing.anonEditPkHex;
        } catch {
          return false;
        }
      }
      return Boolean(listing.authorPkHex && ownPks.has(listing.authorPkHex));
    };
    const cards = visibleListings.length > 0
      ? visibleListings.map(listing => {
        if (listing.modHidden) {
          const confirmUnhideNode = pendingConfirm?.key === `unhide:${listing.objectId}`
            ? buildInlineConfirmCard({
              title: pendingConfirm.title,
              does: pendingConfirm.does,
              confirmLabel: pendingConfirm.confirmLabel,
              tone: pendingConfirm.tone,
              disabled,
              onConfirm: () => {
                const fn = pendingConfirm.run;
                pendingConfirm = null;
                void fn();
              },
              onCancel: () => {
                pendingConfirm = null;
                render();
              },
            })
            : null;
          return el('article', { className: 'card job-card' }, [
            el('div', { className: 'panel-body stack' }, [
              el('div', { className: 'outline-footer outline-footer-flush' }, [
                el('span', { className: 'outline-meta', textContent: '[listing hidden by moderator]' }),
                canModerate
                  ? el('button', {
                    type: 'button',
                    className: 'ghost compact',
                    disabled,
                    textContent: 'Unhide',
                    onClick: () => {
                      pendingConfirm = {
                        key: `unhide:${listing.objectId}`,
                        title: 'Restore hidden listing',
                        does: 'Restores this listing so all members can see it again.',
                        tone: ConfirmTone.Normal,
                        confirmLabel: 'Restore listing',
                        run: () => runBusy('Restoring listing…', async () => {
                          const modOpts = isAdmin
                            ? { admin: ctx.admin.actor }
                            : { moderator: ctx.moderator.actor };
                          await ctx.session.submitModeration({
                            action: {
                              kind: 'UnhideObject',
                              epoch: String(listing.epoch),
                              object_kind: 'Post',
                              object_id: listing.objectId,
                              reason: 'restored by moderator',
                            },
                            ...modOpts,
                          });
                          await ctx.runtime.sync();
                          await fetchJobsData({ force: true });
                          statusMessage = 'Listing restored by moderation.';
                        }),
                      };
                      render();
                    },
                  })
                  : null,
              ]),
              confirmUnhideNode,
            ]),
          ]);
        }

        const isOwn = isOwnListing(listing);
        const writeDisabled = disabled || viewerServerMuted;
        const isAnon = listing.attribution === 'anonymous';
        const authorLabel = isAnon
          ? (isOwn ? 'Anonymous (you)' : 'Anonymous')
          : (listing.authorHandle ? `@${listing.authorHandle}` : `member #${listing.authorClaimSeq}`);
        const isRole = listing.job.kind === JobCardKind.Role;
        const closedStatus = isRole ? JobStatus.Filled : JobStatus.Paused;
        const isClosed = listing.job.status !== JobStatus.Open;

        const footerActions = [];
        if (isOwn) {
          footerActions.push(
            el('button', {
              type: 'button',
              className: 'secondary compact',
              disabled: writeDisabled,
              textContent: editingListingId === listing.objectId ? 'Close edit' : 'Edit',
              onClick: () => {
                editingListingId = editingListingId === listing.objectId ? null : listing.objectId;
                render();
              },
            }),
            el('button', {
              type: 'button',
              className: 'secondary compact',
              disabled: writeDisabled,
              textContent: isClosed ? 'Reopen' : (isRole ? 'Mark filled' : 'Pause'),
              onClick: () => void runBusy('Updating listing status…', async () => {
                await publishJobOp({
                  op: JobsOp.EditListing,
                  anonTargetObjectId: listing.anonEditPkHex ? listing.objectId : null,
                  fields: {
                    targetObjectId: listing.objectId,
                    title: listing.title,
                    body: listing.body,
                    job: { ...listing.job, status: isClosed ? JobStatus.Open : closedStatus },
                  },
                });
                statusMessage = isClosed ? 'Listing reopened.' : (isRole ? 'Role marked filled.' : 'Profile paused.');
              }),
            }),
            el('button', {
              type: 'button',
              className: 'danger compact',
              disabled: writeDisabled,
              textContent: 'Delete',
              onClick: () => {
                pendingConfirm = {
                  key: `del:${listing.objectId}`,
                  title: 'Delete listing',
                  does: `Deletes “${listing.title}” from the Roles board for all members.`,
                  tone: ConfirmTone.Danger,
                  confirmLabel: 'Delete listing',
                  run: () => runBusy('Deleting listing…', async () => {
                    await publishJobOp({
                      op: JobsOp.DeleteListing,
                      anonTargetObjectId: listing.anonEditPkHex ? listing.objectId : null,
                      fields: { targetObjectId: listing.objectId },
                    });
                    statusMessage = 'Listing deleted.';
                  }),
                };
                render();
              },
            }),
          );
        } else {
          footerActions.push(
            el('button', {
              type: 'button',
              className: 'secondary compact',
              disabled: writeDisabled || !ctx.standing?.confirmedClaimSeq,
              textContent: replyingListingId === listing.objectId ? 'Close reply' : 'Private reply',
              onClick: () => {
                replyingListingId = replyingListingId === listing.objectId ? null : listing.objectId;
                render();
              },
            }),
          );
          if (!isAnon) {
            footerActions.push(
              el('button', {
                type: 'button',
                className: 'ghost compact',
                disabled,
                textContent: 'Direct message',
                onClick: () => onDirectMessage(listing.authorPkHex),
              }),
            );
          }
          footerActions.push(
            el('button', {
              type: 'button',
              className: 'ghost compact',
              disabled: writeDisabled,
              textContent: 'Report',
              onClick: () => {
                reportingListingId = reportingListingId === listing.objectId ? null : listing.objectId;
                render();
              },
            }),
          );
        }

        if (canModerate) {
          footerActions.push(
            el('button', {
              type: 'button',
              className: 'ghost compact',
              disabled,
              textContent: 'Hide',
              onClick: () => {
                pendingConfirm = {
                  key: `hide:${listing.objectId}`,
                  title: 'Hide listing for all members',
                  does: `Hides “${listing.title}” from all members. Moderators can restore it later.`,
                  tone: ConfirmTone.Danger,
                  confirmLabel: 'Hide listing',
                  run: () => runBusy('Hiding listing…', async () => {
                    const modOpts = isAdmin
                      ? { admin: ctx.admin.actor }
                      : { moderator: ctx.moderator.actor };
                    await ctx.session.submitModeration({
                      action: {
                        kind: 'HideObject',
                        epoch: String(listing.epoch),
                        object_kind: 'Post',
                        object_id: listing.objectId,
                        reason: 'hidden by moderator',
                      },
                      ...modOpts,
                    });
                    await ctx.runtime.sync();
                    await fetchJobsData({ force: true });
                    statusMessage = 'Listing hidden by moderation.';
                  }),
                };
                render();
              },
            }),
          );
        }

        const editNode = editingListingId === listing.objectId
          ? el('div', { className: 'divider' }, [
            buildListingForm({
              kind: listing.job.kind,
              initial: listing,
              disabled,
              ctx,
              onSubmitLabel: 'Save changes',
              onCancel: () => {
                editingListingId = null;
                render();
              },
              onSave: async fields => {
                await runBusy('Saving listing edit…', async () => {
                  await publishJobOp({
                    op: JobsOp.EditListing,
                    anonTargetObjectId: listing.anonEditPkHex ? listing.objectId : null,
                    fields: {
                      targetObjectId: listing.objectId,
                      title: fields.title,
                      body: fields.body,
                      job: fields.job,
                    },
                  });
                  editingListingId = null;
                  statusMessage = 'Listing updated.';
                });
              },
            }),
          ])
          : null;

        let replyNode = null;
        if (replyingListingId === listing.objectId) {
          const replyBody = el('textarea', {
            rows: '3',
            maxlength: String(MAX_JOB_REPLY_LEN),
            required: 'true',
            disabled,
            placeholder: 'Write a private note readable only by the listing author…',
          });
          const revealName = el('input', { type: 'text', maxlength: '120', disabled, placeholder: 'Optional name / current role' });
          const revealContact = el('input', { type: 'text', maxlength: '240', disabled, placeholder: 'Optional contact (email, Signal, LinkedIn)' });
          const revealResume = el('textarea', { rows: '2', maxlength: '1200', disabled, placeholder: 'Optional short background / resume summary' });
          const replyAttr = allowAnon
            ? buildSelect(
              [
                ['handle', viewerHandle ? `@${viewerHandle}` : 'Your handle'],
                ['anonymous', 'No handle (anonymous)'],
              ],
              'handle',
              { disabled },
            )
            : null;
          replyNode = el('form', {
            className: 'stack divider',
            onSubmit: ev => {
              ev.preventDefault();
              if (disabled) return;
              const contactText = revealContact.value.trim();
              let reveal = '';
              if (contactText) {
                reveal = formatRevealPacket({
                  name: revealName.value,
                  contact: contactText,
                  resume: revealResume.value,
                });
              }
              void runBusy('Encrypting & sending private reply…', async () => {
                await publishJobReply({
                  listing,
                  body: replyBody.value,
                  reveal,
                  attribution: replyAttr ? replyAttr.value : 'handle',
                });
                replyingListingId = null;
              });
            },
          }, [
            el('label', {}, ['Private reply (end-to-end encrypted)', replyBody]),
            el('details', {}, [
              el('summary', { textContent: 'Optionally share contact / background packet' }),
              el('div', { className: 'stack details-body' }, [
                el('label', {}, ['Name / role', revealName]),
                el('label', {}, ['Contact details', revealContact]),
                el('label', {}, ['Background / resume summary', revealResume]),
              ]),
            ]),
            replyAttr ? el('label', {}, ['Reply as', replyAttr]) : null,
            el('div', { className: 'actions' }, [
              el('button', { type: 'submit', className: 'compact', disabled, textContent: 'Send private reply' }),
              el('button', {
                type: 'button',
                className: 'ghost compact',
                disabled,
                textContent: 'Cancel',
                onClick: () => {
                  replyingListingId = null;
                  render();
                },
              }),
            ]),
          ]);
        }

        const confirmNode = (pendingConfirm?.key === `del:${listing.objectId}` || pendingConfirm?.key === `hide:${listing.objectId}`)
          ? buildInlineConfirmCard({
            title: pendingConfirm.title,
            does: pendingConfirm.does,
            confirmLabel: pendingConfirm.confirmLabel,
            tone: pendingConfirm.tone,
            disabled,
            onConfirm: () => {
              const fn = pendingConfirm.run;
              pendingConfirm = null;
              void fn();
            },
            onCancel: () => {
              pendingConfirm = null;
              render();
            },
          })
          : null;

        const reportNode = reportingListingId === listing.objectId
          ? buildInlineReportForm({
            targetLabel: `listing “${listing.title}”`,
            defaultReason: ReportReason.Spam,
            allowAnonymous: true,
            disabled: writeDisabled,
            onCancel: () => {
              reportingListingId = null;
              render();
            },
            onSubmit: async ({ reason, note, anonymous }) => {
              await runBusy('Encrypting abuse report to moderators…', async () => {
                await submitAbuseReport({
                  ctx,
                  targetKind: ReportTargetKind.Listing,
                  targetId: listing.objectId,
                  targetEpoch: String(listing.epoch ?? ctx.targetEpoch),
                  targetAuthorPkHex: listing.authorPkHex ?? null,
                  targetAuthorClaimSeq: listing.authorClaimSeq ?? null,
                  targetAuthorHandle: listing.authorHandle ?? null,
                  targetSnippet: `${listing.title}: ${listing.body}`.slice(0, 200),
                  reason,
                  note,
                  anonymous,
                });
                reportingListingId = null;
                statusMessage = 'Encrypted abuse report sent to community moderators.';
              });
            },
          })
          : null;

        return el('article', { className: 'card job-card' }, [
          el('div', { className: 'panel-head' }, [
            el('div', {}, [
              el('h3', { textContent: listing.title }),
              el('span', {
                className: 'hint',
                textContent: `${authorLabel}${listing.edited ? ' · edited' : ''} · ${formatTime(listing.createdAt)}`,
              }),
            ]),
            el('span', {
              className: isClosed ? 'badge neutral' : 'badge standing',
              textContent: jobStatusLabel(listing.job),
            }),
          ]),
          el('div', { className: 'panel-body stack' }, [
            el('div', { className: 'actions' }, [
              el('span', { className: 'badge neutral', textContent: listing.job.track }),
              el('span', { className: 'badge neutral', textContent: experienceLabel(listing.job.experience) }),
              el('span', { className: 'badge neutral', textContent: workTypeLabel(listing.job.work_type) }),
              el('span', { className: 'badge neutral', textContent: listing.job.location }),
              listing.job.compensation ? el('span', { className: 'badge neutral', textContent: listing.job.compensation }) : null,
            ]),
            el('p', { className: 'wrap', textContent: listing.body }),
            el('div', { className: 'actions' }, listing.job.skills.map(s => el('code', { textContent: s }))),
            el('div', { className: 'actions' }, footerActions),
            confirmNode,
            reportNode,
            editNode,
            replyNode,
          ]),
        ]);
      })
      : [el('p', { className: 'hint', textContent: subviewKind === JobCardKind.Role ? 'No open roles match these filters.' : 'No profiles match these filters.' })];

    // Private replies to your listings
    const seenIds = ctx.vaultRecord?.seenJobsReplyIds ?? [];
    const { unreadCount, unreadIds } = countUnreadPrivateReplies({ privateReplies: jobReplies, seenReplyIds: seenIds });
    const replyCards = jobReplies.length > 0
      ? jobReplies.map(reply => {
        const isUnread = unreadIds.has(reply.objectId);
        const isAnon = reply.attribution === 'anonymous';
        const senderLabel = isAnon
          ? 'Anonymous'
          : (reply.senderHandle ? `@${reply.senderHandle}` : `member #${reply.senderClaimSeq}`);
        const listingTitle = listingTitleById.get(reply.listingObjectId) ?? `listing ${reply.listingObjectId.slice(0, 10)}…`;
        const rev = reply.parsedReveal;
        return el('article', { className: 'feed-item stack' }, [
          el('div', { className: 'field-row' }, [
            el('strong', { textContent: `${senderLabel} → ${listingTitle}${isUnread ? ' · NEW' : ''}` }),
            el('span', { className: 'hint', textContent: formatTime(reply.createdAt) }),
          ]),
          el('p', { className: 'wrap', textContent: reply.body }),
          rev?.contact
            ? el('div', { className: 'notice stack' }, [
              rev.name ? el('span', { textContent: `Name / Role: ${rev.name}` }) : null,
              el('span', { className: 'mono', textContent: `Contact: ${rev.contact}` }),
              rev.resume ? el('p', { className: 'wrap', textContent: rev.resume }) : null,
            ])
            : null,
          !isAnon
            ? el('div', { className: 'actions' }, [
              el('button', {
                type: 'button',
                className: 'secondary compact',
                textContent: 'Direct message',
                onClick: () => onDirectMessage(reply.senderPkHex),
              }),
            ])
            : null,
        ]);
      })
      : [el('p', { className: 'hint', textContent: 'No private replies to your listings yet.' })];

    const repliesSection = el('section', { className: 'card responses-card' }, [
      el('div', { className: 'panel-head' }, [
        el('h3', { textContent: 'Private replies to your listings' }),
        unreadCount > 0
          ? el('button', {
            id: 'jobs-mark-replies-read',
            type: 'button',
            className: 'ghost compact',
            textContent: `Mark ${unreadCount} read`,
            onClick: () => void onMarkJobsRepliesSeen([...unreadIds]).then(() => {
              updateJobsBadge();
              render();
            }),
          })
          : el('span', { className: 'eyebrow', textContent: 'Readable by you alone' }),
      ]),
      el('div', { className: 'panel-body stack' }, replyCards),
    ]);

    rootEl.replaceChildren(
      head,
      ...notices,
      subviewBar,
      ...(composerSection ? [composerSection] : []),
      filterCard,
      el('div', { id: 'jobs-list', className: 'jobs-feed stack' }, cards),
      repliesSection,
    );
  }

  return {
    setActive(isActive) {
      const wasActive = active;
      active = Boolean(isActive);
      if (active && !wasActive) {
        void fetchJobsData({ force: false });
      } else {
        if (!active) {
          statusMessage = null;
          errorMessage = null;
          pendingConfirm = null;
        }
        render();
      }
    },
    refresh() {
      if (active) {
        void fetchJobsData({ force: true });
      } else {
        void fetchJobsData({ force: false });
      }
    },
    dispose() {
      active = false;
      verifiedItems = [];
      jobReplies = [];
      loadedEpochKey = null;
      openComposerKind = null;
      editingListingId = null;
      replyingListingId = null;
      pendingConfirm = null;
      updateJobsBadge();
      if (rootEl) {
        rootEl.hidden = true;
        rootEl.replaceChildren();
      }
    },
  };
}
