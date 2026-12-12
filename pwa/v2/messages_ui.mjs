import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { deriveEpochKemKeypair, deriveReadToken } from '../../sdk/v2/crypto.mjs';
import { LinkPolicy, LinkSurface } from '../../sdk/v2/links.mjs';
import { decodeBase64 } from '../../sdk/v2/tlog.mjs';
import { buildInlineConfirmCard, ConfirmTone } from './confirm.mjs';
import {
  classifyIntroDecryptFailure,
  deriveIntroHid,
  deriveIntroView,
  IntroAction,
  IntroFailureAttribution,
  IntroPhase,
  IntroRejectReason,
  MAX_INTRO_CONTACT_LEN,
  MAX_INTRO_NAME_LEN,
  MAX_INTRO_NOTE_LEN,
  openAndVerifyIntroContact,
  resolveIntroRoleAndKeys,
  sealIntroContact,
  signIntroAction,
  wrapIntroDepositKey,
} from './intro.mjs';
import { attachLinkGuard } from './link_guard.mjs';
import { ReportReason, ReportTargetKind } from './reports.mjs';
import { buildInlineReportForm, submitAbuseReport } from './reports_ui.mjs';
import {
  DmOp,
  generateDmTargetHash,
  MAX_DM_BODY_LEN,
  openAndVerifyDirectMessage,
  projectDmConversations,
  sealDirectMessage,
} from './messages.mjs';
import { findOwnedHandle } from './onboarding.mjs';
import { countUnreadDirectMessages, isServerMutedPersona } from './unread.mjs';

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
  onSaveRevealedContact = null,
  onSavePendingIntro = null,
  onClearPendingIntro = null,
  onSelectPeer = null,
}) {
  let active = false;
  let loading = false;
  let busyMessage = null;
  let errorMessage = null;
  let statusMessage = null;
  let showNewDm = false;
  let showIgnored = false;
  let selectedPeerPk = null;
  let draftNewPeerPk = '';
  let pendingDeleteMsgId = null;
  let pendingIntroConfirm = null;
  let pendingReportHid = null;
  let pendingFocusComposer = false;
  let verifiedItems = [];
  let loadedKey = null;
  let lastViewerPkHex = null;
  const introStatusByHid = new Map();
  const introDecryptErrorByHid = new Map();
  const introOpenHids = new Set();
  let introDraft = { name: '', contact: '', note: '' };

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

  async function sendIntroAck({ ctx, epoch, hid, roleInfo, reqPkgHash, respPkgHash }) {
    const ep = BigInt(epoch);
    const ackSig = signIntroAction({
      deploymentId: ctx.config.deploymentId,
      epoch: ep,
      hid,
      role: roleInfo.role,
      action: IntroAction.Ack,
      reqPkgHash,
      respPkgHash,
      personaSeed: ctx.identity.personaSeed0,
    });
    const epKeyHex = String(ep) === String(ctx.targetEpoch)
      ? ctx.boardKeyHex
      : ctx.vaultRecord?.boardKeys?.[String(ep)];
    const ackCred = epKeyHex
      ? { kind: 'read-token', token: deriveReadToken(hexToBytes(epKeyHex), ctx.config.deploymentId, ep) }
      : makeReadToken(ctx);
    const acked = await ctx.session.applyIntroAction(IntroAction.Ack, {
      epoch: ep,
      hid,
      role: roleInfo.role,
      signature: ackSig,
      credential: ackCred,
    });
    if (onClearPendingIntro) {
      await onClearPendingIntro(hid);
    }
    if (acked?.exists) {
      introStatusByHid.set(hid, acked);
    } else {
      introStatusByHid.delete(hid);
    }
  }

  async function processIntroStatus({ ctx, epoch, peerPkHex, roleInfo, hid, status }) {
    const ep = BigInt(epoch);
    if (status?.exists) {
      introStatusByHid.set(hid, status);
    } else {
      introStatusByHid.delete(hid);
      introDecryptErrorByHid.delete(hid);
    }
    const savedContact = ctx.vaultRecord?.revealedContacts?.[hid] ?? null;
    const pendingIntro = ctx.vaultRecord?.pendingIntros?.[hid] ?? null;
    const view = deriveIntroView({ status, role: roleInfo.role, savedContact });
    if (view.needsAckRetry) {
      // Retry Ack after an earlier transient failure so server escrow ciphertext & local K are erased.
      try {
        await sendIntroAck({
          ctx,
          epoch: ep,
          hid,
          roleInfo,
          reqPkgHash: view.reqPkgHash,
          respPkgHash: view.respPkgHash,
        });
      } catch { /* Will retry on next refresh. */ }
      return;
    }
    if (view.needsDecrypt && view.peerCiphertextHex && view.peerKeyWrapHex) {
      // Pin expectedPackageHash strictly to the client-persisted hash signed at Accept
      // (never trust a server-supplied peerPkgHash at release time).
      const pinnedPeerHash = pendingIntro?.acceptedPeerPkgHash ?? null;
      if (!pinnedPeerHash) {
        introDecryptErrorByHid.set(hid, { reason: IntroRejectReason.MissingLocalPin, peerPkHex, epoch: String(ep) });
        introOpenHids.add(hid);
        return;
      }
      const entropy = hexToBytes(ctx.vaultRecord.entropyHex);
      const viewerKem = deriveEpochKemKeypair(entropy, ctx.config.deploymentId, ep);
      const opened = await openAndVerifyIntroContact({
        ciphertextHex: view.peerCiphertextHex,
        keyWrapHex: view.peerKeyWrapHex,
        expectedPackageHash: pinnedPeerHash,
        recipientSecretKey: viewerKem.secretKey,
        senderPkHex: peerPkHex,
        deploymentId: ctx.config.deploymentId,
        epoch: ep,
        hid,
        senderRole: roleInfo.peerRole,
      });
      if (!opened.ok) {
        introDecryptErrorByHid.set(hid, { reason: opened.reason, peerPkHex, epoch: String(ep) });
        introOpenHids.add(hid);
        return;
      }
      introDecryptErrorByHid.delete(hid);
      if (onSaveRevealedContact) {
        await onSaveRevealedContact(hid, {
          peerPkHex,
          epoch: String(ep),
          ...opened.contact,
        });
      }
      // Erase peer ciphertext & key wrap from Coordinator escrow immediately after saving locally.
      try {
        await sendIntroAck({
          ctx,
          epoch: ep,
          hid,
          roleInfo,
          reqPkgHash: view.reqPkgHash,
          respPkgHash: view.respPkgHash,
        });
      } catch {
        // Local contact is already safely saved; needsAckRetry will retry Ack on the next refresh.
      }
    }
  }

  async function refreshAllIntros(ctx, { unwrappedKeys = null } = {}) {
    if (!ctx?.session || !ctx?.config || !ctx?.identity?.personaPk0Hex || !ctx?.identity?.personaSeed0 || !ctx?.targetEpoch) {
      return;
    }
    const liveEp = BigInt(ctx.targetEpoch);
    const initialEp = BigInt(ctx.config?.genesis?.initial_epoch ?? 1);
    const epochsToCheck = [liveEp];
    if (liveEp > initialEp) {
      epochsToCheck.push(liveEp - 1n);
    }
    const viewerPkHex = ctx.identity.personaPk0Hex.toLowerCase();
    const seenLiveHids = new Set();
    for (const ep of epochsToCheck) {
      const keyBytes = ep === liveEp
        ? hexToBytes(ctx.boardKeyHex)
        : (unwrappedKeys?.get(ep) ?? (ctx.vaultRecord?.boardKeys?.[String(ep)] ? hexToBytes(ctx.vaultRecord.boardKeys[String(ep)]) : null));
      if (!keyBytes) continue;
      const epCred = {
        kind: 'read-token',
        token: deriveReadToken(keyBytes, ctx.config.deploymentId, ep),
      };
      let resp;
      try {
        resp = await ctx.session.listIntros({
          epoch: ep,
          personaSeed: ctx.identity.personaSeed0,
          credential: epCred,
        });
      } catch {
        continue;
      }
      const list = Array.isArray(resp?.intros) ? resp.intros : [];
      for (const status of list) {
        if (!status?.exists || typeof status.hid !== 'string') continue;
        const reqPk = typeof status.req_pk === 'string' ? status.req_pk.toLowerCase() : '';
        const respPk = typeof status.resp_pk === 'string' ? status.resp_pk.toLowerCase() : '';
        if (reqPk !== viewerPkHex && respPk !== viewerPkHex) continue;
        const peerPkHex = reqPk === viewerPkHex ? respPk : reqPk;
        let roleInfo;
        try {
          roleInfo = resolveIntroRoleAndKeys({ viewerPkHex, peerPkHex });
        } catch {
          continue;
        }
        seenLiveHids.add(status.hid.toLowerCase());
        await processIntroStatus({
          ctx,
          epoch: ep,
          peerPkHex,
          roleInfo,
          hid: status.hid.toLowerCase(),
          status,
        });
      }
    }
    for (const cachedHid of [...introStatusByHid.keys()]) {
      if (!seenLiveHids.has(cachedHid)) {
        introStatusByHid.delete(cachedHid);
      }
    }
    // Never wipe pendingIntros based on an unauthenticated listIntros omission (a misbehaving or
    // transient server could omit a row and destroy the local key K / peer hash pin). Only prune
    // pending entries whose epoch has aged past the rollover retention window (liveEp - 1).
    if (onClearPendingIntro && ctx.vaultRecord?.pendingIntros && typeof ctx.vaultRecord.pendingIntros === 'object') {
      for (const [pendingHid, entry] of Object.entries(ctx.vaultRecord.pendingIntros)) {
        try {
          if (entry?.epoch && BigInt(entry.epoch) + 1n < liveEp) {
            await onClearPendingIntro(pendingHid);
          }
        } catch { /* Keep malformed-epoch entries intact rather than silently wiping. */ }
      }
    }
  }

  function buildRevealSection({ ctx, activePeer, peerLabel, disabled, writeDisabled }) {
    if (!activePeer?.kemPubE || !ctx?.identity?.personaPk0Hex) return null;
    const liveEp = BigInt(ctx.targetEpoch);
    const initialEp = BigInt(ctx.config?.genesis?.initial_epoch ?? 1);
    let roleInfo;
    let liveHid;
    let prevHid = null;
    try {
      roleInfo = resolveIntroRoleAndKeys({
        viewerPkHex: ctx.identity.personaPk0Hex,
        peerPkHex: activePeer.pkHex,
      });
      liveHid = deriveIntroHid({
        deploymentId: ctx.config.deploymentId,
        epoch: liveEp,
        reqPkHex: roleInfo.reqPkHex,
        respPkHex: roleInfo.respPkHex,
      });
      if (liveEp > initialEp) {
        prevHid = deriveIntroHid({
          deploymentId: ctx.config.deploymentId,
          epoch: liveEp - 1n,
          reqPkHex: roleInfo.reqPkHex,
          respPkHex: roleInfo.respPkHex,
        });
      }
    } catch {
      return null;
    }

    // Never issue per-thread GETs on open (breaks bulk-read discipline); reuse bulk-fetched state
    // and fall back to a previous-term revealed or uncommitted intro if one survived rollover.
    const liveStatus = introStatusByHid.get(liveHid) ?? null;
    const liveSaved = ctx.vaultRecord?.revealedContacts?.[liveHid] ?? null;
    const prevStatus = prevHid ? (introStatusByHid.get(prevHid) ?? null) : null;
    const prevSaved = prevHid ? (ctx.vaultRecord?.revealedContacts?.[prevHid] ?? null) : null;
    const usePrevEpoch = Boolean(
      prevHid && !liveStatus && !liveSaved && (prevStatus || prevSaved || introDecryptErrorByHid.has(prevHid)),
    );
    const activeEp = usePrevEpoch ? (liveEp - 1n) : liveEp;
    const hid = usePrevEpoch ? prevHid : liveHid;
    const status = usePrevEpoch ? prevStatus : liveStatus;
    const savedContact = usePrevEpoch ? prevSaved : liveSaved;
    const decryptErr = introDecryptErrorByHid.get(hid) ?? null;
    const view = deriveIntroView({ status, role: roleInfo.role, savedContact });
    const summaryLabel = decryptErr
      ? 'Exchange real contact · Verification failed'
      : (view.committed
        ? 'Exchange real contact · Committed'
        : (view.hasActivity ? 'Exchange real contact · In progress' : 'Exchange real contact (double opt-in)'));

    const meter = el('span', { className: 'meter', 'aria-hidden': 'true' }, view.stages.map((stage, idx) => (
      el('i', { className: stage.done ? 'done' : (idx === view.currentStageIndex && view.hasActivity ? 'active' : '') })
    )));

    const stageGrid = el('div', { className: 'stage-grid' }, view.stages.map((stage, idx) => {
      const cls = stage.done
        ? 'stage-cell is-done'
        : (idx === view.currentStageIndex && view.hasActivity ? 'stage-cell is-current' : 'stage-cell');
      return el('div', { className: cls }, [
        el('span', { className: 'stage-num', textContent: `0${idx + 1}` }),
        el('span', { className: 'stage-name', textContent: stage.label }),
        el('span', { className: 'stage-note', textContent: stage.done ? 'Done' : (idx === view.currentStageIndex && view.hasActivity ? 'Next' : 'Pending') }),
      ]);
    }));

    const bodyNodes = [stageGrid];

    if (view.phase === IntroPhase.Idle || view.phase === IntroPhase.PeerDeposited) {
      if (view.phase === IntroPhase.PeerDeposited) {
        bodyNodes.push(el('p', {
          className: 'notice',
          role: 'status',
          textContent: `${peerLabel} sealed their contact details in escrow. Deposit yours below to unlock the double-opt-in confirmation step.`,
        }));
      }
      const nameInput = el('input', {
        id: 'intro-name',
        type: 'text',
        maxlength: String(MAX_INTRO_NAME_LEN),
        placeholder: 'Your real name or display name',
        disabled: writeDisabled,
        onInput: ev => { introDraft.name = ev.target.value; },
      });
      nameInput.value = introDraft.name;
      const contactInput = el('input', {
        id: 'intro-contact',
        type: 'text',
        maxlength: String(MAX_INTRO_CONTACT_LEN),
        placeholder: 'Signal, email, phone, or handle off-platform',
        disabled: writeDisabled,
        onInput: ev => { introDraft.contact = ev.target.value; },
      });
      contactInput.value = introDraft.contact;
      const noteInput = el('textarea', {
        id: 'intro-note',
        rows: '2',
        maxlength: String(MAX_INTRO_NOTE_LEN),
        placeholder: 'Optional note (e.g. best time to reach you)',
        disabled: writeDisabled,
        onInput: ev => { introDraft.note = ev.target.value; },
      });
      noteInput.value = introDraft.note;

      const actions = el('div', { className: 'actions' }, [
        el('button', {
          id: 'btn-intro-deposit',
          type: 'button',
          className: 'compact',
          disabled: writeDisabled,
          textContent: 'Seal & deposit into escrow',
          onClick: () => void runBusy('Encrypting & sealing your contact details in escrow…', async () => {
            const ep = liveEp;
            const entropy = hexToBytes(ctx.vaultRecord.entropyHex);
            // Stage 1 (Deposit): seal under a fresh per-deposit random 32-byte key K (not yet wrapped to peer).
            // Never overwrite an existing pending deposit key before the server accepts the deposit, so a
            // lost-response retry hitting 409 preserves the original matching key K.
            const { ciphertext, packageHash, depositKey } = await sealIntroContact({
              deploymentId: ctx.config.deploymentId,
              epoch: ep,
              hid: liveHid,
              role: roleInfo.role,
              contact: {
                name: nameInput.value,
                contact: contactInput.value,
                note: noteInput.value,
              },
              personaSeed: ctx.identity.personaSeed0,
            });
            const hadExistingPending = Boolean(ctx.vaultRecord?.pendingIntros?.[liveHid]?.depositKeyHex);
            if (!hadExistingPending && onSavePendingIntro) {
              await onSavePendingIntro(liveHid, {
                epoch: String(ep),
                depositKeyHex: bytesToHex(depositKey),
                ownPkgHash: packageHash,
                acceptedPeerPkgHash: null,
              });
            }
            const nextStatus = await ctx.session.depositIntro({
              epoch: ep,
              hid: liveHid,
              role: roleInfo.role,
              reqPkHex: roleInfo.reqPkHex,
              respPkHex: roleInfo.respPkHex,
              ciphertext,
              claimSeq: BigInt(ctx.standing.confirmedClaimSeq),
              personaSeed: ctx.identity.personaSeed0,
              entropy,
              credential: makeReadToken(ctx),
            });
            if (hadExistingPending && onSavePendingIntro) {
              await onSavePendingIntro(liveHid, {
                epoch: String(ep),
                depositKeyHex: bytesToHex(depositKey),
                ownPkgHash: packageHash,
                acceptedPeerPkgHash: null,
              });
            }
            introDraft = { name: '', contact: '', note: '' };
            introOpenHids.add(liveHid);
            await processIntroStatus({ ctx: getContext() ?? ctx, epoch: ep, peerPkHex: activePeer.pkHex, roleInfo, hid: liveHid, status: nextStatus });
            statusMessage = `Encrypted contact details deposited in escrow for ${peerLabel}.`;
          }),
        }),
        view.canCancel
          ? el('button', {
            id: 'btn-intro-cancel',
            type: 'button',
            className: 'ghost compact',
            disabled,
            textContent: 'Decline & clear',
            onClick: () => {
              pendingIntroConfirm = {
                key: `cancel:${hid}`,
                title: 'Decline contact exchange',
                does: `Erases the pending escrowed deposit with ${peerLabel}. Neither contact package will be released.`,
                confirmLabel: 'Decline & erase',
                tone: ConfirmTone.Danger,
                run: () => runBusy('Canceling escrow & erasing deposit…', async () => {
                  const ep = activeEp;
                  const sig = signIntroAction({
                    deploymentId: ctx.config.deploymentId,
                    epoch: ep,
                    hid,
                    role: roleInfo.role,
                    action: IntroAction.Cancel,
                    reqPkgHash: view.reqPkgHash,
                    respPkgHash: view.respPkgHash,
                    personaSeed: ctx.identity.personaSeed0,
                  });
                  const epKeyHex = ep === liveEp ? ctx.boardKeyHex : ctx.vaultRecord?.boardKeys?.[String(ep)];
                  const cred = epKeyHex
                    ? { kind: 'read-token', token: deriveReadToken(hexToBytes(epKeyHex), ctx.config.deploymentId, ep) }
                    : makeReadToken(ctx);
                  const nextStatus = await ctx.session.applyIntroAction(IntroAction.Cancel, {
                    epoch: ep,
                    hid,
                    role: roleInfo.role,
                    signature: sig,
                    credential: cred,
                  });
                  if (onClearPendingIntro) {
                    await onClearPendingIntro(hid);
                  }
                  await processIntroStatus({ ctx: getContext() ?? ctx, epoch: ep, peerPkHex: activePeer.pkHex, roleInfo, hid, status: nextStatus });
                  statusMessage = 'Pending contact exchange canceled and erased from escrow.';
                }),
              };
              render();
            },
          })
          : null,
      ]);
      bodyNodes.push(
        el('div', { className: 'stack' }, [
          el('label', {}, ['Real name / display name', nameInput]),
          el('label', {}, ['Contact details', contactInput]),
          el('label', {}, ['Optional note', noteInput]),
          actions,
          el('p', {
            className: 'hint',
            textContent: `End-to-end encrypted to ${peerLabel} and held in escrow until both of you confirm — neither person can see the other’s contact early.`,
          }),
        ]),
      );
    } else if (view.phase === IntroPhase.WaitingPeerDeposit) {
      bodyNodes.push(
        el('p', {
          className: 'notice',
          role: 'status',
          textContent: `Your contact details are sealed in escrow. Waiting for ${peerLabel} to deposit theirs before either of you can confirm release.`,
        }),
        el('div', { className: 'actions' }, [
          el('button', {
            id: 'btn-intro-refresh',
            type: 'button',
            className: 'secondary compact',
            disabled,
            textContent: 'Check status',
            onClick: () => void runBusy('Checking contact exchange status…', async () => {
              await refreshAllIntros(ctx);
            }),
          }),
          el('button', {
            id: 'btn-intro-cancel',
            type: 'button',
            className: 'danger compact',
            disabled,
            textContent: 'Cancel & erase deposit',
            onClick: () => {
              pendingIntroConfirm = {
                key: `cancel:${hid}`,
                title: 'Cancel contact exchange',
                does: `Erases your escrowed contact deposit with ${peerLabel}. Nothing has been revealed.`,
                confirmLabel: 'Cancel & erase',
                tone: ConfirmTone.Danger,
                run: () => runBusy('Canceling escrow & erasing deposit…', async () => {
                  const ep = activeEp;
                  const sig = signIntroAction({
                    deploymentId: ctx.config.deploymentId,
                    epoch: ep,
                    hid,
                    role: roleInfo.role,
                    action: IntroAction.Cancel,
                    reqPkgHash: view.reqPkgHash,
                    respPkgHash: view.respPkgHash,
                    personaSeed: ctx.identity.personaSeed0,
                  });
                  const epKeyHex = ep === liveEp ? ctx.boardKeyHex : ctx.vaultRecord?.boardKeys?.[String(ep)];
                  const cred = epKeyHex
                    ? { kind: 'read-token', token: deriveReadToken(hexToBytes(epKeyHex), ctx.config.deploymentId, ep) }
                    : makeReadToken(ctx);
                  const nextStatus = await ctx.session.applyIntroAction(IntroAction.Cancel, {
                    epoch: ep,
                    hid,
                    role: roleInfo.role,
                    signature: sig,
                    credential: cred,
                  });
                  if (onClearPendingIntro) {
                    await onClearPendingIntro(hid);
                  }
                  await processIntroStatus({ ctx: getContext() ?? ctx, epoch: ep, peerPkHex: activePeer.pkHex, roleInfo, hid, status: nextStatus });
                  statusMessage = 'Contact exchange canceled and escrowed ciphertext erased.';
                }),
              };
              render();
            },
          }),
        ]),
      );
    } else if (view.phase === IntroPhase.ReadyToAccept) {
      bodyNodes.push(
        el('p', {
          className: 'notice',
          role: 'status',
          textContent: `Both encrypted contact packages are in escrow. Confirm release below — both packages unlock simultaneously once both you and ${peerLabel} confirm.`,
        }),
        el('div', { className: 'actions' }, [
          el('button', {
            id: 'btn-intro-accept',
            type: 'button',
            className: 'compact',
            disabled: writeDisabled,
            textContent: 'Confirm & release both',
            onClick: () => {
              pendingIntroConfirm = {
                key: `accept:${hid}`,
                title: 'Confirm mutual contact reveal',
                does: `Signs release for both escrowed packages with ${peerLabel} (${view.reqPkgHash?.slice(0, 8)}… / ${view.respPkgHash?.slice(0, 8)}…).`,
                finalNote: 'Once both parties confirm, both encrypted contact packages are released simultaneously and cannot be canceled.',
                confirmLabel: 'Confirm mutual release',
                tone: ConfirmTone.Normal,
                run: () => runBusy('Wrapping decryption key & signing mutual release…', async () => {
                  const ep = activeEp;
                  // Stage 2 (Accept): verify local deposit key K matches the exact package hash stored on
                  // the server before wrapping K to the peer, preventing one-sided reveals after retries.
                  const pending = ctx.vaultRecord?.pendingIntros?.[hid] ?? null;
                  if (!pending?.depositKeyHex || !pending?.ownPkgHash) {
                    throw new Error('This pending deposit was created on another device or cleared locally. Cancel and deposit again from this device.');
                  }
                  if (!view.ownPkgHash || pending.ownPkgHash.toLowerCase() !== view.ownPkgHash.toLowerCase()) {
                    throw new Error('Your local deposit key does not match the encrypted package on the server (for example after an interrupted retry or deposit on another device). Cancel and deposit again from this device.');
                  }
                  const depositKey = hexToBytes(pending.depositKeyHex);
                  if (onSavePendingIntro) {
                    await onSavePendingIntro(hid, {
                      epoch: String(ep),
                      depositKeyHex: pending.depositKeyHex,
                      ownPkgHash: pending.ownPkgHash,
                      acceptedPeerPkgHash: view.peerPkgHash,
                    });
                  }
                  const { keyWrap, keyWrapHash } = await wrapIntroDepositKey({
                    depositKey,
                    recipientKemPub: decodeBase64(activePeer.kemPubE),
                    deploymentId: ctx.config.deploymentId,
                    epoch: ep,
                    hid,
                    role: roleInfo.role,
                  });
                  const sig = signIntroAction({
                    deploymentId: ctx.config.deploymentId,
                    epoch: ep,
                    hid,
                    role: roleInfo.role,
                    action: IntroAction.Accept,
                    reqPkgHash: view.reqPkgHash,
                    respPkgHash: view.respPkgHash,
                    keyWrapHash,
                    personaSeed: ctx.identity.personaSeed0,
                  });
                  const nextStatus = await ctx.session.applyIntroAction(IntroAction.Accept, {
                    epoch: ep,
                    hid,
                    role: roleInfo.role,
                    keyWrap,
                    signature: sig,
                    credential: makeReadToken(ctx),
                  });
                  introOpenHids.add(hid);
                  await processIntroStatus({ ctx: getContext() ?? ctx, epoch: ep, peerPkHex: activePeer.pkHex, roleInfo, hid, status: nextStatus });
                  statusMessage = nextStatus.committed
                    ? `Mutual reveal committed! ${peerLabel}'s verified contact details are unlocked below.`
                    : `Release confirmed. Waiting for ${peerLabel} to confirm.`;
                }),
              };
              render();
            },
          }),
          el('button', {
            id: 'btn-intro-cancel',
            type: 'button',
            className: 'danger compact',
            disabled,
            textContent: 'Cancel & erase',
            onClick: () => {
              pendingIntroConfirm = {
                key: `cancel:${hid}`,
                title: 'Cancel contact exchange',
                does: `Erases both uncommitted escrowed deposits with ${peerLabel}. Neither contact package will be released.`,
                confirmLabel: 'Cancel & erase',
                tone: ConfirmTone.Danger,
                run: () => runBusy('Canceling escrow & erasing deposits…', async () => {
                  const ep = activeEp;
                  const sig = signIntroAction({
                    deploymentId: ctx.config.deploymentId,
                    epoch: ep,
                    hid,
                    role: roleInfo.role,
                    action: IntroAction.Cancel,
                    reqPkgHash: view.reqPkgHash,
                    respPkgHash: view.respPkgHash,
                    personaSeed: ctx.identity.personaSeed0,
                  });
                  const epKeyHex = ep === liveEp ? ctx.boardKeyHex : ctx.vaultRecord?.boardKeys?.[String(ep)];
                  const cred = epKeyHex
                    ? { kind: 'read-token', token: deriveReadToken(hexToBytes(epKeyHex), ctx.config.deploymentId, ep) }
                    : makeReadToken(ctx);
                  const nextStatus = await ctx.session.applyIntroAction(IntroAction.Cancel, {
                    epoch: ep,
                    hid,
                    role: roleInfo.role,
                    signature: sig,
                    credential: cred,
                  });
                  if (onClearPendingIntro) {
                    await onClearPendingIntro(hid);
                  }
                  await processIntroStatus({ ctx: getContext() ?? ctx, epoch: ep, peerPkHex: activePeer.pkHex, roleInfo, hid, status: nextStatus });
                  statusMessage = 'Contact exchange canceled and escrowed deposits erased.';
                }),
              };
              render();
            },
          }),
        ]),
      );
    } else if (view.phase === IntroPhase.WaitingPeerAccept) {
      bodyNodes.push(
        el('p', {
          className: 'notice',
          role: 'status',
          textContent: `You confirmed release. Waiting for ${peerLabel} to confirm — neither contact package is released until they do.`,
        }),
        el('div', { className: 'actions' }, [
          el('button', {
            id: 'btn-intro-refresh',
            type: 'button',
            className: 'secondary compact',
            disabled,
            textContent: 'Check status',
            onClick: () => void runBusy('Checking contact exchange status…', async () => {
              await refreshAllIntros(ctx);
            }),
          }),
          el('button', {
            id: 'btn-intro-cancel',
            type: 'button',
            className: 'danger compact',
            disabled,
            textContent: 'Cancel & erase',
            onClick: () => {
              pendingIntroConfirm = {
                key: `cancel:${hid}`,
                title: 'Cancel before peer confirms',
                does: `Withdraws your confirmation and erases both uncommitted escrowed deposits with ${peerLabel}.`,
                confirmLabel: 'Cancel & erase',
                tone: ConfirmTone.Danger,
                run: () => runBusy('Canceling escrow & erasing deposits…', async () => {
                  const ep = activeEp;
                  const sig = signIntroAction({
                    deploymentId: ctx.config.deploymentId,
                    epoch: ep,
                    hid,
                    role: roleInfo.role,
                    action: IntroAction.Cancel,
                    reqPkgHash: view.reqPkgHash,
                    respPkgHash: view.respPkgHash,
                    personaSeed: ctx.identity.personaSeed0,
                  });
                  const epKeyHex = ep === liveEp ? ctx.boardKeyHex : ctx.vaultRecord?.boardKeys?.[String(ep)];
                  const cred = epKeyHex
                    ? { kind: 'read-token', token: deriveReadToken(hexToBytes(epKeyHex), ctx.config.deploymentId, ep) }
                    : makeReadToken(ctx);
                  const nextStatus = await ctx.session.applyIntroAction(IntroAction.Cancel, {
                    epoch: ep,
                    hid,
                    role: roleInfo.role,
                    signature: sig,
                    credential: cred,
                  });
                  if (onClearPendingIntro) {
                    await onClearPendingIntro(hid);
                  }
                  await processIntroStatus({ ctx: getContext() ?? ctx, epoch: ep, peerPkHex: activePeer.pkHex, roleInfo, hid, status: nextStatus });
                  statusMessage = 'Contact exchange canceled before commit and erased from escrow.';
                }),
              };
              render();
            },
          }),
        ]),
      );
    } else if (view.phase === IntroPhase.Committed) {
      if (view.revealedContact) {
        const rows = [
          el('div', { className: 'reveal-packet-row' }, [
            el('span', { className: 'eyebrow', textContent: 'Name' }),
            el('p', { id: 'revealed-contact-name', textContent: view.revealedContact.name }),
          ]),
          el('div', { className: 'reveal-packet-row' }, [
            el('span', { className: 'eyebrow', textContent: 'Contact' }),
            el('p', { id: 'revealed-contact-detail', textContent: view.revealedContact.contact }),
          ]),
        ];
        if (view.revealedContact.note) {
          rows.push(el('div', { className: 'reveal-packet-row' }, [
            el('span', { className: 'eyebrow', textContent: 'Note' }),
            el('p', { id: 'revealed-contact-note', textContent: view.revealedContact.note }),
          ]));
        }
        bodyNodes.push(
          el('div', { className: 'reveal-packet', id: 'revealed-contact-card' }, rows),
          el('p', {
            className: 'hint',
            textContent: view.ownAcked
              ? `Verified from ${peerLabel}. Saved privately on this device; temporary server copy erased.`
              : `Verified from ${peerLabel}. Saved privately on this device.`,
          }),
          el('div', { className: 'actions' }, [
            el('button', {
              id: 'btn-report-contact',
              type: 'button',
              className: 'ghost compact',
              disabled: writeDisabled,
              textContent: pendingReportHid === hid ? 'Close report' : 'Report fake / abusive contact',
              onClick: () => {
                pendingReportHid = pendingReportHid === hid ? null : hid;
                render();
              },
            }),
          ]),
        );
        if (pendingReportHid === hid) {
          const rc = view.revealedContact;
          const hasSignedEvidence = Boolean(rc.senderSig && rc.senderRole);
          bodyNodes.push(buildInlineReportForm({
            targetLabel: `contact details from ${peerLabel}`,
            defaultReason: ReportReason.FakeContact,
            allowAnonymous: false,
            hasSignedEvidence,
            disabled: writeDisabled,
            onCancel: () => {
              pendingReportHid = null;
              render();
            },
            onSubmit: async ({ reason, note }) => {
              await runBusy('Encrypting signed contact report to moderators…', async () => {
                const contactEvidence = hasSignedEvidence
                  ? {
                    hid,
                    epoch: rc.epoch || String(ctx.targetEpoch),
                    senderRole: rc.senderRole,
                    senderPkHex: activePeer.pkHex,
                    name: rc.name,
                    contact: rc.contact,
                    note: rc.note ?? '',
                    senderSig: rc.senderSig,
                  }
                  : null;
                await submitAbuseReport({
                  ctx,
                  targetKind: ReportTargetKind.ContactReveal,
                  targetId: hid,
                  targetEpoch: rc.epoch || String(ctx.targetEpoch),
                  targetAuthorPkHex: activePeer.pkHex,
                  targetAuthorClaimSeq: activePeer.claimSeq,
                  targetAuthorHandle: activePeer.handle,
                  targetSnippet: `${rc.name} — ${rc.contact}`,
                  reason,
                  note,
                  contactEvidence,
                  anonymous: false,
                });
                pendingReportHid = null;
                statusMessage = hasSignedEvidence
                  ? `Encrypted report with verified signed contact evidence sent to community moderators.`
                  : 'Encrypted report sent to community moderators.';
              });
            },
          }));
        }
      } else if (decryptErr && classifyIntroDecryptFailure(decryptErr.reason) === IntroFailureAttribution.MissingLocalPin) {
        // Missing local pin happens on a second device or restored vault — never blame the peer,
        // never offer an abuse report, and never Ack/erase the package needed by the original device.
        bodyNodes.push(
          el('p', {
            id: 'intro-missing-pin',
            className: 'notice',
            role: 'status',
            textContent: `This contact exchange with ${peerLabel} was confirmed on another device or before a vault restore, so this browser does not hold the local verification pin. Open Messages on the device where you confirmed release to view and save the contact.`,
          }),
        );
      } else if (decryptErr && classifyIntroDecryptFailure(decryptErr.reason) === IntroFailureAttribution.ServerTamper) {
        // HashMismatch means the Coordinator returned ciphertext that does not match the
        // commitment hash both members signed at Accept — this indicates Coordinator substitution
        // or corruption, NOT fraud by the peer. Never offer a peer abuse report here.
        bodyNodes.push(
          el('p', {
            id: 'intro-server-mismatch',
            className: 'notice error',
            role: 'alert',
            textContent: `The server returned a contact package whose hash does not match what you signed with ${peerLabel}. This indicates server-side substitution or corruption rather than fraud by ${peerLabel}. Do not rely on this exchange.`,
          }),
          el('div', { className: 'actions' }, [
            el('button', {
              id: 'btn-intro-clear-bad',
              type: 'button',
              className: 'ghost compact',
              disabled,
              textContent: 'Clear from server',
              onClick: () => void runBusy('Clearing mismatched deposit from server…', async () => {
                const ep = activeEp;
                const ackSig = signIntroAction({
                  deploymentId: ctx.config.deploymentId,
                  epoch: ep,
                  hid,
                  role: roleInfo.role,
                  action: IntroAction.Ack,
                  reqPkgHash: view.reqPkgHash,
                  respPkgHash: view.respPkgHash,
                  personaSeed: ctx.identity.personaSeed0,
                });
                const epKeyHex = ep === liveEp ? ctx.boardKeyHex : ctx.vaultRecord?.boardKeys?.[String(ep)];
                const ackCred = epKeyHex
                  ? { kind: 'read-token', token: deriveReadToken(hexToBytes(epKeyHex), ctx.config.deploymentId, ep) }
                  : makeReadToken(ctx);
                await ctx.session.applyIntroAction(IntroAction.Ack, {
                  epoch: ep,
                  hid,
                  role: roleInfo.role,
                  signature: ackSig,
                  credential: ackCred,
                });
                if (onClearPendingIntro) {
                  await onClearPendingIntro(hid);
                }
                introDecryptErrorByHid.delete(hid);
                introStatusByHid.delete(hid);
                statusMessage = 'Cleared mismatched deposit from server.';
              }),
            }),
          ]),
        );
      } else if (decryptErr) {
        bodyNodes.push(
          el('p', {
            id: 'intro-decrypt-error',
            className: 'notice error',
            role: 'alert',
            textContent: `Contact verification with ${peerLabel} failed (${decryptErr.reason}). Either ${peerLabel} deposited an invalid packet or the server altered the release data. You can report this incident to moderators or clear the slot below.`,
          }),
          el('div', { className: 'actions' }, [
            el('button', {
              id: 'btn-report-bad-intro',
              type: 'button',
              className: 'danger compact',
              disabled: writeDisabled,
              textContent: pendingReportHid === hid ? 'Close report' : 'Report verification failure',
              onClick: () => {
                pendingReportHid = pendingReportHid === hid ? null : hid;
                render();
              },
            }),
            el('button', {
              id: 'btn-intro-clear-bad',
              type: 'button',
              className: 'ghost compact',
              disabled,
              textContent: 'Clear from server',
              onClick: () => void runBusy('Clearing invalid deposit from server…', async () => {
                const ep = activeEp;
                const ackSig = signIntroAction({
                  deploymentId: ctx.config.deploymentId,
                  epoch: ep,
                  hid,
                  role: roleInfo.role,
                  action: IntroAction.Ack,
                  reqPkgHash: view.reqPkgHash,
                  respPkgHash: view.respPkgHash,
                  personaSeed: ctx.identity.personaSeed0,
                });
                const epKeyHex = ep === liveEp ? ctx.boardKeyHex : ctx.vaultRecord?.boardKeys?.[String(ep)];
                const ackCred = epKeyHex
                  ? { kind: 'read-token', token: deriveReadToken(hexToBytes(epKeyHex), ctx.config.deploymentId, ep) }
                  : makeReadToken(ctx);
                await ctx.session.applyIntroAction(IntroAction.Ack, {
                  epoch: ep,
                  hid,
                  role: roleInfo.role,
                  signature: ackSig,
                  credential: ackCred,
                });
                if (onClearPendingIntro) {
                  await onClearPendingIntro(hid);
                }
                introDecryptErrorByHid.delete(hid);
                introStatusByHid.delete(hid);
                statusMessage = 'Cleared unreadable deposit from server.';
              }),
            }),
          ]),
        );
        if (pendingReportHid === hid) {
          bodyNodes.push(buildInlineReportForm({
            targetLabel: `${peerLabel} (contact exchange verification failure)`,
            defaultReason: ReportReason.FakeContact,
            allowAnonymous: false,
            hasSignedEvidence: false,
            disabled: writeDisabled,
            onCancel: () => {
              pendingReportHid = null;
              render();
            },
            onSubmit: async ({ reason, note }) => {
              await runBusy('Sending encrypted report to moderators…', async () => {
                const prefix = `Contact exchange verification failed (${decryptErr.reason}) in Term ${decryptErr.epoch} — this may reflect an invalid deposit by the peer or server-side wrap alteration.`;
                const fullNote = note.trim() ? `${prefix}\n${note.trim()}` : prefix;
                await submitAbuseReport({
                  ctx,
                  targetKind: ReportTargetKind.Member,
                  targetId: activePeer.pkHex,
                  targetEpoch: decryptErr.epoch,
                  targetAuthorPkHex: activePeer.pkHex,
                  reason,
                  note: fullNote,
                  anonymous: false,
                });
                pendingReportHid = null;
                statusMessage = `Encrypted report about ${peerLabel} sent to community moderators.`;
              });
            },
          }));
        }
      } else if (view.needsDecrypt) {
        bodyNodes.push(
          el('div', { className: 'actions' }, [
            el('button', {
              id: 'btn-intro-decrypt',
              type: 'button',
              className: 'compact',
              disabled,
              textContent: 'Decrypt & save peer contact',
              onClick: () => void runBusy('Decrypting & verifying contact packet…', async () => {
                await processIntroStatus({ ctx, epoch: activeEp, peerPkHex: activePeer.pkHex, roleInfo, hid, status });
              }),
            }),
          ]),
        );
      } else {
        bodyNodes.push(el('p', {
          className: 'hint',
          textContent: 'Mutual contact exchange completed and escrowed ciphertexts have been erased from the server.',
        }));
      }
    }

    if (pendingIntroConfirm && (pendingIntroConfirm.key === `cancel:${hid}` || pendingIntroConfirm.key === `accept:${hid}`)) {
      bodyNodes.push(buildInlineConfirmCard({
        ...pendingIntroConfirm,
        disabled,
        onConfirm: () => {
          const fn = pendingIntroConfirm.run;
          pendingIntroConfirm = null;
          void fn();
        },
        onCancel: () => {
          pendingIntroConfirm = null;
          render();
        },
      }));
    }

    const details = el('details', {
      id: 'intro-reveal-section',
      className: 'reveal-section',
    }, [
      el('summary', {}, [
        el('span', { className: 'reveal-summary-left' }, [
          el('span', { textContent: summaryLabel }),
          meter,
        ]),
        el('span', { className: 'eyebrow', textContent: 'Escrowed' }),
      ]),
      el('div', { className: 'details-body stack' }, bodyNodes),
    ]);
    if (view.hasActivity || introOpenHids.has(hid)) {
      details.open = true;
    }
    details.addEventListener('toggle', () => {
      if (details.open) introOpenHids.add(hid);
      else introOpenHids.delete(hid);
    });
    return details;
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
    const cacheKey = `${ctx.config.deploymentId}:${ctx.targetEpoch}:${ctx.identity?.personaPk0Hex ?? ''}:${String(ctx.protocolState?.treeSize ?? 0)}`;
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
      let unwrappedKeys = null;
      try {
        if (typeof ctx.protocolState?.unwrapBackchainKeys === 'function') {
          const unwrapped = ctx.protocolState.unwrapBackchainKeys(liveEp, liveKey);
          if (unwrapped instanceof Map && unwrapped.size > 0) {
            unwrappedKeys = unwrapped;
            epochList = [...unwrapped.keys()].sort((a, b) => (a > b ? 1 : (a < b ? -1 : 0)));
          }
        }
      } catch {
        // Fall back to current term only.
      }
      const entropy = hexToBytes(ctx.vaultRecord.entropyHex);
      const openedItems = [];
      let anyTruncated = false;
      for (const ep of epochList) {
        const rawItems = await ctx.session.readAllContent({ epoch: ep, kind: 'mailbox', credential });
        if (rawItems?.truncated) {
          anyTruncated = true;
        }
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
      await refreshAllIntros(ctx, { unwrappedKeys });
      verifiedItems = openedItems;
      if (anyTruncated) {
        statusMessage = 'Mailbox pages exceeded the 64-page client fetch limit for this term; newer messages past page 64 are not shown.';
      }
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
    // Fresh random 32-byte target_hash per DM hides recipient and thread clustering from stored rows and passive readers
    // (the Coordinator still sees the submitting sender's claim_seq on POST /v2/content/mailbox).
    const targetHash = generateDmTargetHash();
    const ciphertext = await sealDirectMessage({
      recipientKemPub,
      senderKemPub: senderKem.publicKey,
      deploymentId: ctx.config.deploymentId,
      epoch: ep,
      objectId,
      targetHash,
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
      targetHash,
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
    if (lastViewerPkHex && viewerPkHex && lastViewerPkHex !== viewerPkHex) {
      introStatusByHid.clear();
      introDecryptErrorByHid.clear();
      introOpenHids.clear();
      introDraft = { name: '', contact: '', note: '' };
      pendingIntroConfirm = null;
      pendingReportHid = null;
      statusMessage = null;
      selectedPeerPk = null;
      loadedKey = null;
    }
    if (viewerPkHex) lastViewerPkHex = viewerPkHex;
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

    const viewerServerMuted = isServerMutedPersona({
      protocolState: ctx.protocolState,
      personaPkHex: viewerPkHex,
    });
    const writeDisabled = disabled || viewerServerMuted;
    if (viewerServerMuted && showNewDm) showNewDm = false;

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
            disabled: writeDisabled,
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
            onClick: () => {
              void fetchMessages({ force: true });
            },
          }),
        ]),
      ]),
    ];

    if (viewerServerMuted) {
      children.push(el('p', {
        id: 'messages-server-muted-banner',
        className: 'notice error',
        role: 'status',
        textContent: 'Your handle is muted by moderation for this term. Sending messages is disabled until unmuted.',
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
      children.push(buildStatusRow('Decrypting direct messages…'));
    }

    // Collapsible + New message composer
    if (showNewDm) {
      const peerSelect = el('select', { id: 'new-dm-peer' }, [
        el('option', { value: '', textContent: activePeers.length ? 'Select a member @handle…' : 'No other active handles this term' }),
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
          onClick: () => void runBusy('Encrypting & sending direct message…', async () => {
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
          textContent: 'End-to-end encrypted so only you and the recipient can read it.',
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
            textContent: 'Select a conversation, or click "+ New message" to start a private thread. Inside any thread, you can also exchange real contact details via double-opt-in escrow.',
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
          el('span', { className: 'muted', textContent: 'End-to-end encrypted' }),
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
          disabled: writeDisabled || !activePeer,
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

      const revealSection = buildRevealSection({
        ctx,
        activePeer,
        peerLabel,
        disabled,
        writeDisabled,
      });

      detailChildren = [header, revealSection, thread, chatForm].filter(Boolean);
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
        statusMessage = null;
        pendingDeleteMsgId = null;
        pendingIntroConfirm = null;
        render();
      }
    },
    openConversationWithPeer(peerPkHex, { focusComposer = true } = {}) {
      selectedPeerPk = peerPkHex ? String(peerPkHex).toLowerCase() : null;
      draftNewPeerPk = selectedPeerPk ?? '';
      showNewDm = false;
      pendingDeleteMsgId = null;
      pendingIntroConfirm = null;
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
      pendingIntroConfirm = null;
      pendingReportHid = null;
      statusMessage = null;
      verifiedItems = [];
      loadedKey = null;
      introStatusByHid.clear();
      introDecryptErrorByHid.clear();
      introOpenHids.clear();
      introDraft = { name: '', contact: '', note: '' };
      updateMessagesBadge([]);
      if (rootEl) {
        rootEl.hidden = true;
        rootEl.replaceChildren();
      }
    },
  };
}
