import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { entropyToMnemonic } from '@scure/bip39';
import { wordlist as englishWordlist } from '@scure/bip39/wordlists/english.js';
import { deriveReadToken } from '../../sdk/v2/crypto.mjs';
import { wasmNormalizeHandle, wasmValidateHandle } from '../../sdk/v2/wasm.mjs';
import {
  checkHandleAvailability,
  deriveOnboardingView,
  HandleAvailability,
  OnboardingStep,
} from './onboarding.mjs';
import { RolloverMode } from './rollover.mjs';
import {
  createIndexedDbVaultKeyring,
  createMemberVault,
  generateRecoveryMnemonic,
  parseInviteBundle,
  parseRecoveryMnemonic,
  VaultStatus,
} from './vault.mjs';

const STEP_INDEX = Object.freeze({
  [OnboardingStep.CreateOrRestoreSeed]: 1,
  [OnboardingStep.ConfirmSeedBackup]: 2,
  [OnboardingStep.AwaitAdmission]: 3,
  [OnboardingStep.ReadyToJoinEpoch]: 4,
  [OnboardingStep.AwaitEnrollmentSeal]: 4,
  [OnboardingStep.ClaimHandle]: 5,
  [OnboardingStep.RetryPendingClaim]: 5,
  [OnboardingStep.AwaitClaimConfirmation]: 5,
  [OnboardingStep.NameHandle]: 5,
  [OnboardingStep.EnrolledReady]: 5,
});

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

function buildStatusRow(text) {
  return el('div', { className: 'onboarding-status', role: 'status' }, [
    el('span', { className: 'onboarding-spinner', 'aria-hidden': 'true' }),
    el('span', { textContent: text }),
  ]);
}

function buildProgressMeter(step) {
  const activeIdx = STEP_INDEX[step] ?? 1;
  const spans = [];
  for (let i = 1; i <= 5; i += 1) {
    const cls = i < activeIdx ? 'is-done' : (i === activeIdx ? 'is-current' : '');
    spans.push(el('span', { className: cls }));
  }
  return el('div', { className: 'onboarding-progress' }, [
    el('span', { className: 'eyebrow', textContent: `Step ${activeIdx} of 5` }),
    el('div', { className: 'onboarding-meter' }, spans),
  ]);
}

function readHashInvite() {
  try {
    const hash = window.location.hash || '';
    if (!hash.startsWith('#invite=')) return '';
    const value = hash;
    window.history?.replaceState?.(null, '', window.location.pathname + window.location.search);
    return value;
  } catch {
    return '';
  }
}

/**
 * Mounts the v2 member onboarding & handle-claim flow on `#onboarding-root`.
 * Strictly driven by pure `deriveOnboardingView()` and `session`'s `ownerEpoch`-fenced APIs.
 */
export function mountOnboardingController({
  rootEl,
  handleEl,
  getRuntime,
  onStatusError = () => {},
  onStateChange = () => {},
}) {
  let keyringPromise = null;
  let activeVault = null;
  let activeSessionRef = null;
  let busyMessage = null;
  let errorMessage = null;
  let sealPollTimer = null;
  let draftInvite = readHashInvite();
  let draftHandle = '';
  let lastView = null;
  let resolvedHandles = null;
  let resolvedHandlesCacheKey = null;
  let resolveHandlesInFlight = null;
  let wrapRecoverAttemptedKey = null;
  let wrapRecoverInFlight = null;
  let suppressCard = false;

  function stopSealPoll() {
    if (sealPollTimer !== null) {
      window.clearInterval(sealPollTimer);
      sealPollTimer = null;
    }
  }

  async function ensureResolvedHandles(runtime, { force = false } = {}) {
    const session = runtime?.session;
    const config = runtime?.config;
    const protocolState = session?.getState?.();
    const vaultRecord = activeVault?.getCached?.();
    if (!session || !config || !protocolState || !vaultRecord) {
      resolvedHandles = null;
      resolvedHandlesCacheKey = null;
      return null;
    }
    const targetEpoch = protocolState.liveEpoch ?? protocolState.latestEpoch ?? null;
    if (targetEpoch == null) return null;
    const boardKeyHex = vaultRecord.boardKeys?.[String(targetEpoch)] ?? null;
    if (!boardKeyHex) {
      resolvedHandles = null;
      resolvedHandlesCacheKey = null;
      return null;
    }
    const cacheKey = `${config.deploymentId}:${String(targetEpoch)}:${String(protocolState.treeSize)}:${String(protocolState.names?.size ?? 0)}`;
    if (!force && resolvedHandles && resolvedHandlesCacheKey === cacheKey) {
      return resolvedHandles;
    }
    if (resolveHandlesInFlight && !force) {
      return resolveHandlesInFlight;
    }
    const boardKey = hexToBytes(boardKeyHex);
    const ep = BigInt(targetEpoch);
    const readCred = { kind: 'read-token', token: deriveReadToken(boardKey, config.deploymentId, ep) };
    const run = session.resolveHandles({ epoch: ep, boardKey, credential: readCred })
      .then(result => {
        resolvedHandles = result;
        resolvedHandlesCacheKey = cacheKey;
        return result;
      })
      .finally(() => {
        if (resolveHandlesInFlight === run) {
          resolveHandlesInFlight = null;
        }
      });
    resolveHandlesInFlight = run;
    return run;
  }

  async function tryRecoverBoardKeyFromWrap(runtime, view, vaultRecord) {
    const session = runtime?.session;
    const config = runtime?.config;
    if (!session || !config || !vaultRecord || !view?.standing?.confirmedClaimSeq) {
      return false;
    }
    const ep = BigInt(view.targetEpoch);
    const claimSeq = BigInt(view.standing.confirmedClaimSeq);
    const entropy = hexToBytes(vaultRecord.entropyHex);
    const result = await session.fetchWrapForClaim({
      epoch: ep,
      claimSeq,
      entropy,
    });
    if (result?.status !== 'found' || !(result.boardKey instanceof Uint8Array)) {
      return false;
    }
    const nextBoardKeys = { ...vaultRecord.boardKeys, [view.targetEpoch]: bytesToHex(result.boardKey) };
    if (result.boardKeys instanceof Map) {
      for (const [kEp, kBytes] of result.boardKeys.entries()) {
        if (kBytes instanceof Uint8Array && kBytes.length === 32) {
          nextBoardKeys[String(kEp)] = bytesToHex(kBytes);
        }
      }
    }
    const saved = await activeVault.save({
      ...vaultRecord,
      boardKeys: nextBoardKeys,
      handleClaimSeq: view.standing.confirmedClaimSeq,
    });
    if (saved.status !== VaultStatus.Saved) {
      throw new Error(`Could not save unwrapped board key (${saved.status})`);
    }
    await ensureResolvedHandles(runtime, { force: true });
    return true;
  }

  async function ensureVault(runtime) {
    const session = runtime?.session;
    if (!session || !runtime?.config) {
      activeVault = null;
      activeSessionRef = null;
      return null;
    }
    if (activeSessionRef === session && activeVault) {
      return activeVault;
    }
    if (!keyringPromise) {
      keyringPromise = createIndexedDbVaultKeyring();
    }
    const keyring = await keyringPromise;
    if (!keyring.isAvailable) {
      throw new Error('Strict IndexedDB encrypted vault is unavailable in this browser.');
    }
    const vault = createMemberVault({
      deploymentId: runtime.config.deploymentId,
      keyring,
      readEnvelope: () => session.readVaultEnvelope(),
      saveEnvelope: (prev, next) => session.saveVaultEnvelope(prev, next),
    });
    await vault.load();
    activeVault = vault;
    activeSessionRef = session;
    return vault;
  }

  function setBusy(label) {
    busyMessage = label;
    render();
  }

  async function runBusy(label, fn) {
    busyMessage = label;
    errorMessage = null;
    render();
    try {
      await fn(setBusy);
    } catch (err) {
      errorMessage = err?.message || String(err);
      onStatusError(errorMessage);
    } finally {
      busyMessage = null;
      render();
    }
  }

  function render() {
    if (!rootEl) return;
    const runtime = getRuntime();
    const session = runtime?.session ?? null;
    const config = runtime?.config ?? null;
    const posture = runtime?.getPosture?.() ?? null;
    const protocolState = session?.getState?.() ?? null;
    const progress = session?.getProgress?.() ?? null;
    const vaultRecord = activeVault?.getCached?.() ?? null;

    const view = deriveOnboardingView({
      deploymentId: config?.deploymentId ?? '',
      vault: vaultRecord,
      protocolState,
      progress,
      sessionPosture: posture,
      resolvedHandles,
    });
    lastView = view;

    if (handleEl) {
      handleEl.textContent = view.handle ? `@${view.handle}` : '';
      handleEl.hidden = !view.handle;
    }

    onStateChange({ view, resolvedHandles, vaultRecord });

    if (view.step === OnboardingStep.SessionNotReady) {
      stopSealPoll();
      rootEl.hidden = true;
      rootEl.replaceChildren();
      return;
    }

    if (suppressCard && view.step === OnboardingStep.EnrolledReady && Boolean(view.boardKeyHex)) {
      stopSealPoll();
      rootEl.hidden = true;
      rootEl.replaceChildren();
      return;
    }

    const shouldPollCheckpoint = (
      view.step === OnboardingStep.AwaitEnrollmentSeal
      || view.step === OnboardingStep.AwaitClaimConfirmation
      || (view.step === OnboardingStep.AwaitAdmission && Boolean(view.boardKeyHex))
    );
    if (shouldPollCheckpoint) {
      if (sealPollTimer === null) {
        sealPollTimer = window.setInterval(() => {
          if (busyMessage) return;
          void runtime.sync()
            .then(() => ensureResolvedHandles(runtime))
            .then(() => render())
            .catch(() => {});
        }, 3000);
      }
    } else {
      stopSealPoll();
    }

    if (
      !view.boardKeyHex
      && view.standing?.confirmedClaimSeq
      && (view.step === OnboardingStep.EnrolledReady || view.step === OnboardingStep.NameHandle)
      && !busyMessage
      && !wrapRecoverInFlight
    ) {
      const attemptKey = `${config?.deploymentId ?? ''}:${view.targetEpoch}:${view.standing.confirmedClaimSeq}`;
      if (wrapRecoverAttemptedKey !== attemptKey) {
        wrapRecoverAttemptedKey = attemptKey;
        wrapRecoverInFlight = runBusy('Recovering encrypted board key from wrap…', async () => {
          await tryRecoverBoardKeyFromWrap(runtime, view, vaultRecord);
        }).finally(() => {
          wrapRecoverInFlight = null;
        });
      }
    }

    if (
      view.boardKeyHex
      && (view.step === OnboardingStep.ClaimHandle
        || view.step === OnboardingStep.NameHandle
        || view.step === OnboardingStep.EnrolledReady)
      && !resolveHandlesInFlight
    ) {
      const expectedKey = `${config?.deploymentId ?? ''}:${view.targetEpoch}:${String(protocolState?.treeSize ?? 0)}:${String(protocolState?.names?.size ?? 0)}`;
      if (resolvedHandlesCacheKey !== expectedKey) {
        void ensureResolvedHandles(runtime)
          .then(() => render())
          .catch(() => {});
      }
    }

    rootEl.hidden = false;
    const children = [];

    if (view.step !== OnboardingStep.EnrolledReady) {
      children.push(buildProgressMeter(view.step));
    }
    if (errorMessage) {
      children.push(el('p', { className: 'notice error onboarding-error', role: 'alert', textContent: errorMessage }));
    }

    const card = buildStepCard({
      view,
      vaultRecord,
      config,
      runtime,
      session,
    });
    if (card) {
      if (busyMessage) {
        const body = card.querySelector('.panel-body');
        if (body) body.appendChild(buildStatusRow(busyMessage));
      }
      children.push(card);
    }
    rootEl.replaceChildren(...children);
  }

  function buildStepCard({ view, vaultRecord, config, runtime, session }) {
    const disabled = Boolean(busyMessage);

    switch (view.step) {
      case OnboardingStep.CreateOrRestoreSeed: {
        const restoreInput = el('textarea', {
          id: 'restore-mnemonic-input',
          rows: '3',
          placeholder: 'Enter your 12-word recovery phrase separated by spaces…',
        });
        return el('div', { className: 'card onboarding-card' }, [
          el('div', { className: 'panel-body stack' }, [
            el('div', { className: 'onboarding-intro' }, [
              el('span', { className: 'eyebrow', textContent: 'Member identity' }),
              el('h2', { textContent: 'Create or restore your key' }),
              el('p', {
                className: 'hint',
                textContent: 'Your 12-word phrase derives your private community membership and handle keys on this device. Nothing is sent to the server.',
              }),
            ]),
            el('div', { className: 'actions' }, [
              el('button', {
                id: 'btn-create-seed',
                type: 'button',
                disabled,
                textContent: 'Generate new 12-word key',
                onClick: () => void runBusy('Generating local encrypted key…', async () => {
                  const vault = await ensureVault(runtime);
                  const { entropy } = generateRecoveryMnemonic();
                  const saved = await vault.save({
                    version: 1,
                    entropyHex: bytesToHex(entropy),
                    backedUp: false,
                    boardKeys: {},
                    handle: null,
                    handleClaimSeq: null,
                  });
                  if (saved.status !== VaultStatus.Saved) {
                    throw new Error(`Could not save local vault (${saved.status})`);
                  }
                }),
              }),
            ]),
            el('hr', { className: 'divider' }),
            el('label', {}, [
              'Returning member? Paste your 12-word phrase',
              restoreInput,
            ]),
            el('div', { className: 'actions' }, [
              el('button', {
                id: 'btn-restore-seed',
                type: 'button',
                className: 'secondary',
                disabled,
                textContent: 'Restore key',
                onClick: () => void runBusy('Restoring key and checking log standing…', async () => {
                  const { entropy } = parseRecoveryMnemonic(restoreInput.value);
                  const vault = await ensureVault(runtime);
                  const saved = await vault.save({
                    version: 1,
                    entropyHex: bytesToHex(entropy),
                    backedUp: true,
                    boardKeys: {},
                    handle: null,
                    handleClaimSeq: null,
                  });
                  if (saved.status !== VaultStatus.Saved) {
                    throw new Error(`Could not save restored vault (${saved.status})`);
                  }
                }),
              }),
            ]),
          ]),
        ]);
      }

      case OnboardingStep.ConfirmSeedBackup: {
        const mnemonic = entropyToMnemonic(hexToBytes(vaultRecord.entropyHex), englishWordlist);
        const words = mnemonic.split(' ');
        const checkbox = el('input', { id: 'chk-seed-backed-up', type: 'checkbox' });
        const continueBtn = el('button', {
          id: 'btn-confirm-backup',
          type: 'button',
          disabled: true,
          textContent: 'Continue',
          onClick: () => void runBusy('Saving backup confirmation…', async () => {
            const saved = await activeVault.save({ ...vaultRecord, backedUp: true });
            if (saved.status !== VaultStatus.Saved) {
              throw new Error(`Could not update vault (${saved.status})`);
            }
          }),
        });
        checkbox.addEventListener('change', () => {
          continueBtn.disabled = disabled || !checkbox.checked;
        });

        return el('div', { className: 'card onboarding-card' }, [
          el('div', { className: 'panel-body stack' }, [
            el('div', { className: 'onboarding-intro' }, [
              el('span', { className: 'eyebrow', textContent: 'Recovery backup' }),
              el('h2', { textContent: 'Save your 12-word recovery phrase' }),
              el('p', {
                className: 'hint',
                textContent: 'This phrase is the only way to recover your membership on another device. Your browser stores an encrypted copy locally.',
              }),
            ]),
            el('ol', { className: 'words onboarding-words' }, words.map(w => el('li', { textContent: w }))),
            el('div', { className: 'actions' }, [
              el('button', {
                type: 'button',
                className: 'secondary compact',
                textContent: 'Copy phrase',
                onClick: () => void navigator.clipboard?.writeText?.(mnemonic).catch(() => {}),
              }),
            ]),
            el('label', { className: 'onboarding-check' }, [
              checkbox,
              el('span', { textContent: 'I have saved these 12 words in a safe place.' }),
            ]),
            el('div', { className: 'onboarding-footer' }, [continueBtn]),
          ]),
        ]);
      }

      case OnboardingStep.AwaitAdmission: {
        if (view.boardKeyHex) {
          return el('div', { className: 'card onboarding-card' }, [
            el('div', { className: 'panel-body stack' }, [
              el('div', { className: 'onboarding-intro' }, [
                el('span', { className: 'eyebrow', textContent: `Epoch ${view.targetEpoch} admission` }),
                el('h2', { textContent: 'Invite redeemed — confirming in state log' }),
                el('p', {
                  className: 'hint',
                  textContent: 'Your invite certificate and board key are verified and saved locally. Waiting for the Coordinator’s next state-log checkpoint (~15s)…',
                }),
              ]),
              buildStatusRow('Waiting for Admission leaf checkpoint…'),
              el('div', { className: 'actions' }, [
                el('button', {
                  id: 'btn-check-admission',
                  type: 'button',
                  className: 'secondary compact',
                  disabled,
                  textContent: 'Check now',
                  onClick: () => void runBusy('Syncing state log…', () => runtime.sync()),
                }),
              ]),
            ]),
          ]);
        }

        const inviteInput = el('textarea', {
          id: 'invite-bundle-input',
          rows: '4',
          placeholder: 'Paste the invite JSON { "code": "…", "cert": { … } } or #invite=… link from an admin…',
        });
        inviteInput.value = draftInvite;
        inviteInput.addEventListener('input', () => { draftInvite = inviteInput.value; });

        return el('div', { className: 'card onboarding-card' }, [
          el('div', { className: 'panel-body stack' }, [
            el('div', { className: 'onboarding-intro' }, [
              el('span', { className: 'eyebrow', textContent: `Epoch ${view.targetEpoch} admission` }),
              el('h2', { textContent: 'Redeem your community invite' }),
              el('p', {
                className: 'hint',
                textContent: 'Share your Directory ID with a community steward, then paste the invite bundle they issue for you.',
              }),
            ]),
            el('div', { className: 'field-row' }, [
              el('span', { className: 'muted', textContent: 'Your Directory ID' }),
              el('code', { id: 'member-directory-id', className: 'wrap', textContent: view.identity.directoryId }),
            ]),
            el('div', { className: 'actions' }, [
              el('button', {
                id: 'btn-copy-directory-id',
                type: 'button',
                className: 'secondary compact',
                textContent: 'Copy Directory ID',
                onClick: () => void navigator.clipboard?.writeText?.(view.identity.directoryId).catch(() => {}),
              }),
            ]),
            el('label', {}, [
              'Invite bundle or link',
              inviteInput,
            ]),
            el('div', { className: 'actions' }, [
              el('button', {
                id: 'btn-redeem-invite',
                type: 'button',
                disabled,
                textContent: 'Redeem invite',
                onClick: () => void runBusy('Verifying admission certificate and unwrapping board key…', async () => {
                  const bundle = parseInviteBundle(inviteInput.value);
                  const entropy = hexToBytes(vaultRecord.entropyHex);
                  const { boardKey, mintEpoch } = await session.claimInviteAndAck({
                    epoch: BigInt(view.targetEpoch),
                    code: bundle.code,
                    cert: bundle.cert,
                    entropy,
                    expectedDirectoryId: BigInt(view.identity.directoryId),
                  });
                  const nextBoardKeys = {
                    ...vaultRecord.boardKeys,
                    [String(mintEpoch)]: bytesToHex(boardKey),
                    [view.targetEpoch]: bytesToHex(boardKey),
                  };
                  const saved = await activeVault.save({ ...vaultRecord, boardKeys: nextBoardKeys });
                  if (saved.status !== VaultStatus.Saved) {
                    throw new Error(`Could not persist board key (${saved.status})`);
                  }
                  draftInvite = '';
                  await runtime.sync();
                }),
              }),
              el('button', {
                type: 'button',
                className: 'ghost compact',
                disabled,
                textContent: 'Sync log',
                onClick: () => void runBusy('Syncing state log…', () => runtime.sync()),
              }),
            ]),
          ]),
        ]);
      }

      case OnboardingStep.ReadyToJoinEpoch: {
        return el('div', { className: 'card onboarding-card' }, [
          el('div', { className: 'panel-body stack' }, [
            el('div', { className: 'onboarding-intro' }, [
              el('span', { className: 'eyebrow', textContent: `Epoch ${view.targetEpoch} enrollment` }),
              el('h2', { textContent: 'Admitted — enroll anonymously' }),
              el('p', {
                className: 'hint',
                textContent: 'Your admission is verified in the state log. Generate a zero-knowledge join proof to enroll for this epoch without linking your handle to your invite.',
              }),
            ]),
            el('div', { className: 'actions' }, [
              el('button', {
                id: 'btn-join-epoch',
                type: 'button',
                disabled,
                textContent: `Enroll in Epoch ${view.targetEpoch}`,
                onClick: () => void runBusy('Generating zero-knowledge join proof…', async () => {
                  const entropy = hexToBytes(vaultRecord.entropyHex);
                  await session.joinEpoch({
                    epoch: BigInt(view.targetEpoch),
                    entropy,
                  });
                  await runtime.sync();
                }),
              }),
            ]),
          ]),
        ]);
      }

      case OnboardingStep.AwaitEnrollmentSeal: {
        return el('div', { className: 'card onboarding-card' }, [
          el('div', { className: 'panel-body stack' }, [
            el('div', { className: 'onboarding-intro' }, [
              el('span', { className: 'eyebrow', textContent: `Epoch ${view.targetEpoch} enrollment` }),
              el('h2', { textContent: 'Waiting for enrollment seal' }),
              el('p', {
                className: 'hint',
                textContent: 'Your zero-knowledge join proof is queued. Checking the verified state log every few seconds until the Coordinator seals the batch…',
              }),
            ]),
            buildStatusRow('Waiting for EnrollmentSeal…'),
            el('div', { className: 'actions' }, [
              el('button', {
                id: 'btn-check-seal',
                type: 'button',
                className: 'secondary compact',
                disabled,
                textContent: 'Check now',
                onClick: () => void runBusy('Checking for enrollment seal…', () => runtime.sync()),
              }),
            ]),
          ]),
        ]);
      }

      case OnboardingStep.RetryPendingClaim: {
        const pc = view.pendingClaim;
        return el('div', { className: 'card onboarding-card' }, [
          el('div', { className: 'panel-body stack' }, [
            el('div', { className: 'onboarding-intro' }, [
              el('span', { className: 'eyebrow', textContent: `Epoch ${view.targetEpoch} claim pending` }),
              el('h2', { textContent: 'Persona claim awaiting confirmation' }),
              el('p', {
                className: 'hint',
                textContent: `A persona claim is marked "${pc.status}". Sync to check whether it landed, or safely retry with the same deterministic key (${pc.retriesRemaining} retries left).`,
              }),
            ]),
            el('div', { className: 'actions' }, [
              el('button', {
                id: 'btn-sync-pending-claim',
                type: 'button',
                className: 'secondary',
                disabled,
                textContent: 'Sync to verify',
                onClick: () => void runBusy('Syncing state log…', () => runtime.sync()),
              }),
              pc.retriesRemaining > 0
                ? el('button', {
                  id: 'btn-retry-pending-claim',
                  type: 'button',
                  disabled,
                  textContent: 'Retry claim',
                  onClick: () => void runBusy('Retrying deterministic persona claim…', async () => {
                    const entropy = hexToBytes(vaultRecord.entropyHex);
                    await session.claimPersona({
                      epoch: BigInt(view.targetEpoch),
                      slot: 0,
                      entropy,
                      modeOverride: RolloverMode.Day1Onboarding,
                    });
                    await runtime.sync();
                  }),
                })
                : null,
            ]),
          ]),
        ]);
      }

      case OnboardingStep.AwaitClaimConfirmation: {
        return el('div', { className: 'card onboarding-card' }, [
          el('div', { className: 'panel-body stack' }, [
            el('div', { className: 'onboarding-intro' }, [
              el('span', { className: 'eyebrow', textContent: `Epoch ${view.targetEpoch} handle` }),
              el('h2', {
                textContent: view.handle
                  ? `Confirming @${view.handle} in state log`
                  : 'Persona claim accepted — confirming in state log',
              }),
              el('p', {
                className: 'hint',
                textContent: 'Your zero-knowledge persona claim was accepted by the Coordinator. Waiting for the next signed state-log checkpoint (~15s) to confirm it…',
              }),
            ]),
            buildStatusRow('Waiting for PersonaClaim checkpoint…'),
            el('div', { className: 'actions' }, [
              el('button', {
                id: 'btn-check-claim-checkpoint',
                type: 'button',
                className: 'secondary compact',
                disabled,
                textContent: 'Check now',
                onClick: () => void runBusy('Checking state-log checkpoint…', () => runtime.sync()),
              }),
            ]),
          ]),
        ]);
      }

      case OnboardingStep.ClaimHandle:
      case OnboardingStep.NameHandle: {
        const isNamingOnly = view.step === OnboardingStep.NameHandle;
        const handleInput = el('input', {
          id: 'claim-handle-input',
          type: 'text',
          autocomplete: 'off',
          spellcheck: 'false',
          placeholder: 'e.g. alice-42 (3–24 lowercase letters, digits, single hyphens)',
        });
        handleInput.value = draftHandle;
        const validationHint = el('p', { className: 'hint', id: 'handle-validation-hint' });
        const submitBtn = el('button', {
          id: 'btn-claim-handle',
          type: 'button',
          disabled: true,
          textContent: isNamingOnly ? 'Publish @handle' : 'Claim @handle',
        });

        function updateValidation() {
          draftHandle = handleInput.value;
          const raw = handleInput.value.trim().replace(/^@/u, '');
          if (!raw) {
            validationHint.textContent = '3–24 lowercase ASCII letters, digits, or single hyphens.';
            submitBtn.disabled = true;
            return;
          }
          const check = checkHandleAvailability({
            rawHandle: raw,
            resolvedHandles,
            validateHandle: wasmValidateHandle,
            normalizeHandle: wasmNormalizeHandle,
          });
          if (check.status === HandleAvailability.Invalid) {
            validationHint.textContent = 'Invalid handle: use 3–24 lowercase a–z, 0–9, and single hyphens (no leading/trailing hyphen).';
            submitBtn.disabled = true;
            return;
          }
          if (check.status === HandleAvailability.Unknown) {
            validationHint.textContent = 'Checking existing handles in the verified state log…';
            submitBtn.disabled = true;
            return;
          }
          if (check.status === HandleAvailability.Taken) {
            validationHint.textContent = `@${check.normalized} is already taken — choose another handle.`;
            submitBtn.disabled = true;
            return;
          }
          if (check.status === HandleAvailability.Suspended) {
            validationHint.textContent = `@${check.normalized} is suspended and cannot be claimed.`;
            submitBtn.disabled = true;
            return;
          }
          validationHint.textContent = `Available handle: @${check.normalized}`;
          submitBtn.disabled = disabled;
        }
        handleInput.addEventListener('input', updateValidation);
        updateValidation();

        submitBtn.addEventListener('click', () => void runBusy(
          'Checking handle availability…',
          async updateBusy => {
            await runtime.sync();
            const freshHandles = await ensureResolvedHandles(runtime, { force: true });
            const check = checkHandleAvailability({
              rawHandle: handleInput.value,
              resolvedHandles: freshHandles,
              validateHandle: wasmValidateHandle,
              normalizeHandle: wasmNormalizeHandle,
            });
            if (check.status !== HandleAvailability.Available) {
              if (check.status === HandleAvailability.Taken) {
                throw new Error(`Handle @${check.normalized} is already taken. Choose another handle.`);
              }
              if (check.status === HandleAvailability.Suspended) {
                throw new Error(`Handle @${check.normalized} is suspended and unavailable.`);
              }
              throw new Error('Could not verify handle availability against the state log.');
            }
            const normalized = check.normalized;
            const entropy = hexToBytes(vaultRecord.entropyHex);
            const ep = BigInt(view.targetEpoch);
            let claimSeq = view.standing.confirmedClaimSeq ? BigInt(view.standing.confirmedClaimSeq) : null;
            if (!isNamingOnly) {
              updateBusy('Generating zero-knowledge claim proof…');
              const claimed = await session.claimPersona({
                epoch: ep,
                slot: 0,
                entropy,
                modeOverride: RolloverMode.Day1Onboarding,
              });
              claimSeq = claimed.claimSeq;
              await runtime.sync();
            }
            if (claimSeq === null) {
              throw new Error('Could not resolve confirmed claim sequence for handle naming');
            }
            if (!view.boardKeyHex) {
              throw new Error('Board key for this epoch is missing from local vault');
            }
            updateBusy(`Publishing @${normalized}…`);
            await session.publishPersonaName({
              epoch: ep,
              claimSeq,
              personaSeed: view.identity.personaSeed0,
              boardKey: hexToBytes(view.boardKeyHex),
              handle: normalized,
            });
            const saved = await activeVault.save({
              ...vaultRecord,
              handle: normalized,
              handleClaimSeq: String(claimSeq),
            });
            if (saved.status !== VaultStatus.Saved) {
              throw new Error(`Could not save handle in vault (${saved.status})`);
            }
            await runtime.sync();
            await ensureResolvedHandles(runtime, { force: true });
          },
        ));

        return el('div', { className: 'card onboarding-card handle-onboarding' }, [
          el('div', { className: 'panel-body stack' }, [
            el('div', { className: 'onboarding-intro' }, [
              el('span', { className: 'eyebrow', textContent: `Epoch ${view.targetEpoch} handle` }),
              el('h2', { textContent: isNamingOnly ? 'Publish your @handle' : 'Pick your @handle' }),
              el('p', {
                className: 'hint',
                textContent: 'Your handle is encrypted with the community board key so the Coordinator cannot read it.',
              }),
            ]),
            el('label', {}, [
              'Handle',
              handleInput,
            ]),
            validationHint,
            el('div', { className: 'actions' }, [submitBtn]),
          ]),
        ]);
      }

      case OnboardingStep.EnrolledReady: {
        const mnemonic = entropyToMnemonic(hexToBytes(vaultRecord.entropyHex), englishWordlist);
        const headingText = view.handleCollision
          ? 'Signed in (handle collision)'
          : (view.handle
            ? `Signed in as @${view.handle}`
            : (view.boardKeyHex ? 'Signed in (resolving handle…)' : 'Signed in (awaiting board key)'));
        return el('div', { className: 'card onboarding-card' }, [
          el('div', { className: 'panel-head' }, [
            el('h3', { textContent: headingText }),
            el('div', { className: 'actions' }, [
              !view.boardKeyHex && view.standing?.confirmedClaimSeq
                ? el('button', {
                  id: 'btn-fetch-board-key',
                  type: 'button',
                  className: 'compact',
                  disabled,
                  textContent: 'Fetch board key',
                  onClick: () => void runBusy('Checking wrap batches for your board key…', async () => {
                    const found = await tryRecoverBoardKeyFromWrap(runtime, view, vaultRecord);
                    if (!found) {
                      throw new Error('No board-key wrap uploaded for your claim yet. Wait for an admin or peer wrap, then retry.');
                    }
                  }),
                })
                : null,
              el('button', {
                id: 'btn-sync-now',
                type: 'button',
                className: 'secondary compact',
                disabled,
                textContent: 'Sync now',
                onClick: () => void runBusy('Syncing verified state log…', async () => {
                  await runtime.sync();
                  await ensureResolvedHandles(runtime, { force: true });
                }),
              }),
            ]),
          ]),
          el('div', { className: 'panel-body stack' }, [
            view.handleCollision
              ? el('p', {
                className: 'notice error',
                role: 'alert',
                textContent: 'Another member claimed that handle earlier in the state log (first claim wins). Your persona is active for this epoch without that handle.',
              })
              : null,
            !view.boardKeyHex
              ? el('p', {
                className: 'hint',
                textContent: 'Your 12-word phrase verified your membership and claim. Waiting for an admin or peer board-key wrap to decrypt handles and posts on this device.',
              })
              : null,
            el('div', { className: 'field-row' }, [
              el('span', { className: 'muted', textContent: 'Epoch' }),
              el('strong', { textContent: String(view.targetEpoch) }),
            ]),
            el('div', { className: 'field-row' }, [
              el('span', { className: 'muted', textContent: 'Claim sequence' }),
              el('code', { textContent: view.standing.confirmedClaimSeq ?? '—' }),
            ]),
            el('div', { className: 'field-row' }, [
              el('span', { className: 'muted', textContent: 'Board key' }),
              el('strong', { textContent: view.boardKeyHex ? 'Held (verified)' : 'Missing' }),
            ]),
            el('div', { className: 'field-row' }, [
              el('span', { className: 'muted', textContent: 'Persona key' }),
              el('code', { className: 'wrap', textContent: view.identity.personaPk0Hex.slice(0, 24) + '…' }),
            ]),
            el('details', { className: 'onboarding-details' }, [
              el('summary', { textContent: 'Recovery phrase (12 words)' }),
              el('ol', { className: 'words onboarding-words' }, mnemonic.split(' ').map(w => el('li', { textContent: w }))),
            ]),
          ]),
        ]);
      }

      default:
        return null;
    }
  }

  return {
    async refresh() {
      const runtime = getRuntime();
      if (runtime?.session && runtime?.config) {
        try {
          await ensureVault(runtime);
          await ensureResolvedHandles(runtime);
        } catch (err) {
          errorMessage = err?.message || String(err);
        }
      }
      render();
    },
    getStep: () => lastView?.step ?? null,
    getContext: () => {
      const runtime = getRuntime();
      return {
        runtime,
        session: runtime?.session ?? null,
        config: runtime?.config ?? null,
        protocolState: runtime?.session?.getState?.() ?? null,
        vaultRecord: activeVault?.getCached?.() ?? null,
        resolvedHandles,
        view: lastView,
        targetEpoch: lastView?.targetEpoch ?? null,
        boardKeyHex: lastView?.boardKeyHex ?? null,
        identity: lastView?.identity ?? null,
        standing: lastView?.standing ?? null,
      };
    },
    setSuppressCard(suppressed) {
      const next = Boolean(suppressed);
      if (suppressCard !== next) {
        suppressCard = next;
        render();
      }
    },
    async setMuted(targetPkHex, shouldMute) {
      const current = activeVault?.getCached?.();
      if (!current) throw new Error('Local vault is not loaded');
      const norm = String(targetPkHex).toLowerCase();
      const set = new Set(current.mutedPks ?? []);
      if (shouldMute) set.add(norm);
      else set.delete(norm);
      const saved = await activeVault.save({ ...current, mutedPks: [...set] });
      if (saved.status !== VaultStatus.Saved) {
        throw new Error(`Could not save mute list (${saved.status})`);
      }
      render();
    },
    getBoardKeyBytes: epoch => {
      const rec = activeVault?.getCached?.();
      const hex = rec?.boardKeys?.[String(epoch)] ?? null;
      return hex ? hexToBytes(hex) : null;
    },
    dispose() {
      stopSealPoll();
      activeVault = null;
      activeSessionRef = null;
      resolvedHandles = null;
      resolvedHandlesCacheKey = null;
      resolveHandlesInFlight = null;
      wrapRecoverAttemptedKey = null;
      wrapRecoverInFlight = null;
    },
  };
}
