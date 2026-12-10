import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import qrcode from 'qrcode-generator';
import { generateAdminNonce } from '../../sdk/v2/client.mjs';
import { deriveReadToken } from '../../sdk/v2/crypto.mjs';
import { PersonaSlot } from '../../sdk/v2/types.mjs';
import {
  buildNextModeratorRoster,
  computeDirectAdmitSas,
  encodeDirectAdmitChallenge,
  encodeDirectAdmitConfirm,
  formatV2InviteCsv,
  ModeratorRosterOp,
  parseScannedQrPayload,
  resolvePersonaModeratorStatus,
  ScannedQrKind,
} from './admin.mjs';
import { encodeInviteBundleFragment } from './vault.mjs';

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

function buildQrSvgNode(text, sizePx = 152) {
  const qr = qrcode(0, 'M');
  qr.addData(String(text));
  qr.make();
  const count = qr.getModuleCount();
  const margin = 4;
  const size = count + margin * 2;
  const svgNs = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(svgNs, 'svg');
  svg.setAttribute('viewBox', `0 0 ${size} ${size}`);
  svg.setAttribute('width', String(sizePx));
  svg.setAttribute('height', String(sizePx));
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', 'Invitation QR code');
  const bg = document.createElementNS(svgNs, 'rect');
  bg.setAttribute('width', String(size));
  bg.setAttribute('height', String(size));
  bg.setAttribute('fill', '#ffffff');
  svg.appendChild(bg);
  let d = '';
  for (let r = 0; r < count; r += 1) {
    for (let c = 0; c < count; c += 1) {
      if (qr.isDark(r, c)) {
        d += `M${c + margin},${r + margin}h1v1h-1z`;
      }
    }
  }
  const path = document.createElementNS(svgNs, 'path');
  path.setAttribute('d', d);
  path.setAttribute('fill', '#111111');
  svg.appendChild(path);
  return svg;
}

function downloadTextFile(filename, text, mime = 'text/plain;charset=utf-8') {
  const blob = new Blob([text], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

/**
 * Mounts the v1-parity `5 Administration` panel (`#admin-root`), visible only when the
 * unlocked 12-word phrase matches an active hybrid (Ed25519 + ML-DSA-65) v2 Admin.
 */
export function mountAdminController({
  rootEl,
  getContext,
  openQrScanner,
  onBoardKeyOpened,
}) {
  let active = false;
  let busyMessage = null;
  let errorMessage = null;
  let statusMessage = null;
  let draftAdmitInput = '';
  // Pending Direct-Admit SAS handshake state: { directoryId, publicKey, adminNonce, sas, challengeText }
  let pendingDirectAdmit = null;
  // Completed Direct-Admit receipt shown to member: { directoryId, epoch, confirmText }
  let completedDirectAdmit = null;
  // Minted invites kept in memory for printing / CSV download until cleared.
  let mintedInvites = [];
  let confirmOpenNextEpoch = false;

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

  function applyScannedText(raw) {
    draftAdmitInput = String(raw ?? '').trim();
    pendingDirectAdmit = null;
    errorMessage = null;
    statusMessage = null;
    const ctx = getContext();
    const parsed = parseScannedQrPayload(draftAdmitInput, ctx?.config?.deploymentId);
    if (parsed.kind === ScannedQrKind.DirectAdmit) {
      const adminNonce = generateAdminNonce();
      const sas = computeDirectAdmitSas({
        deploymentId: ctx.config.deploymentId,
        directoryId: parsed.directoryId,
        publicKey: parsed.publicKey,
        adminNonce,
      });
      pendingDirectAdmit = {
        directoryId: parsed.directoryId,
        publicKey: parsed.publicKey,
        adminNonce,
        sas,
        challengeText: encodeDirectAdmitChallenge({
          deploymentId: ctx.config.deploymentId,
          adminNonce,
        }),
      };
      completedDirectAdmit = null;
    }
    render();
  }

  function render() {
    if (!rootEl) return;
    const ctx = getContext();
    if (!active || !ctx?.session || !ctx?.config || !ctx?.admin?.isAdmin || !ctx?.boardKeyHex) {
      rootEl.hidden = true;
      rootEl.replaceChildren();
      return;
    }

    rootEl.hidden = false;
    const disabled = Boolean(busyMessage);
    const state = ctx.protocolState;
    const ep = BigInt(ctx.targetEpoch);
    const adminSet = state?.adminSet ?? { threshold_m: '1', members: [] };
    const directory = state?.directory ?? [];
    const activeMods = state?.activeModerators instanceof Map ? state.activeModerators : new Map();
    const claims = state?.claims instanceof Map ? state.claims : new Map();

    // Map primary claims in current term to resolved handles.
    const handleByPk = new Map();
    if (ctx.resolvedHandles?.owners instanceof Map) {
      for (const [h, owner] of ctx.resolvedHandles.owners.entries()) {
        if (owner?.personaPk instanceof Uint8Array) {
          handleByPk.set(bytesToHex(owner.personaPk).toLowerCase(), h);
        }
      }
    }
    const primaryClaims = [];
    for (const [seq, claim] of claims.entries()) {
      if (BigInt(claim.epoch) === ep && Number(claim.slot) === PersonaSlot.Primary) {
        const pkHex = claim.pk.toLowerCase();
        const modStatus = resolvePersonaModeratorStatus({ protocolState: state, personaPkHex: pkHex });
        primaryClaims.push({
          claimSeq: String(seq),
          pkHex,
          handle: handleByPk.get(pkHex) ?? null,
          isAcceptedMod: modStatus.isAccepted,
          acceptedModPkHex: modStatus.acceptedModPkHex,
          isMod: modStatus.isActive,
        });
      }
    }

    const head = el('div', { className: 'view-head wide' }, [
      el('div', {}, [
        el('span', { className: 'eyebrow', textContent: '05 / Administration' }),
        el('h2', { textContent: 'Administration' }),
      ]),
      el('div', { className: 'view-actions' }, [
        el('button', {
          id: 'admin-refresh',
          type: 'button',
          className: 'ghost compact',
          disabled,
          textContent: 'Refresh',
          onClick: () => void runBusy('Syncing state log…', () => ctx.runtime.sync()),
        }),
      ]),
    ]);

    const notices = [];
    if (statusMessage) {
      notices.push(el('p', { className: 'notice wide', role: 'status', textContent: statusMessage }));
    }
    if (errorMessage) {
      notices.push(el('p', { className: 'notice error wide', role: 'alert', textContent: errorMessage }));
    }
    if (busyMessage) {
      notices.push(el('div', { className: 'wide' }, [buildStatusRow(busyMessage)]));
    }

    // Card 1: Terms and the roll
    const thresholdM = Number(adminSet.threshold_m ?? 1);
    const totalAdmins = Array.isArray(adminSet.members) ? adminSet.members.length : 1;
    const canSoloOpen = thresholdM === 1;

    const termsCard = el('section', { className: 'card' }, [
      el('div', { className: 'panel-head' }, [el('h3', { textContent: 'Terms and the roll' })]),
      el('div', { className: 'panel-body stack' }, [
        el('div', { className: 'field-row' }, [
          el('span', { className: 'eyebrow', textContent: 'Deployment' }),
          el('code', { textContent: ctx.config.deploymentId }),
        ]),
        el('div', { className: 'field-row' }, [
          el('span', { className: 'eyebrow', textContent: 'Current term' }),
          el('span', { className: 'badge standing', textContent: `Term ${ctx.targetEpoch}` }),
        ]),
        el('div', { className: 'field-row' }, [
          el('span', { className: 'eyebrow', textContent: 'Admin quorum' }),
          el('span', { className: 'muted mono', textContent: `${thresholdM}-of-${totalAdmins} (you are #${ctx.admin.index + 1})` }),
        ]),
        el('div', { className: 'field-row' }, [
          el('span', { className: 'eyebrow', textContent: 'Primary claims' }),
          el('span', { className: 'muted mono', textContent: `${primaryClaims.length} claimed · ${directory.length} admitted` }),
        ]),
        el('div', { className: 'actions' }, [
          el('button', {
            id: 'admin-upload-wraps',
            type: 'button',
            className: 'secondary compact',
            disabled: disabled || primaryClaims.length === 0,
            textContent: `Upload board-key wraps (${primaryClaims.length})`,
            onClick: () => void runBusy('Uploading encrypted board-key wraps…', async () => {
              const headCp = await ctx.session.getRawHeadCheckpoint();
              const claimSeqs = primaryClaims.map(c => BigInt(c.claimSeq));
              for (let i = 0; i < claimSeqs.length; i += 16) {
                await ctx.session.uploadAdminWrapBatch({
                  epoch: ep,
                  admin: ctx.admin.actor,
                  claimSeqs: claimSeqs.slice(i, i + 16),
                  boardKey: hexToBytes(ctx.boardKeyHex),
                  rawCheckpoint: headCp.raw,
                  credential: makeReadToken(ctx),
                });
              }
              statusMessage = `Uploaded board-key wraps for ${claimSeqs.length} member claim(s).`;
            }),
          }),
          canSoloOpen
            ? el('button', {
              id: 'admin-open-next',
              type: 'button',
              className: 'compact',
              disabled,
              textContent: `Open Term ${String(ep + 1n)}`,
              onClick: () => {
                confirmOpenNextEpoch = !confirmOpenNextEpoch;
                render();
              },
            })
            : null,
        ]),
        confirmOpenNextEpoch
          ? el('div', { className: 'actions inline-confirmation' }, [
            el('span', { className: 'hint', textContent: `Open Term ${String(ep + 1n)} with a fresh community key?` }),
            el('button', {
              type: 'button',
              className: 'compact',
              disabled,
              textContent: 'Confirm open term',
              onClick: () => void runBusy(`Opening Term ${String(ep + 1n)}…`, async () => {
                const now = Math.floor(Date.now() / 1000);
                const nextEp = ep + 1n;
                const { boardKey: nextKey } = await ctx.session.openEpoch({
                  epoch: nextEp,
                  admins: [ctx.admin.actor],
                  opensAtSecs: now + 60,
                  nextOpenDeadlineSecs: now + 86_400 * 30,
                  previousBoardKey: hexToBytes(ctx.boardKeyHex),
                });
                await onBoardKeyOpened?.(String(nextEp), bytesToHex(nextKey));
                confirmOpenNextEpoch = false;
                await ctx.runtime.sync();
                statusMessage = `Opened Term ${String(nextEp)} (activates in 60s).`;
              }),
            }),
            el('button', {
              type: 'button',
              className: 'ghost compact',
              textContent: 'Cancel',
              onClick: () => {
                confirmOpenNextEpoch = false;
                render();
              },
            }),
          ])
          : null,
      ]),
    ]);

    // Card 2: Admit a member (Direct-Admit QR + 6-digit SAS OR Mint Signed Invite Bundle)
    const admitInput = el('input', {
      id: 'admin-admit-input',
      type: 'text',
      className: 'mono',
      autocomplete: 'off',
      spellcheck: 'false',
      placeholder: 'Paste Directory ID or scan Direct-Admit QR',
    });
    admitInput.value = draftAdmitInput;
    admitInput.addEventListener('input', () => { draftAdmitInput = admitInput.value; });

    const validEpochsInput = el('input', {
      id: 'admin-valid-epochs',
      type: 'number',
      min: '1',
      max: '12',
      value: '2',
    });

    const admitForm = el('form', {
      className: 'stack',
      onSubmit: ev => {
        ev.preventDefault();
        if (disabled) return;
        const parsed = parseScannedQrPayload(admitInput.value, ctx.config.deploymentId);
        if (parsed.kind === ScannedQrKind.Invalid) {
          errorMessage = parsed.error;
          render();
          return;
        }
        if (parsed.kind === ScannedQrKind.DirectAdmit) {
          const adminNonce = generateAdminNonce();
          const sas = computeDirectAdmitSas({
            deploymentId: ctx.config.deploymentId,
            directoryId: parsed.directoryId,
            publicKey: parsed.publicKey,
            adminNonce,
          });
          pendingDirectAdmit = {
            directoryId: parsed.directoryId,
            publicKey: parsed.publicKey,
            adminNonce,
            sas,
            challengeText: encodeDirectAdmitChallenge({
              deploymentId: ctx.config.deploymentId,
              adminNonce,
            }),
          };
          completedDirectAdmit = null;
          errorMessage = null;
          render();
          return;
        }
        // Directory ID -> mint signed v2 invite bundle!
        const validEpochs = Math.max(1, Math.min(12, Number(validEpochsInput.value) || 2));
        void runBusy('Minting hybrid-signed invitation bundle…', async () => {
          const invite = await ctx.session.createInvite({
            epoch: ep,
            admin: ctx.admin.actor,
            directoryId: BigInt(parsed.directoryId),
            boardKey: hexToBytes(ctx.boardKeyHex),
            validEpochs,
          });
          const bundle = { code: invite.code, cert: invite.cert };
          const frag = encodeInviteBundleFragment(bundle);
          const url = `${window.location.origin}${window.location.pathname}${window.location.search}#invite=${frag}`;
          mintedInvites.unshift({
            directoryId: parsed.directoryId,
            code: invite.code,
            cert: invite.cert,
            bundleJson: JSON.stringify(bundle),
            url,
          });
          draftAdmitInput = '';
          statusMessage = `Issued signed invitation for Directory ID ${parsed.directoryId.slice(0, 12)}…`;
        });
      },
    }, [
      el('label', {}, [
        'Member Directory ID or Direct-Admit QR',
        el('div', { className: 'input-action' }, [
          admitInput,
          el('button', {
            id: 'admin-scan-qr-btn',
            type: 'button',
            className: 'secondary',
            disabled,
            textContent: 'Scan QR',
            onClick: () => openQrScanner(applyScannedText),
          }),
        ]),
      ]),
      el('label', {}, ['Invitation expiry (terms)', validEpochsInput]),
      el('p', {
        className: 'hint',
        textContent: 'How many terms an unclaimed invitation stays redeemable before expiring. Once joined, membership lasts indefinitely.',
      }),
      el('div', { className: 'actions' }, [
        el('button', {
          id: 'admin-admit-submit',
          type: 'submit',
          disabled,
          textContent: 'Issue invitation / verify QR',
        }),
      ]),
    ]);

    const directAdmitBox = pendingDirectAdmit
      ? el('div', { className: 'notice stack' }, [
        el('strong', { textContent: `Confirm 6-digit SAS: ${pendingDirectAdmit.sas.slice(0, 3)} ${pendingDirectAdmit.sas.slice(3)}` }),
        el('p', {
          className: 'hint',
          textContent: `Have the member scan or paste this SAS challenge (Directory ID ${pendingDirectAdmit.directoryId.slice(0, 14)}…), then read the 6 digits aloud. Confirm ONLY if both screens match.`,
        }),
        el('div', { className: 'auth-key-qr' }, [buildQrSvgNode(pendingDirectAdmit.challengeText, 136)]),
        el('div', { className: 'actions' }, [
          el('button', {
            type: 'button',
            className: 'secondary compact',
            textContent: 'Copy SAS challenge',
            onClick: () => void navigator.clipboard?.writeText?.(pendingDirectAdmit.challengeText).catch(() => {}),
          }),
          el('button', {
            id: 'admin-confirm-sas',
            type: 'button',
            className: 'compact',
            disabled,
            textContent: 'Digits match — Admit member',
            onClick: () => void runBusy('Signing Direct-Admit certificate & wrapping key…', async () => {
              const p = pendingDirectAdmit;
              const admitted = await ctx.session.directAdmit({
                epoch: ep,
                admin: ctx.admin.actor,
                directoryId: BigInt(p.directoryId),
                publicKey: p.publicKey,
                boardKey: hexToBytes(ctx.boardKeyHex),
                adminNonce: p.adminNonce,
                confirmedSas: p.sas,
                validEpochs: Math.max(1, Math.min(12, Number(validEpochsInput.value) || 2)),
              });
              completedDirectAdmit = {
                directoryId: p.directoryId,
                epoch: String(ep),
                confirmText: encodeDirectAdmitConfirm({
                  deploymentId: ctx.config.deploymentId,
                  epoch: ep,
                  cert: admitted.cert,
                }),
              };
              pendingDirectAdmit = null;
              draftAdmitInput = '';
              statusMessage = 'Direct-Admit completed. Show or send the completion QR below to the member.';
            }),
          }),
          el('button', {
            type: 'button',
            className: 'ghost compact',
            textContent: 'Cancel',
            onClick: () => {
              pendingDirectAdmit = null;
              render();
            },
          }),
        ]),
      ])
      : null;

    const completedDirectAdmitBox = completedDirectAdmit
      ? el('div', { className: 'notice stack' }, [
        el('strong', { textContent: 'Direct-Admit complete — show to member' }),
        el('p', {
          className: 'hint',
          textContent: `Have the member scan or paste this completion code to unwrap Term ${completedDirectAdmit.epoch}’s community key.`,
        }),
        el('div', { className: 'auth-key-qr' }, [buildQrSvgNode(completedDirectAdmit.confirmText, 152)]),
        el('div', { className: 'actions' }, [
          el('button', {
            type: 'button',
            className: 'secondary compact',
            textContent: 'Copy completion code',
            onClick: () => void navigator.clipboard?.writeText?.(completedDirectAdmit.confirmText).catch(() => {}),
          }),
          el('button', {
            type: 'button',
            className: 'ghost compact',
            textContent: 'Done',
            onClick: () => {
              completedDirectAdmit = null;
              render();
            },
          }),
        ]),
      ])
      : null;

    const admitCard = el('section', { className: 'card' }, [
      el('div', { className: 'panel-head' }, [el('h3', { textContent: 'Admit a member' })]),
      el('div', { className: 'panel-body stack' }, [
        admitForm,
        directAdmitBox,
        completedDirectAdmitBox,
      ]),
    ]);

    // Card 3 (wide): Issue blank Bearer Invitations (batch QR cards + CSV/Print export)
    const batchCountInput = el('input', {
      id: 'admin-batch-count',
      type: 'number',
      min: '1',
      max: '50',
      value: '5',
      required: 'true',
    });
    const batchExpiryInput = el('input', {
      id: 'admin-batch-expiry',
      type: 'number',
      min: '1',
      max: '12',
      value: '2',
      required: 'true',
    });

    const batchForm = el('form', {
      className: 'admin-form-grid',
      onSubmit: ev => {
        ev.preventDefault();
        if (disabled) return;
        const count = Math.max(1, Math.min(50, Number(batchCountInput.value) || 5));
        const validEpochs = Math.max(1, Math.min(12, Number(batchExpiryInput.value) || 2));
        void runBusy(`Issuing ${count} bearer invitation${count === 1 ? '' : 's'}…`, async () => {
          const batch = [];
          for (let i = 0; i < count; i += 1) {
            const invite = await ctx.session.createBearerInvite({
              epoch: ep,
              admin: ctx.admin.actor,
              boardKey: hexToBytes(ctx.boardKeyHex),
              validEpochs,
            });
            const bundle = { code: invite.code, cert: invite.cert };
            const frag = encodeInviteBundleFragment(bundle);
            const url = `${window.location.origin}${window.location.pathname}${window.location.search}#invite=${frag}`;
            batch.push({
              directoryId: 'bearer',
              code: invite.code,
              cert: invite.cert,
              bundleJson: JSON.stringify(bundle),
              url,
            });
          }
          mintedInvites = [...batch, ...mintedInvites];
          statusMessage = `Issued ${batch.length} bearer invitation card${batch.length === 1 ? '' : 's'} (each admits one member).`;
        });
      },
    }, [
      el('label', {}, ['Number of invitations', batchCountInput]),
      el('label', {}, ['Invitation expiry (terms)', batchExpiryInput]),
      el('button', {
        id: 'admin-issue-batch',
        type: 'submit',
        disabled,
        textContent: 'Issue invitations',
      }),
    ]);

    const mintedCard = el('section', { className: 'card wide', id: 'admin-invites-card' }, [
      el('div', { className: 'panel-head' }, [
        el('h3', { textContent: 'Invitations and cards' }),
        el('span', { className: 'badge neutral', textContent: `${mintedInvites.length} ready` }),
      ]),
      el('div', { className: 'panel-body stack' }, [
        batchForm,
        el('p', {
          className: 'hint',
          textContent: 'Blank bearer invitations can be printed as QR cards or shared as links before knowing who will use them. Each card admits one member indefinitely once redeemed.',
        }),
        ...(mintedInvites.length > 0
          ? [
            el('p', {
              className: 'hint',
              textContent: 'Codes are shown once and never stored in plaintext on the server. Print or download before clearing or leaving this page.',
            }),
            el('div', { className: 'actions' }, [
              el('button', {
                type: 'button',
                className: 'compact',
                textContent: 'Print QR sheet',
                onClick: () => window.print(),
              }),
              el('button', {
                type: 'button',
                className: 'secondary compact',
                textContent: 'Download URLs (.txt)',
                onClick: () => downloadTextFile(
                  `${ctx.config.deploymentId}-invites.txt`,
                  mintedInvites.map(i => i.url).join('\n') + '\n',
                ),
              }),
              el('button', {
                type: 'button',
                className: 'secondary compact',
                textContent: 'Download CSV',
                onClick: () => downloadTextFile(
                  `${ctx.config.deploymentId}-invites.csv`,
                  formatV2InviteCsv(mintedInvites),
                  'text/csv;charset=utf-8',
                ),
              }),
              el('button', {
                type: 'button',
                className: 'ghost compact',
                textContent: 'Clear cards',
                onClick: () => {
                  mintedInvites = [];
                  render();
                },
              }),
            ]),
            el('div', { className: 'qr-cards' }, mintedInvites.map((inv, idx) => el('div', { className: 'qr-card stack' }, [
              el('span', { className: 'eyebrow', textContent: `Card #${idx + 1}` }),
              buildQrSvgNode(inv.url, 148),
              el('code', {
                className: 'wrap',
                textContent: inv.directoryId === 'bearer'
                  ? `Bearer · ${inv.code.slice(0, 10)}…`
                  : `Dir: ${inv.directoryId.slice(0, 16)}…`,
              }),
              el('div', { className: 'actions' }, [
                el('button', {
                  type: 'button',
                  className: 'secondary compact',
                  textContent: 'Copy link',
                  onClick: () => void navigator.clipboard?.writeText?.(inv.url).catch(() => {}),
                }),
                el('button', {
                  type: 'button',
                  className: 'ghost compact',
                  textContent: 'Copy JSON',
                  onClick: () => void navigator.clipboard?.writeText?.(inv.bundleJson).catch(() => {}),
                }),
              ]),
            ]))),
          ]
          : []),
      ]),
    ]);

    // Card 4: Moderators & Hide by ID
    const hideTypeSelect = el('select', {}, [
      el('option', { value: 'Post', textContent: 'Board post' }),
      el('option', { value: 'Comment', textContent: 'Board comment' }),
      el('option', { value: 'Poll', textContent: 'Poll' }),
    ]);
    const hideIdInput = el('input', {
      type: 'text',
      className: 'mono',
      minlength: '64',
      maxlength: '64',
      spellcheck: 'false',
      autocomplete: 'off',
      placeholder: '64-character hex object_id',
    });

    const modRows = primaryClaims.length > 0
      ? primaryClaims.map(c => {
        const label = c.handle ? `@${c.handle}` : `claim #${c.claimSeq}`;
        const isSelf = c.pkHex === ctx.identity?.personaPk0Hex;
        let actionNode = null;
        if (!isSelf) {
          if (c.isAcceptedMod && canSoloOpen) {
            actionNode = el('div', { className: 'actions' }, [
              el('button', {
                type: 'button',
                className: 'secondary compact',
                disabled,
                textContent: c.isMod ? 'Remove mod' : 'Appoint mod',
                onClick: () => void runBusy(
                  c.isMod ? `Removing moderator ${label}…` : `Appointing moderator ${label}…`,
                  async () => {
                    const nextRoster = buildNextModeratorRoster({
                      protocolState: state,
                      targetModPkHex: c.acceptedModPkHex,
                      op: c.isMod ? ModeratorRosterOp.Revoke : ModeratorRosterOp.Appoint,
                    });
                    await ctx.session.submitGovernance({
                      payload: {
                        kind: 'SetModeratorRoster',
                        moderators: nextRoster,
                      },
                      admins: [ctx.admin.actor],
                    });
                    await ctx.runtime.sync();
                    statusMessage = c.isMod ? `Removed moderator ${label}.` : `Appointed ${label} as moderator.`;
                  },
                ),
              }),
            ]);
          } else if (c.isAcceptedMod && !canSoloOpen) {
            actionNode = el('span', { className: 'hint', textContent: `Requires ${thresholdM}-of-${totalAdmins} quorum` });
          } else {
            actionNode = el('span', { className: 'hint', textContent: 'Needs ModAccept (Membership)' });
          }
        }
        return el('div', { className: 'field-row' }, [
          el('span', { className: 'mono', textContent: `${label}${c.isMod ? ' · MOD' : ''}${isSelf ? ' (you)' : ''}` }),
          actionNode,
        ]);
      })
      : [el('p', { className: 'hint', textContent: 'No active claims in this term yet.' })];

    const modsCard = el('section', { className: 'card' }, [
      el('div', { className: 'panel-head' }, [
        el('h3', { textContent: 'Moderators & content moderation' }),
        el('span', { className: 'badge neutral', textContent: `${activeMods.size} active` }),
      ]),
      el('div', { className: 'panel-body stack' }, [
        ...modRows,
        el('details', { className: 'divider' }, [
          el('summary', { textContent: 'Hide object by ID' }),
          el('form', {
            className: 'stack details-body',
            onSubmit: ev => {
              ev.preventDefault();
              if (disabled) return;
              const objId = hideIdInput.value.trim().toLowerCase();
              if (!/^[0-9a-f]{64}$/u.test(objId)) {
                errorMessage = 'Object ID must be 64 lowercase hex characters.';
                render();
                return;
              }
              void runBusy('Submitting signed HideObject moderation leaf…', async () => {
                await ctx.session.submitModeration({
                  action: {
                    kind: 'HideObject',
                    epoch: String(ep),
                    object_kind: hideTypeSelect.value,
                    object_id: objId,
                    reason: 'hidden by administrator',
                  },
                  admin: ctx.admin.actor,
                });
                hideIdInput.value = '';
                await ctx.runtime.sync();
                statusMessage = `Hidden ${hideTypeSelect.value} ${objId.slice(0, 12)}…`;
              });
            },
          }, [
            el('label', {}, ['Object type', hideTypeSelect]),
            el('label', {}, ['Object ID', hideIdInput]),
            el('button', { type: 'submit', className: 'danger compact', disabled, textContent: 'Hide' }),
          ]),
        ]),
      ]),
    ]);

    // Card 5 (wide): Verified Directory
    const dirRows = directory.map((dirId, idx) => el('tr', {}, [
      el('td', { className: 'mono', textContent: String(idx + 1) }),
      el('td', { className: 'mono wrap', textContent: String(dirId) }),
      el('td', {}, [el('span', { className: 'badge standing', textContent: 'Admitted' })]),
    ]));

    const directoryCard = el('section', { className: 'card wide' }, [
      el('div', { className: 'panel-head' }, [
        el('h3', { textContent: 'Verified Directory' }),
        el('span', { className: 'badge neutral', textContent: `${directory.length} members` }),
      ]),
      el('div', { className: 'panel-body' }, [
        directory.length > 0
          ? el('div', { className: 'table-scroll' }, [
            el('table', {}, [
              el('thead', {}, [
                el('tr', {}, [
                  el('th', { scope: 'col', textContent: '#' }),
                  el('th', { scope: 'col', textContent: 'Directory ID' }),
                  el('th', { scope: 'col', textContent: 'Standing' }),
                ]),
              ]),
              el('tbody', {}, dirRows),
            ]),
          ])
          : el('p', { className: 'hint', textContent: 'No admitted members in the directory yet.' }),
      ]),
    ]);

    rootEl.replaceChildren(
      head,
      ...notices,
      termsCard,
      admitCard,
      mintedCard,
      modsCard,
      directoryCard,
    );
  }

  return {
    setActive(isActive) {
      active = Boolean(isActive);
      render();
    },
    refresh() {
      if (active) render();
    },
    dispose() {
      active = false;
      pendingDirectAdmit = null;
      completedDirectAdmit = null;
      mintedInvites = [];
      confirmOpenNextEpoch = false;
      if (rootEl) {
        rootEl.hidden = true;
        rootEl.replaceChildren();
      }
    },
  };
}
