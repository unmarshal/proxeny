export const ConfirmTone = Object.freeze({
  Normal: 'normal',
  Danger: 'danger',
});

/**
 * Renders an inline confirmation block for irreversible member/moderator actions
 * (matching v1's `reviewAct` pattern: clear title, effect, and explicit Confirm/Cancel).
 */
export function buildInlineConfirmCard({
  title,
  does,
  finalNote = null,
  confirmLabel,
  tone = ConfirmTone.Danger,
  disabled = false,
  onConfirm,
  onCancel,
}) {
  const box = document.createElement('div');
  box.className = 'notice stack inline-confirmation';
  box.setAttribute('role', 'region');
  box.setAttribute('aria-label', title);

  const heading = document.createElement('strong');
  heading.textContent = title;
  box.appendChild(heading);

  if (does) {
    const p = document.createElement('p');
    p.className = 'hint';
    p.textContent = does;
    box.appendChild(p);
  }
  if (finalNote) {
    const p = document.createElement('p');
    p.className = 'hint';
    p.textContent = finalNote;
    box.appendChild(p);
  }

  const actions = document.createElement('div');
  actions.className = 'actions';

  const confirmBtn = document.createElement('button');
  confirmBtn.type = 'button';
  confirmBtn.className = tone === ConfirmTone.Danger ? 'danger compact' : 'compact';
  confirmBtn.disabled = Boolean(disabled);
  confirmBtn.textContent = confirmLabel;
  confirmBtn.addEventListener('click', () => onConfirm());

  const cancelBtn = document.createElement('button');
  cancelBtn.type = 'button';
  cancelBtn.className = 'ghost compact';
  cancelBtn.disabled = Boolean(disabled);
  cancelBtn.textContent = 'Cancel';
  cancelBtn.addEventListener('click', () => onCancel());

  actions.append(confirmBtn, cancelBtn);
  box.appendChild(actions);
  return box;
}
