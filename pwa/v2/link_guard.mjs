import {
  assertLinksAllowed,
  cleanTrackingParamsInText,
  ComposerLinkStatus,
  inspectComposerFields,
  LinkPolicy,
  LinkSurface,
} from '../../sdk/v2/links.mjs';

/**
 * Attaches v1's non-blocking privacy guardrail (tracking-param cleaner + identity-host warning,
 * or hard block under `LinkPolicy.Disallow`) to any composer container.
 */
export function attachLinkGuard({
  container,
  fields,
  policy = LinkPolicy.Plain,
  surface = LinkSurface.Board,
  insertBefore = null,
}) {
  const watched = fields.filter(Boolean);
  const box = document.createElement('div');
  box.className = 'link-guard';
  box.setAttribute('role', 'status');
  box.setAttribute('aria-live', 'polite');
  box.hidden = true;

  const textEl = document.createElement('p');
  textEl.className = 'link-guard-text';
  const actionsEl = document.createElement('div');
  actionsEl.className = 'link-guard-actions';
  actionsEl.hidden = true;

  const cleanBtn = document.createElement('button');
  cleanBtn.type = 'button';
  cleanBtn.className = 'secondary compact';
  cleanBtn.textContent = 'Clean tracking params';
  actionsEl.appendChild(cleanBtn);
  box.append(textEl, actionsEl);

  if (insertBefore && insertBefore.parentElement === container) {
    container.insertBefore(box, insertBefore);
  } else {
    container.appendChild(box);
  }

  function currentValues() {
    return watched.map(field => (typeof field.value === 'string' ? field.value : ''));
  }

  function refresh() {
    const result = inspectComposerFields({
      fields: currentValues(),
      policy,
      surface,
    });
    if (result.status === ComposerLinkStatus.Clear) {
      box.hidden = true;
      box.classList.remove('is-blocked');
      textEl.textContent = '';
      actionsEl.hidden = true;
      return result;
    }
    box.hidden = false;
    box.classList.toggle('is-blocked', result.status === ComposerLinkStatus.Blocked);
    textEl.textContent = result.message;
    actionsEl.hidden = !(result.status === ComposerLinkStatus.Warn && result.removableParamCount > 0);
    return result;
  }

  cleanBtn.addEventListener('click', () => {
    for (const field of watched) {
      if (typeof field.value !== 'string') continue;
      const cleaned = cleanTrackingParamsInText(field.value);
      if (cleaned.removedCount > 0) {
        field.value = cleaned.text;
        field.dispatchEvent(new Event('input', { bubbles: true }));
      }
    }
    refresh();
  });

  for (const field of watched) {
    field.addEventListener('input', refresh);
  }
  refresh();

  return {
    element: box,
    refresh,
    assertAllowed() {
      const result = refresh();
      assertLinksAllowed({ fields: currentValues(), policy, surface });
      return result;
    },
  };
}
