import { createField, el } from '../dom';
import type { WizardState } from '../state';

export function renderAdminStep(
  root: HTMLElement,
  state: WizardState,
  onBack: () => void,
  onNext: () => void
): void {
  root.append(
    el('h2', 'title is-4', '4. First Administrator Client'),
    el(
      'p',
      'mb-4',
      'Register the initial OAuth Client ID authorized to administer DotVault (in addition to JWTs carrying the configured Admin Role).'
    )
  );

  const form = el('form');

  const clientIdInput = el('input', 'input dv-mono');
  clientIdInput.type = 'text';
  clientIdInput.required = true;
  clientIdInput.maxLength = 256;
  clientIdInput.value = state.adminClientId;
  clientIdInput.placeholder = 'e.g. dotvault-admin-cli';

  const ipInput = el('input', 'input dv-mono');
  ipInput.type = 'text';
  ipInput.required = true;
  ipInput.value = state.adminAllowedIpRanges;
  ipInput.placeholder = '127.0.0.1/32,10.0.0.0/8';

  const chips = el('div', 'dv-chips');
  const presets: Array<[string, string]> = [
    [`Current IP (${state.status.callerIp}/32)`, `${state.status.callerIp}/32`],
    ['Localhost', '127.0.0.1/32,::1/128'],
    ['Private RFC1918', '10.0.0.0/8,172.16.0.0/12,192.168.0.0/16'],
    ['Any IP (0.0.0.0/0,::/0)', '0.0.0.0/0,::/0'],
  ];
  for (const [label, cidr] of presets) {
    const chip = el('button', 'button is-small is-light', label);
    chip.type = 'button';
    chip.addEventListener('click', () => {
      ipInput.value = cidr;
      state.adminAllowedIpRanges = cidr;
    });
    chips.appendChild(chip);
  }

  const descInput = el('input', 'input');
  descInput.type = 'text';
  descInput.maxLength = 512;
  descInput.value = state.adminDescription;
  descInput.placeholder = 'Optional description';

  const ipWrap = el('div');
  ipWrap.append(ipInput, chips);

  const backBtn = el('button', 'button is-light', 'Back');
  backBtn.type = 'button';
  backBtn.addEventListener('click', () => {
    persist();
    onBack();
  });

  const nextBtn = el('button', 'button is-primary', 'Next: Review & Initialize');
  nextBtn.type = 'submit';

  const persist = (): void => {
    state.adminClientId = clientIdInput.value.trim();
    state.adminAllowedIpRanges = ipInput.value.trim();
    state.adminDescription = descInput.value.trim();
  };

  form.addEventListener('submit', (ev) => {
    ev.preventDefault();
    persist();
    onNext();
  });

  const actions = el('div', 'dv-actions');
  actions.append(backBtn, nextBtn);

  form.append(
    createField('Administrator OAuth Client ID', clientIdInput, 'Matched against the configured Client ID claim (azp / client_id).'),
    createField('Allowed IP / CIDR Ranges', ipWrap, 'Required comma-separated IPs or CIDRs (fail-closed).'),
    createField('Description (optional)', descInput),
    actions
  );
  root.appendChild(form);
}
