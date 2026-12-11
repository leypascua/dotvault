import { OnboardingApiClient } from '../api';
import { clear, createCredentialTesterPanel, createField, el, renderDiagnostics } from '../dom';
import { validateIpListSyntax, type WizardState } from '../state';

export function renderAdminStep(
  root: HTMLElement,
  state: WizardState,
  api: OnboardingApiClient,
  onBack: () => void,
  onNext: () => void
): void {
  const isBearer = state.authMode === 'Bearer';
  root.append(
    el('h2', 'title is-4', '4. First Administrator Client'),
    el(
      'p',
      'mb-4',
      isBearer
        ? 'Register the initial Administrator Client ID and Allowed IP/CIDR ranges. DotVault will generate its one-time bearer token upon initialization.'
        : 'Register the initial OAuth Client ID authorized to administer DotVault across all contexts (in addition to JWTs carrying the configured Admin Role).'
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

  const validationArea = el('div', 'mt-3');

  const credTester = createCredentialTesterPanel({
    state,
    api,
    targetRole: 'Admin',
    getClientId: () => clientIdInput.value,
    getAllowedIps: () => ipInput.value,
    initialResult: state.adminCredTestResult,
    onResult: (res) => {
      state.adminCredTestResult = res;
    },
  });

  const persist = (): void => {
    state.adminClientId = clientIdInput.value.trim();
    state.adminAllowedIpRanges = ipInput.value.trim();
    state.adminDescription = descInput.value.trim();
  };

  const backBtn = el('button', 'button is-light', 'Back');
  backBtn.type = 'button';
  backBtn.addEventListener('click', () => {
    persist();
    onBack();
  });

  const nextBtn = el('button', 'button is-primary', 'Next: First Context & Clients');
  nextBtn.type = 'submit';

  form.addEventListener('submit', (ev) => {
    ev.preventDefault();
    clear(validationArea);
    persist();

    const ipError = validateIpListSyntax(state.adminAllowedIpRanges);
    if (ipError) {
      renderDiagnostics(validationArea, [
        {
          severity: 'error',
          code: 'InvalidIpAllowlist',
          title: 'Invalid Allowed IP / CIDR Ranges',
          detail: ipError,
          remediation: 'Enter comma-separated IPv4/IPv6 addresses or CIDRs (e.g. 127.0.0.1/32,10.0.0.0/8).',
        },
      ]);
      return;
    }
    onNext();
  });

  const actions = el('div', 'dv-actions');
  actions.append(backBtn, nextBtn);

  form.append(
    createField(
      isBearer ? 'Administrator Client ID' : 'Administrator OAuth Client ID',
      clientIdInput,
      isBearer
        ? 'Logical identifier for your initial administrator token (e.g. dotvault-admin-cli).'
        : 'Matched against the configured Client ID claim (azp / client_id).'
    ),
    createField('Allowed IP / CIDR Ranges', ipWrap, 'Required comma-separated IPs or CIDRs (fail-closed).'),
    createField('Description (optional)', descInput)
  );
  if (!isBearer) {
    form.appendChild(credTester);
  }
  form.append(validationArea, actions);
  root.appendChild(form);
}
