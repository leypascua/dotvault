import { OnboardingApiClient } from '../api';
import {
  clear,
  createCredentialTesterPanel,
  createField,
  createIpPresetChips,
  createStepHeader,
  el,
  renderDiagnostics,
  type IpPreset,
} from '../dom';
import { createIcon } from '../icons';
import { validateIpListSyntax, type WizardState } from '../state';

export function renderAdminStep(
  root: HTMLElement,
  state: WizardState,
  api: OnboardingApiClient,
  onBack: () => void,
  onNext: () => void
): void {
  const isBearer = state.authMode === 'Bearer';
  root.appendChild(
    createStepHeader(
      '4. First Administrator Client',
      isBearer
        ? 'Register the initial Administrator Client ID and Allowed IP/CIDR ranges. DotVault will generate its one-time bearer token upon initialization.'
        : 'Register the initial OAuth Client ID authorized to administer DotVault across all contexts (in addition to JWTs carrying the configured Admin Role).'
    )
  );

  const form = el('form');

  const clientIdInput = el('input', 'dv-input dv-mono');
  clientIdInput.type = 'text';
  clientIdInput.required = true;
  clientIdInput.maxLength = 256;
  clientIdInput.value = state.adminClientId;
  clientIdInput.placeholder = 'e.g. dotvault-admin-cli';

  const ipInput = el('input', 'dv-input dv-mono');
  ipInput.type = 'text';
  ipInput.required = true;
  ipInput.value = state.adminAllowedIpRanges;
  ipInput.placeholder = '127.0.0.1/32,10.0.0.0/8';

  const ipLiveHelp = el('p', 'dv-help', 'Required comma-separated IPv4/IPv6 addresses or CIDRs (fail-closed).');
  const syncIpValidation = (): void => {
    const err = validateIpListSyntax(ipInput.value);
    const hasText = ipInput.value.trim().length > 0;
    ipInput.classList.toggle('is-invalid', hasText && err !== null);
    if (hasText && err) {
      ipLiveHelp.className = 'dv-help is-danger';
      ipLiveHelp.textContent = err;
    } else {
      ipLiveHelp.className = 'dv-help';
      ipLiveHelp.textContent = 'Required comma-separated IPv4/IPv6 addresses or CIDRs (fail-closed).';
    }
  };

  const presets: IpPreset[] = [
    { label: `Current IP (${state.status.callerIp}/32)`, cidr: `${state.status.callerIp}/32` },
    { label: 'Localhost', cidr: '127.0.0.1/32,::1/128' },
    { label: 'Private RFC1918', cidr: '10.0.0.0/8,172.16.0.0/12,192.168.0.0/16' },
    { label: 'Any IP (0.0.0.0/0,::/0)', cidr: '0.0.0.0/0,::/0', caution: true },
  ];

  const chips = createIpPresetChips(
    presets,
    () => ipInput.value,
    (cidr) => {
      ipInput.value = cidr;
      state.adminAllowedIpRanges = cidr;
      syncIpValidation();
    }
  );

  ipInput.addEventListener('input', () => {
    state.adminAllowedIpRanges = ipInput.value;
    chips.syncActive();
    syncIpValidation();
  });
  syncIpValidation();

  const descInput = el('input', 'dv-input');
  descInput.type = 'text';
  descInput.maxLength = 512;
  descInput.value = state.adminDescription;
  descInput.placeholder = 'Optional description';

  const ipWrap = el('div');
  ipWrap.append(ipInput, chips.container, ipLiveHelp);

  const validationArea = el('div', 'dv-mt');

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

  const backBtn = el('button', 'dv-btn dv-btn-ghost');
  backBtn.type = 'button';
  backBtn.append(createIcon('arrow-left', 'dv-icon dv-icon-sm'), document.createTextNode('Back'));
  backBtn.addEventListener('click', () => {
    persist();
    onBack();
  });

  const nextBtn = el('button', 'dv-btn dv-btn-primary');
  nextBtn.type = 'submit';
  nextBtn.append(document.createTextNode('Next: First Context & Clients'), createIcon('arrow-right', 'dv-icon dv-icon-sm'));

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
      ipInput.focus();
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
    createField('Allowed IP / CIDR Ranges', ipWrap),
    createField('Description (optional)', descInput)
  );
  if (!isBearer) {
    form.appendChild(credTester);
  }
  form.append(validationArea, actions);
  root.appendChild(form);
}
