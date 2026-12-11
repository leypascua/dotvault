import { OnboardingApiClient } from '../api';
import { clear, createCredentialTesterPanel, createField, createNotice, el, renderDiagnostics } from '../dom';
import {
  isValidContextName,
  sanitizeEnvSegment,
  validateIpListSyntax,
  type ContextClientDraft,
  type WizardState,
} from '../state';
import type { OnboardingDiagnostic } from '../types';

const MAX_CLIENTS = 25;

export function renderContextStep(
  root: HTMLElement,
  state: WizardState,
  api: OnboardingApiClient,
  onBack: () => void,
  onNext: () => void
): void {
  root.append(
    el('h2', 'title is-4', '5. First Context & Clients (Optional)'),
    el(
      'p',
      'mb-4',
      'A Context isolates secrets for one application or service (e.g. billing-api). Add runtime OAuth Context Clients below, or click Skip for now to configure contexts later via API/CLI.'
    )
  );

  const existingCount = state.dbTestResult?.existingContextCount ?? 0;
  if (existingCount > 0) {
    root.appendChild(
      createNotice(
        'is-info',
        `This database already contains ${existingCount} context(s). You can add/upsert a context below or click Skip for now.`
      )
    );
  }

  const form = el('form');
  const nameInput = el('input', 'input dv-mono');
  nameInput.type = 'text';
  nameInput.maxLength = 128;
  nameInput.value = state.initialContextName;
  nameInput.placeholder = 'e.g. billing-api';

  const nameHelp = el('p', 'help');
  const updateNameHelp = (): void => {
    const val = nameInput.value.trim();
    if (!val) {
      nameHelp.className = 'help';
      nameHelp.textContent = 'Allowed characters: A-Z, a-z, 0-9, dot (.), underscore (_), hyphen (-).';
      return;
    }
    if (!isValidContextName(val)) {
      nameHelp.className = 'help is-danger';
      nameHelp.textContent = 'Invalid context name. Use only letters, numbers, dots, underscores, or hyphens (no spaces or slashes).';
      return;
    }
    const envSeg = sanitizeEnvSegment(state.status.environmentName || 'Production');
    nameHelp.className = 'help has-text-info';
    nameHelp.textContent = `DotVault.Client env prefix: DV_${sanitizeEnvSegment(val)}_${envSeg}_*`;
  };
  updateNameHelp();
  nameInput.addEventListener('input', () => {
    state.initialContextName = nameInput.value;
    updateNameHelp();
  });

  const nameField = createField('Context Name', nameInput);
  nameField.appendChild(nameHelp);

  const descInput = el('input', 'input');
  descInput.type = 'text';
  descInput.maxLength = 512;
  descInput.value = state.initialContextDescription;
  descInput.placeholder = 'Optional description (e.g. Billing service secrets)';
  descInput.addEventListener('input', () => {
    state.initialContextDescription = descInput.value;
  });

  const clientsSection = el('div', 'mt-4');
  const clientsHeader = el('div', 'dv-client-card-head');
  clientsHeader.appendChild(el('h3', 'title is-6 mb-0', 'Authorized Runtime Clients for This Context'));

  const addClientBtn = el('button', 'button is-small is-info is-light', '+ Add Another Client');
  addClientBtn.type = 'button';
  clientsHeader.appendChild(addClientBtn);

  const clientsList = el('div');
  const validationArea = el('div', 'mt-3');

  const rebuildClients = (focusIndex?: number): void => {
    clear(clientsList);
    addClientBtn.disabled = state.initialContextClients.length >= MAX_CLIENTS;

    if (state.initialContextClients.length === 0) {
      clientsList.appendChild(
        createNotice(
          'is-info',
          'No runtime clients listed yet. You can create the context now and add clients later, or click "+ Add Another Client".'
        )
      );
      return;
    }

    state.initialContextClients.forEach((draft, idx) => {
      const card = buildClientCard(draft, idx, state, api, () => {
        state.initialContextClients.splice(idx, 1);
        rebuildClients();
      });
      clientsList.appendChild(card);
      if (focusIndex === idx) {
        const input = card.querySelector<HTMLInputElement>('input[data-role="client-id"]');
        input?.focus();
      }
    });
  };

  addClientBtn.addEventListener('click', () => {
    if (state.initialContextClients.length >= MAX_CLIENTS) return;
    const prev = state.initialContextClients[state.initialContextClients.length - 1];
    const defaultIp = prev?.allowedIpRanges || state.adminAllowedIpRanges || `${state.status.callerIp}/32`;
    state.initialContextClients.push({ clientId: '', allowedIpRanges: defaultIp, credTestResult: null });
    rebuildClients(state.initialContextClients.length - 1);
  });

  rebuildClients();
  clientsSection.append(clientsHeader, clientsList);

  const backBtn = el('button', 'button is-light', 'Back');
  backBtn.type = 'button';
  backBtn.addEventListener('click', onBack);

  const skipBtn = el('button', 'button is-light', 'Skip for now');
  skipBtn.type = 'button';
  skipBtn.addEventListener('click', () => {
    state.includeInitialContext = false;
    onNext();
  });

  const nextBtn = el('button', 'button is-primary', 'Next: Review & Initialize');
  nextBtn.type = 'submit';

  form.addEventListener('submit', (ev) => {
    ev.preventDefault();
    clear(validationArea);
    const errors = validateContextDraft(state);
    if (errors.length > 0) {
      renderDiagnostics(validationArea, errors);
      return;
    }
    state.includeInitialContext = true;
    onNext();
  });

  const rightActions = el('div', 'dv-actions-right');
  rightActions.append(skipBtn, nextBtn);
  const actions = el('div', 'dv-actions');
  actions.append(backBtn, rightActions);

  form.append(nameField, createField('Description (optional)', descInput), clientsSection, validationArea, actions);
  root.appendChild(form);
}

function buildClientCard(
  draft: ContextClientDraft,
  index: number,
  state: WizardState,
  api: OnboardingApiClient,
  onRemove: () => void
): HTMLDivElement {
  const card = el('div', 'dv-client-card');
  const head = el('div', 'dv-client-card-head');
  head.appendChild(el('span', 'has-text-weight-semibold is-size-7', `Context Client #${index + 1}`));

  const removeBtn = el('button', 'button is-small is-light is-danger', 'Remove');
  removeBtn.type = 'button';
  removeBtn.addEventListener('click', onRemove);
  head.appendChild(removeBtn);

  const clientIdInput = el('input', 'input is-small dv-mono');
  clientIdInput.type = 'text';
  clientIdInput.maxLength = 256;
  clientIdInput.dataset.role = 'client-id';
  clientIdInput.value = draft.clientId;
  clientIdInput.placeholder = 'e.g. billing-api-web';

  const overlapNote = el('p', 'help is-warning');
  const updateOverlapNote = (): void => {
    const trimmed = clientIdInput.value.trim();
    if (trimmed && trimmed === state.adminClientId.trim()) {
      overlapNote.textContent =
        'Note: Your Admin Client already has access to all contexts. Context Clients are normally separate runtime app credentials.';
      overlapNote.style.display = 'block';
    } else {
      overlapNote.style.display = 'none';
    }
  };
  updateOverlapNote();

  clientIdInput.addEventListener('input', () => {
    draft.clientId = clientIdInput.value;
    draft.credTestResult = null;
    updateOverlapNote();
  });

  const ipInput = el('input', 'input is-small dv-mono');
  ipInput.type = 'text';
  ipInput.value = draft.allowedIpRanges;
  ipInput.placeholder = '127.0.0.1/32,10.0.0.0/8';
  ipInput.addEventListener('input', () => {
    draft.allowedIpRanges = ipInput.value;
  });

  const chips = el('div', 'dv-chips');
  const presets: Array<[string, string]> = [];
  if (state.adminAllowedIpRanges.trim()) {
    presets.push(['Same as Admin Client', state.adminAllowedIpRanges.trim()]);
  }
  presets.push(
    [`Current IP (${state.status.callerIp}/32)`, `${state.status.callerIp}/32`],
    ['Localhost', '127.0.0.1/32,::1/128'],
    ['Private RFC1918', '10.0.0.0/8,172.16.0.0/12,192.168.0.0/16'],
    ['Any IP', '0.0.0.0/0,::/0']
  );
  for (const [label, cidr] of presets) {
    const chip = el('button', 'button is-small is-light', label);
    chip.type = 'button';
    chip.addEventListener('click', () => {
      ipInput.value = cidr;
      draft.allowedIpRanges = cidr;
    });
    chips.appendChild(chip);
  }

  const ipWrap = el('div');
  ipWrap.append(ipInput, chips);

  const isBearer = state.authMode === 'Bearer';
  const clientField = createField(isBearer ? 'Client ID' : 'OAuth Client ID', clientIdInput);
  clientField.appendChild(overlapNote);

  card.append(head, clientField, createField('Allowed IP / CIDR Ranges', ipWrap));
  if (!isBearer) {
    const credTester = createCredentialTesterPanel({
      state,
      api,
      targetRole: 'ContextClient',
      getClientId: () => clientIdInput.value,
      getAllowedIps: () => ipInput.value,
      initialResult: draft.credTestResult,
      onResult: (res) => {
        draft.credTestResult = res;
      },
    });
    card.appendChild(credTester);
  }
  return card;
}

function validateContextDraft(state: WizardState): OnboardingDiagnostic[] {
  const errors: OnboardingDiagnostic[] = [];
  const ctxName = state.initialContextName.trim();
  if (!ctxName) {
    errors.push({
      severity: 'error',
      code: 'ContextNameRequired',
      title: 'Context Name is required',
      detail: 'Enter a Context Name to create your first context, or click "Skip for now".',
      remediation: 'Use an application or service name such as "billing-api", or skip this step.',
    });
    return errors;
  }

  if (!isValidContextName(ctxName)) {
    errors.push({
      severity: 'error',
      code: 'InvalidContextName',
      title: 'Invalid Context Name',
      detail: `"${ctxName}" contains unsupported characters.`,
      remediation: 'Use 1–128 characters matching [A-Za-z0-9._-] (no spaces or slashes).',
    });
  }

  const seen = new Set<string>();
  state.initialContextClients.forEach((client, idx) => {
    const id = client.clientId.trim();
    const ips = client.allowedIpRanges.trim();
    if (!id && !ips) return;

    if (!id) {
      errors.push({
        severity: 'error',
        code: 'MissingContextClientId',
        title: `Context Client #${idx + 1} is missing an OAuth Client ID`,
        detail: 'Allowed IP ranges were entered without an OAuth Client ID.',
        remediation: 'Enter the Client ID or click Remove on that card.',
      });
      return;
    }

    if (seen.has(id)) {
      errors.push({
        severity: 'error',
        code: 'DuplicateContextClient',
        title: `Duplicate Client ID "${id}"`,
        detail: 'Each Context Client must have a unique OAuth Client ID within this context.',
        remediation: 'Remove the duplicate entry or merge its IP ranges into a single card.',
      });
    }
    seen.add(id);

    const ipErr = validateIpListSyntax(ips);
    if (ipErr) {
      errors.push({
        severity: 'error',
        code: 'InvalidContextClientIps',
        title: `Invalid IP allowlist for "${id}"`,
        detail: ipErr,
        remediation: 'Enter valid comma-separated IPs or CIDRs (or click one of the preset chips).',
      });
    }
  });

  return errors;
}
