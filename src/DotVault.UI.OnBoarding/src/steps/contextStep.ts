import { OnboardingApiClient } from '../api';
import {
  clear,
  createCredentialTesterPanel,
  createField,
  createIpPresetChips,
  createNotice,
  createStepHeader,
  el,
  renderDiagnostics,
  setVisible,
  type IpPreset,
} from '../dom';
import { createIcon } from '../icons';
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
  const isBearer = state.authMode === 'Bearer';
  const clientNoun = isBearer ? 'runtime Context Clients' : 'runtime OAuth Context Clients';

  root.appendChild(
    createStepHeader(
      '5. First Context & Clients (Optional)',
      `A Context isolates secrets for one application or service (e.g. billing-api). Add ${clientNoun} below, or click Skip for now to configure contexts later via API or CLI.`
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
  } else if (!state.includeInitialContext) {
    root.appendChild(
      createNotice(
        'is-info',
        'You previously chose to skip creating an initial context. Fill in a context below to include one, or click Skip for now.'
      )
    );
  }

  const form = el('form');
  const nameInput = el('input', 'dv-input dv-mono');
  nameInput.type = 'text';
  nameInput.maxLength = 128;
  nameInput.value = state.initialContextName;
  nameInput.placeholder = 'e.g. billing-api';

  const nameHelp = el('p', 'dv-help');
  const updateNameHelp = (): void => {
    clear(nameHelp);
    const val = nameInput.value.trim();
    if (!val) {
      nameInput.classList.remove('is-invalid');
      nameHelp.className = 'dv-help';
      nameHelp.textContent = 'Allowed characters: A-Z, a-z, 0-9, dot (.), underscore (_), hyphen (-).';
      return;
    }
    if (!isValidContextName(val)) {
      nameInput.classList.add('is-invalid');
      nameHelp.className = 'dv-help is-danger';
      nameHelp.textContent =
        'Invalid context name. Use only letters, numbers, dots, underscores, or hyphens (no spaces or slashes).';
      return;
    }
    nameInput.classList.remove('is-invalid');
    const envSeg = sanitizeEnvSegment(state.status.environmentName || 'Production');
    const prefix = `DV_${sanitizeEnvSegment(val)}_${envSeg}_*`;
    nameHelp.className = 'dv-help is-info';
    nameHelp.append(document.createTextNode('DotVault.Client env prefix: '), el('code', 'dv-inline-code dv-mono', prefix));
  };
  updateNameHelp();
  nameInput.addEventListener('input', () => {
    state.initialContextName = nameInput.value;
    updateNameHelp();
  });

  const nameField = createField('Context Name', nameInput);
  nameField.appendChild(nameHelp);

  const descInput = el('input', 'dv-input');
  descInput.type = 'text';
  descInput.maxLength = 512;
  descInput.value = state.initialContextDescription;
  descInput.placeholder = 'Optional description (e.g. Billing service secrets)';
  descInput.addEventListener('input', () => {
    state.initialContextDescription = descInput.value;
  });

  const clientsSection = el('div', 'dv-mt-lg');
  const clientsHeader = el('div', 'dv-client-card-head');
  clientsHeader.appendChild(el('h3', 'dv-section-heading', 'Authorized Runtime Clients for This Context'));

  const addClientBtn = el('button', 'dv-btn dv-btn-secondary dv-btn-sm');
  addClientBtn.type = 'button';
  addClientBtn.append(createIcon('plus', 'dv-icon dv-icon-sm'), document.createTextNode('Add Client'));
  clientsHeader.appendChild(addClientBtn);

  const clientsList = el('div');
  const validationArea = el('div', 'dv-mt');

  const rebuildClients = (focusIndex?: number): void => {
    clear(clientsList);
    addClientBtn.disabled = state.initialContextClients.length >= MAX_CLIENTS;

    if (state.initialContextClients.length === 0) {
      clientsList.appendChild(
        createNotice(
          'is-info',
          'No runtime clients listed yet. You can create the context now and add clients later, or click "Add Client".'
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

  const backBtn = el('button', 'dv-btn dv-btn-ghost');
  backBtn.type = 'button';
  backBtn.append(createIcon('arrow-left', 'dv-icon dv-icon-sm'), document.createTextNode('Back'));
  backBtn.addEventListener('click', onBack);

  const skipBtn = el('button', 'dv-btn dv-btn-ghost', 'Skip for now');
  skipBtn.type = 'button';
  skipBtn.addEventListener('click', () => {
    state.includeInitialContext = false;
    onNext();
  });

  const nextBtn = el('button', 'dv-btn dv-btn-primary');
  nextBtn.type = 'submit';
  nextBtn.append(document.createTextNode('Next: Review & Initialize'), createIcon('arrow-right', 'dv-icon dv-icon-sm'));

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
  const isBearer = state.authMode === 'Bearer';
  const card = el('div', 'dv-client-card');
  const head = el('div', 'dv-client-card-head');
  head.appendChild(el('span', 'dv-badge dv-badge-neutral', `Context Client #${index + 1}`));

  const removeBtn = el('button', 'dv-btn dv-btn-danger-ghost dv-btn-sm');
  removeBtn.type = 'button';
  removeBtn.append(createIcon('trash', 'dv-icon dv-icon-sm'), document.createTextNode('Remove'));
  removeBtn.addEventListener('click', onRemove);
  head.appendChild(removeBtn);

  const clientIdInput = el('input', 'dv-input dv-input-sm dv-mono');
  clientIdInput.type = 'text';
  clientIdInput.maxLength = 256;
  clientIdInput.dataset.role = 'client-id';
  clientIdInput.value = draft.clientId;
  clientIdInput.placeholder = 'e.g. billing-api-web';

  const overlapNote = el(
    'p',
    'dv-help is-warning dv-hidden',
    'Note: Your Admin Client already has access to all contexts. Context Clients are normally separate runtime app credentials.'
  );
  const updateOverlapNote = (): void => {
    const trimmed = clientIdInput.value.trim();
    setVisible(overlapNote, Boolean(trimmed && trimmed === state.adminClientId.trim()));
  };
  updateOverlapNote();

  clientIdInput.addEventListener('input', () => {
    draft.clientId = clientIdInput.value;
    draft.credTestResult = null;
    updateOverlapNote();
  });

  const ipInput = el('input', 'dv-input dv-input-sm dv-mono');
  ipInput.type = 'text';
  ipInput.value = draft.allowedIpRanges;
  ipInput.placeholder = '127.0.0.1/32,10.0.0.0/8';

  const presets: IpPreset[] = [];
  if (state.adminAllowedIpRanges.trim()) {
    presets.push({ label: 'Same as Admin Client', cidr: state.adminAllowedIpRanges.trim() });
  }
  presets.push(
    { label: `Current IP (${state.status.callerIp}/32)`, cidr: `${state.status.callerIp}/32` },
    { label: 'Localhost', cidr: '127.0.0.1/32,::1/128' },
    { label: 'Private RFC1918', cidr: '10.0.0.0/8,172.16.0.0/12,192.168.0.0/16' },
    { label: 'Any IP', cidr: '0.0.0.0/0,::/0', caution: true }
  );

  const chips = createIpPresetChips(
    presets,
    () => ipInput.value,
    (cidr) => {
      ipInput.value = cidr;
      draft.allowedIpRanges = cidr;
    }
  );

  ipInput.addEventListener('input', () => {
    draft.allowedIpRanges = ipInput.value;
    chips.syncActive();
  });

  const ipWrap = el('div');
  ipWrap.append(ipInput, chips.container);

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
  const isBearer = state.authMode === 'Bearer';
  const idLabel = isBearer ? 'Client ID' : 'OAuth Client ID';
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
        title: `Context Client #${idx + 1} is missing a ${idLabel}`,
        detail: `Allowed IP ranges were entered without a ${idLabel}.`,
        remediation: 'Enter the Client ID or click Remove on that card.',
      });
      return;
    }

    if (seen.has(id)) {
      errors.push({
        severity: 'error',
        code: 'DuplicateContextClient',
        title: `Duplicate Client ID "${id}"`,
        detail: `Each Context Client must have a unique ${idLabel} within this context.`,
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
