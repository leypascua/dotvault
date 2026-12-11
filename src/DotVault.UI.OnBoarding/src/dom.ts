import { OnboardingApiClient, OnboardingApiError } from './api';
import { createIcon, type IconName } from './icons';
import { toOAuthPayload, type WizardState } from './state';
import type {
  DiagnosticSeverity,
  OnboardingDiagnostic,
  OnboardingExecutionStep,
  TestClientCredentialsResponse,
} from './types';

let nextFieldUid = 1;

export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

export function clear(node: HTMLElement): void {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

export function setVisible(node: HTMLElement, visible: boolean): void {
  node.classList.toggle('dv-hidden', !visible);
}

export function createStepHeader(title: string, subtitle: string): HTMLDivElement {
  const header = el('div', 'dv-step-header');
  header.append(el('h2', 'dv-step-title', title), el('p', 'dv-step-lead', subtitle));
  return header;
}

export function createNotice(
  tone: 'is-info' | 'is-success' | 'is-warning' | 'is-danger',
  message: string,
  title?: string
): HTMLDivElement {
  const box = el('div', `dv-notice ${tone}`);
  box.setAttribute('role', tone === 'is-danger' || tone === 'is-warning' ? 'alert' : 'status');
  box.appendChild(createIcon(noticeIcon(tone)));

  const body = el('div', 'dv-notice-body');
  if (title) body.appendChild(el('div', 'dv-notice-title', title));
  body.appendChild(el('div', undefined, message));
  box.appendChild(body);
  return box;
}

export function createField(
  labelText: string,
  control: HTMLElement,
  helpText?: string
): HTMLDivElement {
  const field = el('div', 'dv-field');
  const label = el('label', 'dv-label', labelText);
  const inputTarget = findLabelTarget(control);
  if (inputTarget) {
    if (!inputTarget.id) inputTarget.id = `dv-field-${nextFieldUid++}`;
    label.htmlFor = inputTarget.id;
  }

  field.append(label, control);
  if (helpText) {
    const help = el('p', 'dv-help', helpText);
    if (inputTarget) {
      help.id = `${inputTarget.id}-help`;
      inputTarget.setAttribute('aria-describedby', help.id);
    }
    field.appendChild(help);
  }
  return field;
}

export async function copyToClipboard(text: string): Promise<boolean> {
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fall through to execCommand fallback (common on non-HTTPS LAN hosts).
    }
  }
  return fallbackCopyText(text);
}

export function createCopyButton(getValue: () => string, label = 'Copy', copiedLabel = 'Copied'): HTMLButtonElement {
  const btn = el('button', 'dv-btn dv-btn-ghost dv-btn-sm');
  btn.type = 'button';
  setButtonContent(btn, 'copy', label);

  let timer: number | undefined;
  btn.addEventListener('click', async () => {
    const ok = await copyToClipboard(getValue());
    if (timer !== undefined) window.clearTimeout(timer);
    if (ok) {
      setButtonContent(btn, 'check', copiedLabel);
    } else {
      setButtonContent(btn, 'warning', 'Select & Ctrl+C');
    }
    timer = window.setTimeout(() => {
      setButtonContent(btn, 'copy', label);
    }, 1800);
  });
  return btn;
}

export function createCopyBox(value: string): HTMLDivElement {
  const wrap = el('div', 'dv-input-group');
  const input = el('input', 'dv-input dv-input-sm dv-mono');
  input.type = 'text';
  input.readOnly = true;
  input.value = value;
  input.addEventListener('focus', () => input.select());

  const btn = createCopyButton(() => value, 'Copy', 'Copied');
  wrap.append(input, btn);
  return wrap;
}

export function createSecretInputGroup(input: HTMLInputElement, small = false): HTMLDivElement {
  const wrap = el('div', 'dv-input-group');
  const toggleBtn = el('button', small ? 'dv-btn dv-btn-ghost dv-btn-sm' : 'dv-btn dv-btn-ghost');
  toggleBtn.type = 'button';

  const sync = (): void => {
    const hidden = input.type === 'password';
    setButtonContent(toggleBtn, hidden ? 'eye' : 'eye-off', hidden ? 'Show' : 'Hide');
    toggleBtn.setAttribute('aria-pressed', String(!hidden));
  };
  sync();

  toggleBtn.addEventListener('click', () => {
    input.type = input.type === 'password' ? 'text' : 'password';
    sync();
  });

  wrap.append(input, toggleBtn);
  return wrap;
}

export function createCopySnippetBox(title: string, content: string): HTMLDivElement {
  const wrap = el('div', 'dv-snippet');
  const header = el('div', 'dv-snippet-head');
  header.append(
    el('span', 'dv-snippet-title', title),
    createCopyButton(() => content, 'Copy', 'Copied')
  );

  const pre = el('pre', 'dv-snippet-pre dv-mono', content);
  wrap.append(header, pre);
  return wrap;
}

export interface IpPreset {
  label: string;
  cidr: string;
  caution?: boolean;
}

export function createIpPresetChips(
  presets: IpPreset[],
  getValue: () => string,
  onSelect: (cidr: string) => void
): { container: HTMLDivElement; syncActive: () => void } {
  const container = el('div', 'dv-chips');
  const entries: Array<{ btn: HTMLButtonElement; preset: IpPreset }> = [];

  const syncActive = (): void => {
    const normalized = getValue().trim();
    for (const { btn, preset } of entries) {
      btn.classList.toggle('is-active', normalized === preset.cidr);
    }
  };

  for (const preset of presets) {
    const cls = preset.caution ? 'dv-chip is-caution' : 'dv-chip';
    const btn = el('button', cls, preset.label);
    btn.type = 'button';
    btn.addEventListener('click', () => {
      onSelect(preset.cidr);
      syncActive();
    });
    entries.push({ btn, preset });
    container.appendChild(btn);
  }

  syncActive();
  return { container, syncActive };
}

export function createAdvancedDetails(title: string, badge?: HTMLElement): {
  details: HTMLDetailsElement;
  summary: HTMLElement;
  body: HTMLDivElement;
} {
  const details = el('details', 'dv-advanced');
  const summary = el('summary');
  const left = el('span', 'dv-summary-left');
  left.appendChild(el('span', undefined, title));
  if (badge) left.appendChild(badge);

  const chevron = createIcon('chevron-down', 'dv-icon dv-summary-chevron');
  summary.append(left, chevron);

  const body = el('div', 'dv-advanced-body');
  details.append(summary, body);
  return { details, summary, body };
}

export function renderDiagnostics(container: HTMLElement, diagnostics: OnboardingDiagnostic[]): void {
  clear(container);
  if (diagnostics.length === 0) return;

  const list = el('div', 'dv-diag-list');
  list.setAttribute('aria-live', 'polite');

  for (const d of diagnostics) {
    const item = el('div', `dv-diag-item is-${d.severity}`);
    item.appendChild(createIcon(severityIconName(d.severity)));

    const content = el('div', 'dv-diag-content');
    content.appendChild(el('div', 'dv-diag-title', d.title));
    content.appendChild(el('div', undefined, d.detail));

    if (d.remediation) {
      const fix = el('div', 'dv-diag-fix');
      fix.append(el('strong', undefined, 'How to fix: '), document.createTextNode(d.remediation));
      content.appendChild(fix);
    }
    item.appendChild(content);
    list.appendChild(item);
  }
  container.appendChild(list);
}

export function renderExecutionSteps(container: HTMLElement, steps: OnboardingExecutionStep[]): void {
  clear(container);
  const list = el('div', 'dv-exec-list');
  list.setAttribute('aria-live', 'polite');

  for (const step of steps) {
    const item = el('div', `dv-exec-item is-${step.status}`);
    const iconSlot = el('span', 'dv-exec-icon');
    if (step.status === 'running') {
      iconSlot.appendChild(el('span', 'dv-spinner'));
    } else if (step.status === 'pending') {
      iconSlot.appendChild(el('span', undefined, '•'));
    } else {
      iconSlot.appendChild(createIcon(severityIconName(step.status)));
    }

    const body = el('div', 'dv-exec-body');
    body.appendChild(el('div', 'dv-exec-title', step.title));
    if (step.detail) {
      body.appendChild(el('div', 'dv-exec-detail', step.detail));
    }
    item.append(iconSlot, body);
    list.appendChild(item);
  }
  container.appendChild(list);
}

export interface CredentialTesterOptions {
  state: WizardState;
  api: OnboardingApiClient;
  targetRole: 'Admin' | 'ContextClient';
  getClientId: () => string;
  getAllowedIps: () => string;
  initialResult: TestClientCredentialsResponse | null;
  onResult: (result: TestClientCredentialsResponse) => void;
}

export function createCredentialTesterPanel(opts: CredentialTesterOptions): HTMLDetailsElement {
  const statusBadge = el('span', 'dv-badge dv-badge-neutral');
  const updateBadge = (res: TestClientCredentialsResponse | null): void => {
    if (!res) {
      statusBadge.className = 'dv-badge dv-badge-neutral';
      statusBadge.textContent = 'Optional · Not tested';
    } else if (res.overallPassed) {
      statusBadge.className = 'dv-badge dv-badge-success';
      statusBadge.textContent = 'Verified';
    } else {
      statusBadge.className = 'dv-badge dv-badge-warning';
      statusBadge.textContent = 'Issues detected';
    }
  };
  updateBadge(opts.initialResult);

  const { details, body } = createAdvancedDetails('Test Client Credentials & Token Validation', statusBadge);

  const secretInput = el('input', 'dv-input dv-input-sm dv-mono');
  secretInput.type = 'password';
  secretInput.autocomplete = 'off';
  secretInput.placeholder = 'Temporary OAuth client secret (never stored)';

  const tokenEndpointInput = el('input', 'dv-input dv-input-sm dv-mono');
  tokenEndpointInput.type = 'text';
  tokenEndpointInput.value = opts.state.oauthTestResult?.tokenEndpoint ?? '';
  tokenEndpointInput.placeholder = 'Auto-discovered from Step 3, or enter token endpoint URL';

  const scopeInput = el('input', 'dv-input dv-input-sm dv-mono');
  scopeInput.type = 'text';
  scopeInput.placeholder = 'Optional OAuth scope (e.g. dotvault.read)';

  const runBtn = el('button', 'dv-btn dv-btn-secondary dv-btn-sm', 'Test Credentials & JWT Claims');
  runBtn.type = 'button';

  const feedback = el('div', 'dv-mt');
  if (opts.initialResult) {
    renderDiagnostics(feedback, opts.initialResult.diagnostics);
  }

  runBtn.addEventListener('click', async () => {
    clear(feedback);
    const clientId = opts.getClientId().trim();
    const allowedIps = opts.getAllowedIps().trim();
    const clientSecret = secretInput.value;

    if (!clientId || !allowedIps || !clientSecret) {
      renderDiagnostics(feedback, [
        {
          severity: 'error',
          code: 'MissingTestInputs',
          title: 'Enter Client ID, Allowed IPs, and temporary Client Secret',
          detail: 'All three values are needed to request a token and verify JWT claims.',
          remediation: 'Fill in the fields above (Client Secret is used only for this test and never saved).',
        },
      ]);
      return;
    }

    runBtn.classList.add('is-loading');
    runBtn.disabled = true;
    try {
      const res = await opts.api.testClientCredentials({
        oauth: toOAuthPayload(opts.state),
        clientId,
        clientSecret,
        allowedIpRanges: allowedIps,
        targetRole: opts.targetRole,
        tokenEndpoint: tokenEndpointInput.value.trim() || null,
        scope: scopeInput.value.trim() || null,
      });
      secretInput.value = '';
      opts.onResult(res);
      updateBadge(res);
      renderDiagnostics(feedback, res.diagnostics);
    } catch (err) {
      const detail = err instanceof OnboardingApiError ? err.payload.detail : 'Credential test failed.';
      renderDiagnostics(feedback, [
        {
          severity: 'error',
          code: 'CredentialTestFailed',
          title: 'Credential test request rejected',
          detail,
          remediation: 'Verify Step 3 OAuth settings and ensure your setup token is still valid.',
        },
      ]);
    } finally {
      runBtn.classList.remove('is-loading');
      runBtn.disabled = false;
    }
  });

  const grid = el('div', 'dv-field-grid');
  grid.append(
    createField('Token Endpoint (optional override)', tokenEndpointInput),
    createField('Scope (optional)', scopeInput)
  );

  body.append(
    createField(
      'Temporary Client Secret',
      createSecretInputGroup(secretInput, true),
      'Used only for this live test; immediately cleared and never written to disk or DB.'
    ),
    grid,
    runBtn,
    feedback
  );
  return details;
}

export function setButtonContent(btn: HTMLButtonElement, icon: IconName, text: string): void {
  clear(btn);
  btn.append(createIcon(icon, 'dv-icon dv-icon-sm'), document.createTextNode(text));
}

function findLabelTarget(control: HTMLElement): HTMLElement | null {
  if (control instanceof HTMLInputElement || control instanceof HTMLSelectElement || control instanceof HTMLTextAreaElement) {
    return control;
  }
  return control.querySelector<HTMLElement>('input, select, textarea');
}

function noticeIcon(tone: 'is-info' | 'is-success' | 'is-warning' | 'is-danger'): IconName {
  switch (tone) {
    case 'is-success':
      return 'check-circle';
    case 'is-warning':
      return 'warning';
    case 'is-danger':
      return 'error';
    default:
      return 'info';
  }
}

function severityIconName(severity: DiagnosticSeverity): IconName {
  switch (severity) {
    case 'success':
      return 'check-circle';
    case 'info':
      return 'info';
    case 'warning':
      return 'warning';
    case 'error':
      return 'error';
  }
}

function fallbackCopyText(text: string): boolean {
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.className = 'dv-sr-only';
  ta.setAttribute('aria-hidden', 'true');
  document.body.appendChild(ta);
  ta.focus();
  ta.select();
  let ok = false;
  try {
    ok = document.execCommand('copy');
  } catch {
    ok = false;
  } finally {
    document.body.removeChild(ta);
  }
  return ok;
}
