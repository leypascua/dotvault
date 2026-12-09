import { OnboardingApiClient, OnboardingApiError } from './api';
import { toOAuthPayload, type WizardState } from './state';
import type {
  DiagnosticSeverity,
  OnboardingDiagnostic,
  OnboardingExecutionStep,
  TestClientCredentialsResponse,
} from './types';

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

export function createNotice(
  tone: 'is-info' | 'is-success' | 'is-warning' | 'is-danger',
  message: string
): HTMLDivElement {
  return el('div', `notification ${tone} is-light`, message);
}

export function createField(
  labelText: string,
  control: HTMLElement,
  helpText?: string
): HTMLDivElement {
  const field = el('div', 'field');
  const label = el('label', 'label', labelText);
  const ctrlWrap = el('div', 'control');
  ctrlWrap.appendChild(control);
  field.append(label, ctrlWrap);
  if (helpText) {
    field.appendChild(el('p', 'help', helpText));
  }
  return field;
}

export function createCopyBox(value: string): HTMLDivElement {
  const wrap = el('div', 'field has-addons dv-copy-box');
  const inputCtrl = el('div', 'control is-expanded');
  const input = el('input', 'input is-small dv-mono');
  input.type = 'text';
  input.readOnly = true;
  input.value = value;
  inputCtrl.appendChild(input);

  const btnCtrl = el('div', 'control');
  const btn = el('button', 'button is-small is-light', 'Copy');
  btn.type = 'button';
  btn.addEventListener('click', () => {
    void navigator.clipboard?.writeText(value);
    btn.textContent = 'Copied';
    setTimeout(() => {
      btn.textContent = 'Copy';
    }, 1500);
  });
  btnCtrl.appendChild(btn);

  wrap.append(inputCtrl, btnCtrl);
  return wrap;
}

export function createCopySnippetBox(title: string, content: string): HTMLDivElement {
  const wrap = el('div', 'mt-4');
  const header = el('div', 'dv-client-card-head');
  header.appendChild(el('span', 'has-text-weight-semibold is-size-6', title));

  const copyBtn = el('button', 'button is-small is-info is-light', 'Copy Snippet');
  copyBtn.type = 'button';
  copyBtn.addEventListener('click', () => {
    void navigator.clipboard?.writeText(content);
    copyBtn.textContent = 'Copied';
    setTimeout(() => {
      copyBtn.textContent = 'Copy Snippet';
    }, 1500);
  });
  header.appendChild(copyBtn);

  const pre = el('pre', 'dv-snippet-pre dv-mono', content);
  wrap.append(header, pre);
  return wrap;
}

export function renderDiagnostics(
  container: HTMLElement,
  diagnostics: OnboardingDiagnostic[]
): void {
  clear(container);
  if (diagnostics.length === 0) return;

  const list = el('div', 'dv-diag-list');
  for (const d of diagnostics) {
    const item = el('div', `dv-diag-item is-${d.severity}`);
    const icon = severityIcon(d.severity);
    item.appendChild(el('div', 'dv-diag-title', `${icon} ${d.title}`));
    item.appendChild(el('div', undefined, d.detail));

    if (d.remediation) {
      const fix = el('div', 'dv-diag-fix');
      const strong = el('strong', undefined, 'How to fix: ');
      fix.append(strong, document.createTextNode(d.remediation));
      item.appendChild(fix);
    }
    list.appendChild(item);
  }
  container.appendChild(list);
}

export function renderExecutionSteps(
  container: HTMLElement,
  steps: OnboardingExecutionStep[]
): void {
  clear(container);
  const list = el('div', 'dv-exec-list');
  for (const step of steps) {
    const item = el('div', `dv-exec-item is-${step.status}`);
    const badge = el('span', 'dv-exec-badge', execIcon(step.status));
    const body = el('div');
    body.appendChild(el('div', 'has-text-weight-semibold', step.title));
    if (step.detail) {
      body.appendChild(el('div', 'is-size-7 has-text-grey-dark', step.detail));
    }
    item.append(badge, body);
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
  const details = el('details', 'dv-advanced');
  const summary = el('summary', 'is-size-7');
  const updateSummary = (res: TestClientCredentialsResponse | null): void => {
    const suffix = res
      ? res.overallPassed
        ? ' — ✓ Verified'
        : ' — ✕ Issues detected'
      : ' — optional, secret is never saved';
    summary.textContent = `Test Client Credentials & Token Validation${suffix}`;
  };
  updateSummary(opts.initialResult);
  details.appendChild(summary);

  const body = el('div', 'mt-3');
  const secretInput = el('input', 'input is-small dv-mono');
  secretInput.type = 'password';
  secretInput.autocomplete = 'off';
  secretInput.placeholder = 'Temporary OAuth client secret (never stored)';

  const tokenEndpointInput = el('input', 'input is-small dv-mono');
  tokenEndpointInput.type = 'text';
  tokenEndpointInput.value = opts.state.oauthTestResult?.tokenEndpoint ?? '';
  tokenEndpointInput.placeholder = 'Auto-discovered from Step 3, or enter token endpoint URL';

  const scopeInput = el('input', 'input is-small dv-mono');
  scopeInput.type = 'text';
  scopeInput.placeholder = 'Optional OAuth scope (e.g. dotvault.read)';

  const runBtn = el('button', 'button is-small is-info is-light', 'Test Credentials & JWT Claims');
  runBtn.type = 'button';

  const feedback = el('div', 'mt-3');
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
      updateSummary(res);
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

  body.append(
    createField('Temporary Client Secret', secretInput, 'Used only for this live test; immediately cleared and never written to disk or DB.'),
    createField('Token Endpoint (optional override)', tokenEndpointInput),
    createField('Scope (optional)', scopeInput),
    runBtn,
    feedback
  );
  details.appendChild(body);
  return details;
}

function severityIcon(severity: DiagnosticSeverity): string {
  switch (severity) {
    case 'success':
      return '✓';
    case 'info':
      return 'ℹ';
    case 'warning':
      return '⚠';
    case 'error':
      return '✕';
  }
}

function execIcon(status: OnboardingExecutionStep['status']): string {
  switch (status) {
    case 'pending':
      return '○';
    case 'running':
      return '…';
    default:
      return severityIcon(status);
  }
}
