import { OnboardingApiClient, OnboardingApiError } from '../api';
import {
  clear,
  createCopyBox,
  createField,
  createNotice,
  createStepHeader,
  el,
  renderDiagnostics,
  setVisible,
} from '../dom';
import { createIcon } from '../icons';
import type { WizardState } from '../state';
import type { TestDatabaseResponse } from '../types';

export function renderDatabaseStep(
  root: HTMLElement,
  state: WizardState,
  api: OnboardingApiClient,
  onBack: () => void,
  onNext: () => void
): void {
  const allowedProviders =
    state.status.allowedDatabaseProviders?.length > 0
      ? state.status.allowedDatabaseProviders
      : ['Sqlite'];
  if (!allowedProviders.includes(state.dbProvider)) {
    state.dbProvider = allowedProviders[0];
  }
  const isLocked = state.status.databaseProviderLocked || allowedProviders.length <= 1;
  const isPrepared = state.status.preparation?.isPrepared === true;

  root.append(
    createStepHeader(
      '2. Database Configuration',
      isPrepared
        ? `Database provider is locked to ${formatProviderName(state.dbProvider)} from CLI installation preparation. Provide the least-privilege runtime connection string below.`
        : 'A brand-new SQLite database file is created and migrated automatically on initialization. SQL Server requires CLI preparation first.'
    ),
    createNotice(
      isPrepared ? 'is-success' : 'is-info',
      isPrepared
        ? `${formatProviderName(state.dbProvider)} schema was prepared via 'DotVault.Server install'. Enter the least-privilege runtime (DML-only) connection string and test connectivity.`
        : "Only SQLite is available for direct onboarding. For SQL Server, run 'DotVault.Server prepare' and 'DotVault.Server install' with a DDL-privileged account, then reload this page.",
      isPrepared ? 'CLI Preparation Detected' : 'SQLite Direct Onboarding'
    )
  );

  const providerControl = buildProviderControl(allowedProviders, state.dbProvider, isLocked, isPrepared, state.status.preparation?.preparedAtUtc ?? null);
  const providerSelect = providerControl.select;

  const defaultSqliteConn = state.status.defaults.defaultSqliteConnectionString;
  const sqlServerPlaceholder =
    'Server=localhost;Database=DotVault;Trusted_Connection=True;TrustServerCertificate=True;';

  const connInput = el('input', 'dv-input dv-mono');
  connInput.type = 'text';
  connInput.required = true;
  connInput.value = state.dbConnectionString;
  connInput.placeholder = state.dbProvider === 'Sqlite' ? defaultSqliteConn : sqlServerPlaceholder;

  const resultArea = el('div', 'dv-mt');
  const testBtn = el('button', 'dv-btn dv-btn-secondary', 'Test Connection & Verify Schema');
  testBtn.type = 'button';

  const backBtn = el('button', 'dv-btn dv-btn-ghost');
  backBtn.type = 'button';
  backBtn.append(createIcon('arrow-left', 'dv-icon dv-icon-sm'), document.createTextNode('Back'));
  backBtn.addEventListener('click', onBack);

  const nextHint = el('span', 'dv-action-hint', 'Test connection to continue');
  setVisible(nextHint, !state.dbVerified);

  const nextBtn = el('button', 'dv-btn dv-btn-primary');
  nextBtn.type = 'button';
  nextBtn.append(document.createTextNode('Next: Authentication'), createIcon('arrow-right', 'dv-icon dv-icon-sm'));
  nextBtn.disabled = !state.dbVerified;
  nextBtn.addEventListener('click', onNext);

  const syncVerifiedUi = (): void => {
    nextBtn.disabled = !state.dbVerified;
    setVisible(nextHint, !state.dbVerified);
  };

  const invalidate = (): void => {
    state.dbVerified = false;
    state.dbTestResult = null;
    syncVerifiedUi();
  };

  providerSelect?.addEventListener('change', () => {
    state.dbProvider = providerSelect.value;
    if (state.dbProvider === 'Sqlite') {
      connInput.placeholder = defaultSqliteConn;
      if (!connInput.value.trim()) {
        connInput.value = defaultSqliteConn;
        state.dbConnectionString = defaultSqliteConn;
      }
    } else {
      connInput.placeholder = sqlServerPlaceholder;
      if (connInput.value.trim() === defaultSqliteConn) {
        connInput.value = '';
        state.dbConnectionString = '';
      }
    }
    invalidate();
  });

  connInput.addEventListener('input', () => {
    state.dbConnectionString = connInput.value;
    invalidate();
  });

  connInput.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter') {
      ev.preventDefault();
      testBtn.click();
    }
  });

  if (state.dbTestResult) {
    renderDbProbeResult(resultArea, state.dbTestResult);
  }

  testBtn.addEventListener('click', async () => {
    clear(resultArea);
    if (providerSelect) state.dbProvider = providerSelect.value;
    state.dbConnectionString = connInput.value.trim();
    testBtn.classList.add('is-loading');
    testBtn.disabled = true;

    try {
      const res = await api.testDatabase({
        provider: state.dbProvider,
        connectionString: state.dbConnectionString,
      });
      state.dbTestResult = res;
      state.dbVerified = (res.canConnect && res.schemaReady) || res.willCreateOnInitialize;
      syncVerifiedUi();
      renderDbProbeResult(resultArea, res);
    } catch (err) {
      state.dbVerified = false;
      syncVerifiedUi();
      const msg = err instanceof OnboardingApiError ? err.payload.detail : 'Database connection check failed.';
      renderDiagnostics(resultArea, [
        {
          severity: 'error',
          code: 'DatabaseInputInvalid',
          title: 'Invalid database configuration',
          detail: msg,
          remediation: 'Check the provider selection and connection string syntax, then click Test again.',
        },
      ]);
    } finally {
      testBtn.classList.remove('is-loading');
      testBtn.disabled = false;
    }
  });

  const rightActions = el('div', 'dv-actions-right');
  rightActions.append(nextHint, nextBtn);

  const actions = el('div', 'dv-actions');
  actions.append(backBtn, rightActions);

  root.append(
    createField('Database Provider', providerControl.element),
    createField(
      'Connection String',
      connInput,
      'Stored securely in .env with narrow OS file permissions. Press Enter or click below to verify.'
    ),
    testBtn,
    resultArea,
    actions
  );
}

function buildProviderControl(
  allowedProviders: string[],
  currentProvider: string,
  isLocked: boolean,
  isPrepared: boolean,
  preparedAtUtc: string | null
): { element: HTMLElement; select: HTMLSelectElement | null } {
  if (isLocked) {
    const box = el('div', 'dv-locked-box');
    const main = el('div', 'dv-locked-box-main');
    main.append(createIcon('database'), el('span', undefined, formatProviderName(currentProvider)));

    const badge = el('span', isPrepared ? 'dv-badge dv-badge-success' : 'dv-badge dv-badge-neutral');
    badge.append(
      createIcon('lock', 'dv-icon dv-icon-sm'),
      document.createTextNode(isPrepared ? 'Locked by CLI install' : 'Direct onboarding')
    );

    const right = el('div', 'dv-header-controls');
    if (isPrepared && preparedAtUtc) {
      right.appendChild(el('span', 'dv-locked-box-meta', `Prepared ${preparedAtUtc}`));
    }
    right.appendChild(badge);
    box.append(main, right);
    return { element: box, select: null };
  }

  const select = el('select', 'dv-select');
  for (const p of allowedProviders) {
    const opt = el('option', undefined, formatProviderName(p));
    opt.value = p;
    opt.selected = currentProvider === p;
    select.appendChild(opt);
  }
  return { element: select, select };
}

function formatProviderName(provider: string): string {
  if (provider.toLowerCase() === 'sqlite') return 'SQLite';
  if (provider.toLowerCase() === 'sqlserver') return 'SQL Server';
  return provider;
}

function renderDbProbeResult(container: HTMLElement, res: TestDatabaseResponse): void {
  renderDiagnostics(container, res.diagnostics ?? []);

  if (!res.willCreateOnInitialize && res.pendingMigrations.length > 0) {
    const box = el('div', 'dv-notice is-warning dv-mt');
    box.setAttribute('role', 'alert');
    box.appendChild(createIcon('warning'));

    const body = el('div', 'dv-notice-body');
    body.appendChild(el('div', 'dv-notice-title', 'Pending EF Core Migrations'));
    const list = el('ul', 'dv-mb');
    for (const mig of res.pendingMigrations) {
      list.appendChild(el('li', 'dv-mono', mig));
    }
    body.appendChild(list);

    if (res.migrationCommandHint) {
      body.appendChild(el('p', 'dv-mb', 'Apply migrations via CLI, then click Test again:'));
      body.appendChild(createCopyBox(res.migrationCommandHint));
    }
    box.appendChild(body);
    container.appendChild(box);
  }
}
