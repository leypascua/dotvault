import { OnboardingApiClient, OnboardingApiError } from '../api';
import { clear, createCopyBox, createField, el, renderDiagnostics } from '../dom';
import type { WizardState } from '../state';
import type { TestDatabaseResponse } from '../types';

export function renderDatabaseStep(
  root: HTMLElement,
  state: WizardState,
  api: OnboardingApiClient,
  onBack: () => void,
  onNext: () => void
): void {
  root.append(
    el('h2', 'title is-4', '2. Database Configuration'),
    el(
      'p',
      'mb-4',
      'Configure SQLite or SQL Server. A brand-new SQLite file is created and migrated automatically on initialization; existing databases and SQL Server require pre-applied EF Core migrations.'
    )
  );

  const selectWrap = el('div', 'select is-fullwidth');
  const providerSelect = el('select');
  for (const p of ['Sqlite', 'SqlServer']) {
    const opt = el('option', undefined, p);
    opt.value = p;
    opt.selected = state.dbProvider === p;
    providerSelect.appendChild(opt);
  }
  selectWrap.appendChild(providerSelect);

  const defaultSqliteConn = state.status.defaults.defaultSqliteConnectionString;
  const sqlServerPlaceholder =
    'Server=localhost;Database=DotVault;Trusted_Connection=True;TrustServerCertificate=True;';

  const connInput = el('input', 'input dv-mono');
  connInput.type = 'text';
  connInput.required = true;
  connInput.value = state.dbConnectionString;
  connInput.placeholder = state.dbProvider === 'Sqlite' ? defaultSqliteConn : sqlServerPlaceholder;

  const resultArea = el('div', 'mt-4');
  const testBtn = el('button', 'button is-info is-light', 'Test Connection & Verify Schema');
  testBtn.type = 'button';

  const backBtn = el('button', 'button is-light', 'Back');
  backBtn.type = 'button';
  backBtn.addEventListener('click', onBack);

  const nextBtn = el('button', 'button is-primary', 'Next: OAuth / OIDC');
  nextBtn.type = 'button';
  nextBtn.disabled = !state.dbVerified;
  nextBtn.addEventListener('click', onNext);

  const invalidate = (): void => {
    state.dbVerified = false;
    state.dbTestResult = null;
    nextBtn.disabled = true;
  };

  providerSelect.addEventListener('change', () => {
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

  if (state.dbTestResult) {
    renderDbProbeResult(resultArea, state.dbTestResult);
  }

  testBtn.addEventListener('click', async () => {
    clear(resultArea);
    state.dbProvider = providerSelect.value;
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
      nextBtn.disabled = !state.dbVerified;
      renderDbProbeResult(resultArea, res);
    } catch (err) {
      state.dbVerified = false;
      nextBtn.disabled = true;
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

  const actions = el('div', 'dv-actions');
  actions.append(backBtn, nextBtn);

  root.append(
    createField('Database Provider', selectWrap),
    createField('Connection String', connInput, 'Stored securely in .env with narrow OS file permissions.'),
    testBtn,
    resultArea,
    actions
  );
}

function renderDbProbeResult(container: HTMLElement, res: TestDatabaseResponse): void {
  renderDiagnostics(container, res.diagnostics ?? []);

  if (!res.willCreateOnInitialize && res.pendingMigrations.length > 0) {
    const box = el('div', 'notification is-warning is-light mt-3');
    box.appendChild(el('p', 'has-text-weight-semibold is-size-7 mb-2', 'Pending EF Core Migrations:'));
    const list = el('ul', 'mb-3');
    for (const mig of res.pendingMigrations) {
      list.appendChild(el('li', 'is-size-7 dv-mono', `• ${mig}`));
    }
    box.appendChild(list);

    if (res.migrationCommandHint) {
      box.appendChild(el('p', 'is-size-7 mb-1', 'Apply migrations via CLI, then click Test again:'));
      box.appendChild(createCopyBox(res.migrationCommandHint));
    }
    container.appendChild(box);
  }
}
