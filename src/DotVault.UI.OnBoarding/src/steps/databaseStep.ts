import { OnboardingApiClient, OnboardingApiError } from '../api';
import { clear, createCopyBox, createField, createNotice, el } from '../dom';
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
      'Configure SQLite or SQL Server. DotVault never auto-migrates databases—ensure EF Core migrations are applied before proceeding.'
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
  const testBtn = el('button', 'button is-info is-light', 'Test Connection & Verify Migrations');
  testBtn.type = 'button';

  const backBtn = el('button', 'button is-light', 'Back');
  backBtn.type = 'button';
  backBtn.addEventListener('click', onBack);

  const nextBtn = el('button', 'button is-primary', 'Next: OAuth Server');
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
      resultArea.appendChild(createNotice('is-danger', msg));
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
  clear(container);
  if (res.canConnect && res.schemaReady) {
    const existingNote =
      res.existingAdminClientCount > 0
        ? ` (${res.existingAdminClientCount} existing admin client(s) found.)`
        : '';
    container.appendChild(
      createNotice(
        'is-success',
        `Database reachable and schema up-to-date (${res.appliedMigrationsCount} migration(s) applied).${existingNote}`
      )
    );
    return;
  }

  if (res.willCreateOnInitialize) {
    container.appendChild(
      createNotice(
        'is-info',
        `SQLite database file does not exist yet at this path. It will be created and initialized with all ${res.pendingMigrations.length} schema migration(s) when you click Initialize DotVault in Step 5.`
      )
    );
    return;
  }

  const box = el('div', 'notification is-warning is-light');
  const headline = `Connected, but ${res.pendingMigrations.length} EF Core migration(s) are pending.`;
  box.appendChild(el('p', 'has-text-weight-semibold mb-2', headline));

  if (res.pendingMigrations.length > 0) {
    const list = el('ul', 'mb-3');
    for (const mig of res.pendingMigrations) {
      list.appendChild(el('li', 'is-size-7 dv-mono', `• ${mig}`));
    }
    box.appendChild(list);
  }

  if (res.migrationCommandHint) {
    box.appendChild(el('p', 'is-size-7 mb-1', 'Run migrations via CLI, then click Test again:'));
    box.appendChild(createCopyBox(res.migrationCommandHint));
  }
  container.appendChild(box);
}
