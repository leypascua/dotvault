import { OnboardingApiClient, OnboardingApiError, resolveAppBasePath } from '../api';
import {
  clear,
  createCopySnippetBox,
  createNotice,
  createStepHeader,
  el,
  renderDiagnostics,
  renderExecutionSteps,
  setVisible,
} from '../dom';
import { createIcon, type IconName } from '../icons';
import {
  buildQuickStartSnippet,
  maskConnectionString,
  toCompleteRequest,
  type WizardState,
} from '../state';
import type { CompleteOnboardingResponse, OnboardingDiagnostic, OnboardingExecutionStep } from '../types';

export function renderReviewStep(
  root: HTMLElement,
  state: WizardState,
  api: OnboardingApiClient,
  onBack: () => void,
  onGoToStep: (step: number) => void,
  onCompleted: () => void
): void {
  root.appendChild(
    createStepHeader(
      '6. Review & Initialize',
      'Review pre-flight readiness checks and configuration before initializing DotVault.'
    )
  );

  root.appendChild(buildPreflightChecklist(state, onGoToStep));
  root.appendChild(buildSummarySections(state, onGoToStep));

  const progressArea = el('div', 'dv-mt-lg');
  const feedback = el('div', 'dv-mt');

  const backBtn = el('button', 'dv-btn dv-btn-ghost');
  backBtn.type = 'button';
  backBtn.append(createIcon('arrow-left', 'dv-icon dv-icon-sm'), document.createTextNode('Back'));
  backBtn.addEventListener('click', onBack);

  const initBtn = el('button', 'dv-btn dv-btn-success');
  initBtn.type = 'button';
  initBtn.append(createIcon('shield', 'dv-icon dv-icon-sm'), document.createTextNode('Initialize DotVault'));

  const actions = el('div', 'dv-actions');
  actions.append(backBtn, initBtn);
  root.append(progressArea, feedback, actions);

  initBtn.addEventListener('click', async () => {
    clear(feedback);
    initBtn.classList.add('is-loading');
    initBtn.disabled = true;
    backBtn.disabled = true;

    const liveSteps: OnboardingExecutionStep[] = [
      {
        key: 'validate',
        title: 'Validate configuration & inputs',
        status: 'running',
        detail: 'Checking database, authentication, admin client, and context inputs...',
      },
      { key: 'prepare-db', title: 'Prepare database & schema', status: 'pending', detail: 'Pending...' },
      { key: 'seed-db', title: 'Seed administrator, context & clients', status: 'pending', detail: 'Pending...' },
      { key: 'write-env', title: 'Write restricted .env & lock onboarding', status: 'pending', detail: 'Pending...' },
      { key: 'restart', title: 'Restart DotVault.Server in Normal Mode', status: 'pending', detail: 'Pending...' },
    ];
    renderExecutionSteps(progressArea, liveSteps);

    try {
      const response = await api.complete(toCompleteRequest(state));
      api.clearSetupToken();
      onCompleted();
      renderRestartProgress(root, state, response, api);
    } catch (err) {
      const payload = err instanceof OnboardingApiError ? err.payload : null;
      const detail = payload?.detail || 'Initialization failed.';
      markFailedStep(liveSteps, payload?.errorCode, detail);
      renderExecutionSteps(progressArea, liveSteps);
      renderDiagnostics(feedback, [
        {
          severity: 'error',
          code: payload?.errorCode || 'InitializationFailed',
          title: 'Initialization did not complete',
          detail,
          remediation: remediationForCompletionError(payload?.errorCode),
        },
      ]);
      initBtn.classList.remove('is-loading');
      initBtn.disabled = false;
      backBtn.disabled = false;
    }
  });
}

function buildPreflightChecklist(state: WizardState, onGoToStep: (step: number) => void): HTMLElement {
  const wrap = el('div', 'dv-mb');
  wrap.appendChild(el('h3', 'dv-section-heading', 'Pre-Flight Readiness'));
  const list = el('div', 'dv-diag-list');

  const items: Array<{ tone: 'is-success' | 'is-warning' | 'is-info'; text: string; step?: number }> = [];

  if (state.dbTestResult?.schemaReady) {
    items.push({
      tone: 'is-success',
      text: `Database connected & schema ready (${state.dbTestResult.appliedMigrationsCount} migrations).`,
    });
  } else if (state.dbTestResult?.willCreateOnInitialize) {
    items.push({
      tone: 'is-info',
      text: `New SQLite file will be created and migrated (${state.dbTestResult.pendingMigrations.length} migrations).`,
    });
  } else {
    items.push({ tone: 'is-warning', text: 'Database has not been verified yet.', step: 1 });
  }

  if (state.authMode === 'Bearer') {
    items.push({
      tone: 'is-success',
      text: `Built-in Bearer authentication selected (default TTL ${state.bearerDefaultTokenLifetimeDays}d, max ${state.bearerMaxTokenLifetimeDays}d, grace ${state.bearerRotationGraceMinutes}m).`,
    });
  } else if (state.oauthTestResult?.reachable && state.oauthTestResult.jwksReachable) {
    items.push({
      tone: 'is-success',
      text: `OIDC discovery & JWKS verified (${state.oauthTestResult.signingKeyCount} signing key(s)).`,
    });
  } else {
    items.push({
      tone: 'is-warning',
      text: 'OIDC discovery / JWKS has not been verified yet — recommended to test before initializing.',
      step: 2,
    });
  }

  if (state.authMode === 'Bearer') {
    items.push({
      tone: 'is-info',
      text: `Admin client "${state.adminClientId}" will receive a one-time bearer token upon initialization.`,
      step: 3,
    });
  } else if (state.adminCredTestResult?.overallPassed) {
    items.push({
      tone: 'is-success',
      text: `Admin client "${state.adminClientId}" live credentials & JWT claims verified.`,
    });
  } else if (state.adminCredTestResult) {
    items.push({
      tone: 'is-warning',
      text: `Admin client "${state.adminClientId}" credential test reported issues — review Step 4 diagnostics.`,
      step: 3,
    });
  } else {
    items.push({
      tone: 'is-info',
      text: `Admin client "${state.adminClientId}" configured (live credential test skipped).`,
      step: 3,
    });
  }

  if (state.includeInitialContext && state.initialContextName.trim()) {
    const activeClients = state.initialContextClients.filter((c) => c.clientId.trim().length > 0);
    items.push({
      tone: 'is-success',
      text: `Initial context "${state.initialContextName.trim()}" queued with ${activeClients.length} runtime client(s).`,
    });
  } else {
    items.push({
      tone: 'is-info',
      text: 'Initial context skipped (you can create contexts later via /api/v1/contexts or CLI).',
      step: 4,
    });
  }

  if (state.authMode === 'OAuth' && !state.oauthRequireHttpsMetadata) {
    items.push({
      tone: 'is-warning',
      text: 'RequireHttpsMetadata is disabled — only recommended for local/testing environments.',
      step: 2,
    });
  }

  if (state.forwardedHeadersEnabled && !state.knownProxiesText.trim() && !state.knownNetworksText.trim()) {
    items.push({
      tone: 'is-warning',
      text: 'Forwarded Headers enabled with no Known Proxies or Known Networks configured.',
      step: 2,
    });
  }

  for (const item of items) {
    const row = el('div', `dv-preflight-row ${item.tone}`);
    const main = el('div', 'dv-preflight-main');
    main.append(createIcon(preflightIcon(item.tone)), el('span', undefined, item.text));
    row.appendChild(main);

    if (item.step !== undefined) {
      const targetStep = item.step;
      const editBtn = el('button', 'dv-btn dv-btn-ghost dv-btn-sm', 'Edit');
      editBtn.type = 'button';
      editBtn.addEventListener('click', () => onGoToStep(targetStep));
      row.appendChild(editBtn);
    }
    list.appendChild(row);
  }

  wrap.appendChild(list);
  return wrap;
}

function buildSummarySections(state: WizardState, onGoToStep: (step: number) => void): HTMLElement {
  const wrap = el('div', 'dv-mt-lg');
  wrap.appendChild(el('h3', 'dv-section-heading', 'Configuration Summary'));

  const dbProviderDisplay = state.dbTestResult?.willCreateOnInitialize
    ? `${state.dbProvider} (new database will be created & migrated on initialization)`
    : state.dbProvider;

  wrap.appendChild(
    buildSummaryCard('Environment & Database', 1, onGoToStep, [
      ['Environment', state.status.environmentName],
      ['Config Directory', state.status.configurationDirectory],
      ['Database Provider', dbProviderDisplay],
      ['Connection String', maskConnectionString(state.dbConnectionString)],
    ])
  );

  const authRows: Array<[string, string]> = [['Auth Mode', state.authMode]];
  if (state.authRequestHeader.trim()) {
    authRows.push(['Custom Auth Header', state.authRequestHeader.trim()]);
  }
  if (state.authMode === 'Bearer') {
    authRows.push(
      ['Bearer TTL (Default / Max)', `${state.bearerDefaultTokenLifetimeDays}d / ${state.bearerMaxTokenLifetimeDays}d`],
      ['Rotation Grace / Self-Rotate', `${state.bearerRotationGraceMinutes}m / ${state.bearerAllowSelfRotation ? 'Enabled' : 'Disabled'}`]
    );
  } else {
    authRows.push(
      ['OIDC Metadata', state.oauthMetadataAddress],
      ['OIDC Issuer', state.oauthIssuer],
      ['Audience / Admin Role', `${state.oauthAudience} / ${state.oauthAdminRole}`],
      ['Client ID Claim', state.oauthClientIdClaim || '(default: azp, then client_id)']
    );
  }
  wrap.appendChild(buildSummaryCard('Authentication', 2, onGoToStep, authRows));

  const activeClients = state.initialContextClients.filter((c) => c.clientId.trim().length > 0);
  const contextDisplay =
    state.includeInitialContext && state.initialContextName.trim()
      ? `${state.initialContextName.trim()} (${activeClients.length} client${activeClients.length === 1 ? '' : 's'})`
      : 'Skipped (create later via /api/v1/contexts)';

  const accessRows: Array<[string, string]> = [
    ['First Admin Client ID', state.adminClientId],
    ['Admin Allowed IPs', state.adminAllowedIpRanges],
    ['First Context', contextDisplay],
  ];
  if (state.includeInitialContext && state.initialContextName.trim() && activeClients.length > 0) {
    accessRows.push([
      'Context Clients',
      activeClients.map((c) => `${c.clientId.trim()} (${c.allowedIpRanges.trim()})`).join('; '),
    ]);
  }
  wrap.appendChild(buildSummaryCard('Administrator & Initial Context', 3, onGoToStep, accessRows));

  const advRows: Array<[string, string]> = [
    ['Cache TTL / KEK Days', `${state.cacheSecretTtlMinutes}m / ${state.kmsKekLifetimeDays}d`],
  ];
  if (state.kmsPath.trim()) advRows.push(['KMS Storage Path', state.kmsPath.trim()]);
  if (state.pathBase.trim()) advRows.push(['Sub-Path Base', state.pathBase.trim()]);
  if (state.forwardedHeadersEnabled) {
    advRows.push([
      'Forwarded Headers',
      `Enabled (Proxies: ${state.knownProxiesText.trim() || 'none'}; Networks: ${state.knownNetworksText.trim() || 'none'})`,
    ]);
  }
  wrap.appendChild(buildSummaryCard('Server Runtime Settings', 2, onGoToStep, advRows));

  return wrap;
}

function buildSummaryCard(
  title: string,
  editStep: number,
  onGoToStep: (step: number) => void,
  rows: Array<[string, string]>
): HTMLDivElement {
  const section = el('div', 'dv-summary-section');
  const head = el('div', 'dv-summary-section-head');
  const editBtn = el('button', 'dv-btn dv-btn-ghost dv-btn-sm', 'Edit');
  editBtn.type = 'button';
  editBtn.addEventListener('click', () => onGoToStep(editStep));
  head.append(el('span', undefined, title), editBtn);

  const grid = el('div', 'dv-summary-grid');
  for (const [key, val] of rows) {
    grid.append(el('div', 'dv-summary-key', key), el('div', 'dv-summary-val dv-mono', val));
  }

  section.append(head, grid);
  return section;
}

function renderRestartProgress(
  root: HTMLElement,
  state: WizardState,
  res: CompleteOnboardingResponse,
  api: OnboardingApiClient
): void {
  clear(root);

  const contextNote = res.initialContextName
    ? ` Initial context "${res.initialContextName}" and ${res.initialContextClientCount} runtime client(s) were registered.`
    : '';

  root.append(
    createStepHeader(
      'Initialization Succeeded',
      'DotVault has written its restricted environment configuration and locked the onboarding wizard.'
    ),
    createNotice(
      'is-success',
      `Configuration written with restricted permissions to ${res.envFilePath} and admin client "${res.adminClientId}" registered.${contextNote}`,
      'Server Configured'
    )
  );

  const steps: OnboardingExecutionStep[] = [
    ...(res.executedSteps ?? [
      { key: 'complete', title: 'Initialize database & write configuration', status: 'success', detail: 'Completed.' },
    ]),
    {
      key: 'restart',
      title: 'Restart DotVault.Server in Normal Mode',
      status: 'running',
      detail: 'Polling /health until Normal Mode reports Healthy...',
    },
  ];

  const stepsBox = el('div', 'dv-mb');
  renderExecutionSteps(stepsBox, steps);
  root.appendChild(stepsBox);

  const retryBtn = el('button', 'dv-btn dv-btn-secondary dv-btn-sm dv-hidden');
  retryBtn.type = 'button';
  retryBtn.append(createIcon('refresh', 'dv-icon dv-icon-sm'), document.createTextNode('Check Health Now'));
  root.appendChild(retryBtn);

  const endpointBase = `${window.location.origin}${resolveAppBasePath()}`;
  if (res.adminBearerToken) {
    root.appendChild(buildBearerCredentialsCallout(res, endpointBase));
  }

  const snippet = buildQuickStartSnippet(state, endpointBase);
  if (snippet) {
    root.appendChild(createCopySnippetBox('Quick Start: DotVault.Client Environment Variables', snippet));
  }

  const startPolling = (): void => {
    setVisible(retryBtn, false);
    const restartStep = steps[steps.length - 1];
    restartStep.status = 'running';
    restartStep.detail = 'Polling /health until Normal Mode reports Healthy...';
    renderExecutionSteps(stepsBox, steps);

    const startedAt = Date.now();
    const poll = async (): Promise<void> => {
      const elapsedSec = Math.max(1, Math.round((Date.now() - startedAt) / 1000));
      const health = await api.checkHealth();

      if (health === 'Healthy') {
        restartStep.status = 'success';
        restartStep.detail =
          'DotVault.Server is running in Normal Mode (/health = Healthy). This onboarding wizard is now permanently disabled (404).';
        renderExecutionSteps(stepsBox, steps);
        setVisible(retryBtn, false);
        return;
      }

      if (Date.now() - startedAt > 30_000) {
        restartStep.status = 'warning';
        restartStep.detail =
          'DotVault.Server stopped cleanly after initialization. If running standalone (e.g. dotnet run), start the server manually; under IIS/Docker/supervisor it restarts automatically.';
        renderExecutionSteps(stepsBox, steps);
        setVisible(retryBtn, true);
        return;
      }

      restartStep.detail = `Waiting for Normal Mode restart (polling /health, ${elapsedSec}s elapsed)...`;
      renderExecutionSteps(stepsBox, steps);
      window.setTimeout(() => void poll(), 1500);
    };

    window.setTimeout(() => void poll(), 1200);
  };

  retryBtn.addEventListener('click', startPolling);
  startPolling();
}

function buildBearerCredentialsCallout(res: CompleteOnboardingResponse, endpointBase: string): HTMLElement {
  const callout = el('section', 'dv-vault-callout');
  const head = el('div', 'dv-vault-callout-head');

  const titleBlock = el('div');
  titleBlock.append(
    el('div', 'dv-notice-title', 'Save Your One-Time Credentials Now'),
    el(
      'p',
      undefined,
      `Admin token expires ${res.adminBearerTokenExpiresAtUtc ?? 'per policy'}. Tokens are stored only as SHA-256 hashes and will NEVER be shown again.`
    )
  );

  const headerFlag = res.authRequestHeader ? ` --auth-header "${res.authRequestHeader}"` : '';
  const profileCmd = `dotvault profile set ${res.environmentName.toLowerCase()} --endpoint "${endpointBase}" --bearer-token "${res.adminBearerToken}"${headerFlag} --default`;

  const downloadBtn = el('button', 'dv-btn dv-btn-ghost dv-btn-sm');
  downloadBtn.type = 'button';
  downloadBtn.append(createIcon('download', 'dv-icon dv-icon-sm'), document.createTextNode('Download Backup (.txt)'));
  downloadBtn.addEventListener('click', () => {
    downloadCredentialsFile(res, endpointBase, profileCmd);
  });

  head.append(titleBlock, downloadBtn);
  callout.appendChild(head);

  callout.appendChild(
    createCopySnippetBox(`One-Time Admin Bearer Token (${res.adminClientId})`, res.adminBearerToken ?? '')
  );
  callout.appendChild(createCopySnippetBox('Configure DotVault CLI Profile', profileCmd));

  if (res.initialContextClientTokens && res.initialContextClientTokens.length > 0) {
    const lines = res.initialContextClientTokens.map(
      (t) => `# Client: ${t.clientId} (expires ${t.tokenExpiresAtUtc})\nAUTH_BEARER_TOKEN=${t.bearerToken}`
    );
    callout.appendChild(
      createCopySnippetBox(
        `One-Time Context Client Bearer Token(s) (${res.initialContextName ?? 'initial context'})`,
        lines.join('\n\n')
      )
    );
  }

  return callout;
}

function downloadCredentialsFile(
  res: CompleteOnboardingResponse,
  endpointBase: string,
  profileCmd: string
): void {
  const lines = [
    '# DotVault Initial Credentials (One-Time Backup — Store Securely & Delete After Import)',
    `# Environment: ${res.environmentName}`,
    `# Endpoint: ${endpointBase}`,
    '',
    `# Admin Client: ${res.adminClientId} (expires ${res.adminBearerTokenExpiresAtUtc ?? 'per policy'})`,
    `ADMIN_BEARER_TOKEN=${res.adminBearerToken ?? ''}`,
    '',
    '# Configure DotVault CLI:',
    profileCmd,
  ];

  if (res.initialContextClientTokens && res.initialContextClientTokens.length > 0) {
    lines.push('', `# Context: ${res.initialContextName ?? 'initial context'}`);
    for (const token of res.initialContextClientTokens) {
      lines.push(`# Client: ${token.clientId} (expires ${token.tokenExpiresAtUtc})`);
      lines.push(`AUTH_BEARER_TOKEN=${token.bearerToken}`, '');
    }
  }

  const blob = new Blob([lines.join('\n') + '\n'], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = `dotvault-${res.environmentName.toLowerCase()}-credentials.txt`;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

function preflightIcon(tone: 'is-success' | 'is-warning' | 'is-info'): IconName {
  if (tone === 'is-success') return 'check-circle';
  if (tone === 'is-warning') return 'warning';
  return 'info';
}

function markFailedStep(steps: OnboardingExecutionStep[], errorCode: string | undefined, detail: string): void {
  const targetKey =
    errorCode === 'DatabaseNotReady' || errorCode === 'DatabaseMigrationsPending'
      ? 'prepare-db'
      : errorCode === 'AlreadyInitialized'
        ? 'write-env'
        : 'validate';

  let reachedTarget = false;
  for (const step of steps) {
    if (step.key === targetKey) {
      step.status = 'error';
      step.detail = detail;
      reachedTarget = true;
    } else if (!reachedTarget) {
      step.status = 'success';
      step.detail = 'Completed.';
    } else {
      step.status = 'pending';
      step.detail = 'Not executed.';
    }
  }
}

function remediationForCompletionError(errorCode: string | undefined): string {
  switch (errorCode) {
    case 'DatabaseNotReady':
    case 'DatabaseMigrationsPending':
      return 'Return to Step 2 (Database), apply pending EF Core migrations or verify connectivity, then retry.';
    case 'AlreadyInitialized':
      return 'An environment file already exists in the configuration directory. Restart DotVault.Server to enter Normal Mode.';
    default:
      return 'Fix the highlighted issue above and click Initialize DotVault again—your entered settings are preserved.';
  }
}

export type { OnboardingDiagnostic };
