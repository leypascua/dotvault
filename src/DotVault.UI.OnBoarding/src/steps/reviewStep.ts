import { OnboardingApiClient, OnboardingApiError } from '../api';
import { clear, createNotice, el } from '../dom';
import { maskConnectionString, toCompleteRequest, type WizardState } from '../state';
import type { CompleteOnboardingResponse } from '../types';

export function renderReviewStep(
  root: HTMLElement,
  state: WizardState,
  api: OnboardingApiClient,
  onBack: () => void
): void {
  root.append(
    el('h2', 'title is-4', '5. Review & Initialize'),
    el(
      'p',
      'mb-4',
      'Confirm your settings. Initializing will seed the first administrator client, write a restricted .env file, delete the setup token, and stop this process so it restarts in Normal Mode.'
    )
  );

  const dbProviderDisplay = state.dbTestResult?.willCreateOnInitialize
    ? `${state.dbProvider} (new database will be created & migrated on initialization)`
    : state.dbProvider;

  const summary = el('div', 'dv-summary-grid mb-4');
  const rows: Array<[string, string]> = [
    ['Environment', state.status.environmentName],
    ['Config Directory', state.status.configurationDirectory],
    ['Database Provider', dbProviderDisplay],
    ['Connection String', maskConnectionString(state.dbConnectionString)],
    ['OIDC Metadata', state.oauthMetadataAddress],
    ['OIDC Issuer', state.oauthIssuer],
    ['Audience / Admin Role', `${state.oauthAudience} / ${state.oauthAdminRole}`],
    ['First Admin Client ID', state.adminClientId],
    ['Admin Allowed IPs', state.adminAllowedIpRanges],
    ['Cache TTL / KEK Days', `${state.cacheSecretTtlMinutes}m / ${state.kmsKekLifetimeDays}d`],
  ];

  for (const [key, val] of rows) {
    summary.append(el('div', 'dv-summary-key', key), el('div', 'dv-mono', val));
  }
  root.appendChild(summary);

  const feedback = el('div', 'mt-3');
  const backBtn = el('button', 'button is-light', 'Back');
  backBtn.type = 'button';
  backBtn.addEventListener('click', onBack);

  const initBtn = el('button', 'button is-success', 'Initialize DotVault');
  initBtn.type = 'button';

  const actions = el('div', 'dv-actions');
  actions.append(backBtn, initBtn);
  root.append(feedback, actions);

  initBtn.addEventListener('click', async () => {
    clear(feedback);
    initBtn.classList.add('is-loading');
    initBtn.disabled = true;
    backBtn.disabled = true;

    try {
      const response = await api.complete(toCompleteRequest(state));
      api.clearSetupToken();
      renderRestartProgress(root, response, api);
    } catch (err) {
      const msg = err instanceof OnboardingApiError ? err.payload.detail : 'Initialization failed.';
      feedback.appendChild(createNotice('is-danger', msg));
      initBtn.classList.remove('is-loading');
      initBtn.disabled = false;
      backBtn.disabled = false;
    }
  });
}

function renderRestartProgress(
  root: HTMLElement,
  res: CompleteOnboardingResponse,
  api: OnboardingApiClient
): void {
  clear(root);
  root.append(
    el('h2', 'title is-4', 'Initialization Succeeded'),
    createNotice(
      'is-success',
      `Configuration written with narrow permissions to ${res.envFilePath} and admin client "${res.adminClientId}" registered.`
    )
  );

  const statusBox = el('div', 'notification is-info is-light');
  statusBox.textContent = 'Waiting for DotVault.Server to restart in Normal Mode (polling /health)...';
  root.appendChild(statusBox);

  const startedAt = Date.now();
  const poll = async (): Promise<void> => {
    const health = await api.checkHealth();
    if (health === 'Healthy') {
      statusBox.className = 'notification is-success is-light';
      statusBox.textContent =
        'DotVault.Server is now running in Normal Mode (/health = Healthy). This onboarding wizard is permanently disabled (404).';
      return;
    }

    if (Date.now() - startedAt > 15_000) {
      statusBox.className = 'notification is-warning is-light';
      statusBox.textContent =
        'DotVault.Server stopped cleanly after initialization. If running standalone (e.g., dotnet run), please start the server manually; under IIS/supervisor it will start automatically on the next request.';
      return;
    }

    setTimeout(() => void poll(), 1500);
  };

  setTimeout(() => void poll(), 1200);
}
