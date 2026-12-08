import './styles.css';
import { OnboardingApiClient, OnboardingApiError } from './api';
import { clear, createNotice, el } from './dom';
import { createInitialState, type WizardState } from './state';
import { renderAdminStep } from './steps/adminStep';
import { renderDatabaseStep } from './steps/databaseStep';
import { renderOAuthStep } from './steps/oauthStep';
import { renderReviewStep } from './steps/reviewStep';
import { renderTokenStep } from './steps/tokenStep';

const STEP_LABELS = ['1. Setup Token', '2. Database', '3. OAuth / OIDC', '4. Admin Client', '5. Review'];

const api = new OnboardingApiClient();
let state: WizardState | null = null;

async function bootstrap(): Promise<void> {
  const stepRoot = document.getElementById('step-root')!;
  const globalAlert = document.getElementById('global-alert')!;
  const envBadge = document.getElementById('env-badge')!;
  const configDirLine = document.getElementById('config-dir-line')!;

  try {
    const status = await api.getStatus();
    state = createInitialState(status);
    envBadge.textContent = status.environmentName;
    configDirLine.textContent = `Configuration directory: ${status.configurationDirectory}`;
    render();
  } catch (err) {
    envBadge.textContent = 'Unavailable';
    envBadge.className = 'tag is-danger is-medium is-light';
    const msg =
      err instanceof OnboardingApiError
        ? err.payload.detail
        : 'Onboarding status is unavailable. The server may already be initialized.';
    globalAlert.appendChild(createNotice('is-danger', msg));
    clear(stepRoot);
    stepRoot.appendChild(el('p', undefined, 'Unable to start onboarding wizard.'));
  }
}

function render(): void {
  if (!state) return;
  const current = state;
  const nav = document.getElementById('step-nav')!;
  const root = document.getElementById('step-root')!;

  clear(nav);
  STEP_LABELS.forEach((label, idx) => {
    const cls =
      idx === current.step
        ? 'dv-step-pill is-active'
        : idx < current.step
          ? 'dv-step-pill is-done'
          : 'dv-step-pill';
    nav.appendChild(el('span', cls, label));
  });

  clear(root);
  const goTo = (nextStep: number): void => {
    current.step = nextStep;
    render();
  };

  switch (current.step) {
    case 0:
      renderTokenStep(root, current, api, () => goTo(1));
      break;
    case 1:
      renderDatabaseStep(root, current, api, () => goTo(0), () => goTo(2));
      break;
    case 2:
      renderOAuthStep(root, current, api, () => goTo(1), () => goTo(3));
      break;
    case 3:
      renderAdminStep(root, current, () => goTo(2), () => goTo(4));
      break;
    default:
      renderReviewStep(root, current, api, () => goTo(3));
      break;
  }
}

void bootstrap();
