import './styles.css';
import { OnboardingApiClient, OnboardingApiError } from './api';
import { clear, createNotice, el } from './dom';
import { createInitialState, type WizardState } from './state';
import { renderAdminStep } from './steps/adminStep';
import { renderContextStep } from './steps/contextStep';
import { renderDatabaseStep } from './steps/databaseStep';
import { renderOAuthStep } from './steps/oauthStep';
import { renderReviewStep } from './steps/reviewStep';
import { renderTokenStep } from './steps/tokenStep';

const STEP_LABELS = [
  '1. Setup Token',
  '2. Database',
  '3. Authentication',
  '4. Admin Client',
  '5. First Context',
  '6. Review',
];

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
  current.maxStepReached = Math.max(current.maxStepReached, current.step);

  renderProgressHeader(current);
  renderStepBody(current);
}

function renderProgressHeader(current: WizardState): void {
  const progressWrap = document.getElementById('progress-wrap')!;
  const nav = document.getElementById('step-nav')!;
  clear(progressWrap);
  clear(nav);

  const pct = Math.round(((current.step + 1) / STEP_LABELS.length) * 100);
  const meta = el('div', 'dv-progress-meta');
  meta.append(
    el('span', 'has-text-weight-semibold', `Step ${current.step + 1} of ${STEP_LABELS.length}`),
    el('span', undefined, `${pct}%`)
  );
  const bar = el('progress', 'progress is-small is-primary');
  bar.value = current.step + 1;
  bar.max = STEP_LABELS.length;
  progressWrap.append(meta, bar);

  STEP_LABELS.forEach((label, idx) => {
    const canJump = idx <= current.maxStepReached && idx !== current.step && (idx === 0 || current.tokenVerified);
    const pill = el('button', buildPillClass(current, idx, canJump), buildPillLabel(current, idx, label));
    pill.type = 'button';
    pill.disabled = !canJump && idx !== current.step;
    if (canJump) {
      pill.addEventListener('click', () => {
        current.step = idx;
        render();
      });
    }
    nav.appendChild(pill);
  });
}

function renderStepBody(current: WizardState): void {
  const root = document.getElementById('step-root')!;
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
      renderAdminStep(root, current, api, () => goTo(2), () => goTo(4));
      break;
    case 4:
      renderContextStep(root, current, api, () => goTo(3), () => goTo(5));
      break;
    default:
      renderReviewStep(root, current, api, () => goTo(4), goTo);
      break;
  }
}

function buildPillClass(state: WizardState, idx: number, canJump: boolean): string {
  const clickCls = canJump ? ' is-clickable' : '';
  if (idx === state.step) return 'dv-step-pill is-active';
  if (idx < state.step) {
    return hasStepWarning(state, idx) ? `dv-step-pill is-warn${clickCls}` : `dv-step-pill is-done${clickCls}`;
  }
  return `dv-step-pill${clickCls}`;
}

function buildPillLabel(state: WizardState, idx: number, label: string): string {
  if (idx >= state.step) return label;
  return hasStepWarning(state, idx) ? `⚠ ${label}` : `✓ ${label}`;
}

function hasStepWarning(state: WizardState, idx: number): boolean {
  if (idx === 2) {
    return !(state.oauthTestResult?.reachable && state.oauthTestResult.jwksReachable);
  }
  if (idx === 3) {
    return state.adminCredTestResult !== null && !state.adminCredTestResult.overallPassed;
  }
  return false;
}

void bootstrap();
