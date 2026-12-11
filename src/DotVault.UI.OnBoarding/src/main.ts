import './styles.css';
import { OnboardingApiClient, OnboardingApiError } from './api';
import { clear, createNotice, el, setVisible } from './dom';
import { createIcon } from './icons';
import { createInitialState, type WizardState } from './state';
import { renderAdminStep } from './steps/adminStep';
import { renderContextStep } from './steps/contextStep';
import { renderDatabaseStep } from './steps/databaseStep';
import { renderOAuthStep } from './steps/oauthStep';
import { renderReviewStep } from './steps/reviewStep';
import { renderTokenStep } from './steps/tokenStep';
import { initTheme } from './theme';

const STEP_LABELS = [
  '1. Token',
  '2. Database',
  '3. Auth',
  '4. Admin',
  '5. Context',
  '6. Review',
];

const api = new OnboardingApiClient();
let state: WizardState | null = null;

async function bootstrap(): Promise<void> {
  initTheme(document.getElementById('theme-toggle') as HTMLButtonElement | null);

  const stepRoot = document.getElementById('step-root')!;
  const globalAlert = document.getElementById('global-alert')!;
  const envBadge = document.getElementById('env-badge')!;
  const configDirWrap = document.getElementById('config-dir-wrap')!;
  const configDirLine = document.getElementById('config-dir-line')!;

  renderLoadingSkeleton(stepRoot);

  try {
    const status = await api.getStatus();
    state = createInitialState(status);
    envBadge.textContent = status.environmentName;
    envBadge.className = 'dv-badge dv-badge-info';
    configDirLine.textContent = status.configurationDirectory;
    setVisible(configDirWrap, true);
    render();
  } catch (err) {
    envBadge.textContent = 'Unavailable';
    envBadge.className = 'dv-badge dv-badge-danger';
    const msg =
      err instanceof OnboardingApiError
        ? err.payload.detail
        : 'Onboarding status is unavailable. The server may already be initialized.';
    clear(globalAlert);
    globalAlert.appendChild(createNotice('is-danger', msg, 'Onboarding Unavailable'));
    clear(stepRoot);
    stepRoot.appendChild(
      el(
        'p',
        'dv-step-lead',
        'Unable to start the onboarding wizard. Check that DotVault.Server is running in Onboarding Mode and reload this page.'
      )
    );
  }
}

function renderLoadingSkeleton(root: HTMLElement): void {
  clear(root);
  const wrap = el('div', 'dv-skeleton-wrap');
  wrap.setAttribute('aria-busy', 'true');
  wrap.append(
    el('div', 'dv-skeleton-line is-title'),
    el('div', 'dv-skeleton-line'),
    el('div', 'dv-skeleton-line is-short')
  );
  root.appendChild(wrap);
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

  const pct = current.completed ? 100 : Math.round(((current.step + 1) / STEP_LABELS.length) * 100);
  const meta = el('div', 'dv-progress-meta');
  const labelText = current.completed
    ? 'Initialization complete'
    : `Step ${current.step + 1} of ${STEP_LABELS.length}`;
  meta.append(el('span', 'dv-progress-step-label', labelText), el('span', undefined, `${pct}%`));

  const track = el('progress', current.completed ? 'dv-progress-track is-complete' : 'dv-progress-track');
  track.value = current.completed ? STEP_LABELS.length : current.step + 1;
  track.max = STEP_LABELS.length;
  track.setAttribute('aria-label', `${labelText} (${pct}%)`);
  progressWrap.append(meta, track);

  STEP_LABELS.forEach((label, idx) => {
    const canJump =
      !current.completed &&
      idx <= current.maxStepReached &&
      idx !== current.step &&
      (idx === 0 || current.tokenVerified);

    const pill = el('button', buildPillClass(current, idx, canJump));
    pill.type = 'button';
    pill.disabled = !canJump && idx !== current.step;
    if (!current.completed && idx === current.step) {
      pill.setAttribute('aria-current', 'step');
    }

    appendPillContent(pill, current, idx, label);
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
    if (current.completed) return;
    current.step = nextStep;
    render();
    root.focus({ preventScroll: true });
    window.scrollTo({ top: 0, behavior: 'smooth' });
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
      renderReviewStep(root, current, api, () => goTo(4), goTo, () => {
        current.completed = true;
        renderProgressHeader(current);
      });
      break;
  }
}

function buildPillClass(current: WizardState, idx: number, canJump: boolean): string {
  const clickCls = canJump ? ' is-clickable' : '';
  if (current.completed) return 'dv-step-pill is-done';
  if (idx === current.step) return 'dv-step-pill is-active';
  if (idx < current.step) {
    return hasStepWarning(current, idx) ? `dv-step-pill is-warn${clickCls}` : `dv-step-pill is-done${clickCls}`;
  }
  return `dv-step-pill${clickCls}`;
}

function appendPillContent(pill: HTMLButtonElement, current: WizardState, idx: number, label: string): void {
  if (current.completed) {
    pill.append(createIcon('check', 'dv-icon dv-icon-sm'), el('span', 'dv-step-pill-label', label));
    return;
  }
  if (idx < current.step) {
    const icon = hasStepWarning(current, idx) ? 'warning' : 'check';
    pill.append(createIcon(icon, 'dv-icon dv-icon-sm'), el('span', 'dv-step-pill-label', label));
    return;
  }
  pill.appendChild(el('span', 'dv-step-pill-label', label));
}

function hasStepWarning(current: WizardState, idx: number): boolean {
  if (idx === 2) {
    if (current.authMode === 'Bearer') return false;
    return !(current.oauthTestResult?.reachable && current.oauthTestResult.jwksReachable);
  }
  if (idx === 3) {
    if (current.authMode === 'Bearer') return false;
    return current.adminCredTestResult !== null && !current.adminCredTestResult.overallPassed;
  }
  return false;
}

void bootstrap();
