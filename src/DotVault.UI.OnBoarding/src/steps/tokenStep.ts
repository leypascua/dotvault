import { OnboardingApiClient, OnboardingApiError } from '../api';
import {
  clear,
  createCopyBox,
  createField,
  createNotice,
  createSecretInputGroup,
  createStepHeader,
  el,
} from '../dom';
import { createIcon } from '../icons';
import type { WizardState } from '../state';

export function renderTokenStep(
  root: HTMLElement,
  state: WizardState,
  api: OnboardingApiClient,
  onNext: () => void
): void {
  root.appendChild(
    createStepHeader(
      '1. Verify Setup Token',
      'To prevent unauthorized first-run setup, enter the one-time setup token generated on the DotVault server.'
    )
  );

  root.appendChild(
    createField(
      'Configuration Directory',
      createCopyBox(state.status.configurationDirectory),
      `Resolved absolute directory where .env.${state.status.environmentName} will be written.`
    )
  );

  if (state.status.tokenSource === 'File' && state.status.tokenFilePath) {
    const infoBox = el('div', 'dv-notice is-info');
    infoBox.setAttribute('role', 'status');
    infoBox.appendChild(createIcon('key'));
    const body = el('div', 'dv-notice-body');
    body.appendChild(el('div', 'dv-notice-title', 'Server Setup Token File'));
    body.appendChild(
      el('p', 'dv-mb', 'Read the one-time setup token from this restricted file on the server host:')
    );
    body.appendChild(createCopyBox(state.status.tokenFilePath));
    infoBox.appendChild(body);
    root.appendChild(infoBox);
  } else {
    root.appendChild(
      createNotice(
        'is-info',
        'The setup token is configured via the DOTVAULT_SERVER_ONBOARDING_TOKEN environment variable on the server.',
        'Environment Variable Token'
      )
    );
  }

  if (state.tokenVerified) {
    root.appendChild(
      createNotice('is-success', 'Setup token is already verified for this browser session.', 'Verified')
    );
    const continueBtn = el('button', 'dv-btn dv-btn-primary');
    continueBtn.type = 'button';
    continueBtn.append(document.createTextNode('Next: Database'), createIcon('arrow-right', 'dv-icon dv-icon-sm'));
    continueBtn.addEventListener('click', onNext);

    const verifiedActions = el('div', 'dv-actions');
    verifiedActions.append(el('span'), continueBtn);
    root.appendChild(verifiedActions);
    return;
  }

  const form = el('form');
  const tokenInput = el('input', 'dv-input dv-mono');
  tokenInput.type = 'password';
  tokenInput.autocomplete = 'off';
  tokenInput.required = true;
  tokenInput.placeholder = 'Paste one-time setup token';

  const feedback = el('div', 'dv-mt');
  feedback.setAttribute('aria-live', 'polite');

  const submitBtn = el('button', 'dv-btn dv-btn-primary');
  submitBtn.type = 'submit';
  submitBtn.append(document.createTextNode('Verify & Continue'), createIcon('arrow-right', 'dv-icon dv-icon-sm'));

  form.appendChild(
    createField(
      'One-Time Setup Token',
      createSecretInputGroup(tokenInput),
      'Held in browser memory only; never stored in localStorage, sessionStorage, or cookies.'
    )
  );
  form.appendChild(feedback);

  const actions = el('div', 'dv-actions');
  actions.append(el('span'), submitBtn);
  form.appendChild(actions);

  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    clear(feedback);
    const trimmed = tokenInput.value.trim();
    if (!trimmed) {
      feedback.appendChild(createNotice('is-danger', 'Please paste the one-time setup token before continuing.'));
      tokenInput.focus();
      return;
    }

    submitBtn.classList.add('is-loading');
    submitBtn.disabled = true;

    try {
      await api.verifyToken(trimmed);
      state.tokenVerified = true;
      onNext();
    } catch (err) {
      const msg =
        err instanceof OnboardingApiError
          ? err.payload.retryAfterSeconds
            ? `${err.payload.detail} Retry after ${err.payload.retryAfterSeconds}s.`
            : err.payload.detail
          : 'Failed to verify setup token.';
      feedback.appendChild(createNotice('is-danger', msg, 'Token Verification Failed'));
    } finally {
      submitBtn.classList.remove('is-loading');
      submitBtn.disabled = false;
    }
  });

  root.appendChild(form);
  tokenInput.focus();
}
