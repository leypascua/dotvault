import { OnboardingApiClient, OnboardingApiError } from '../api';
import { clear, createCopyBox, createField, createNotice, el } from '../dom';
import type { WizardState } from '../state';

export function renderTokenStep(
  root: HTMLElement,
  state: WizardState,
  api: OnboardingApiClient,
  onNext: () => void
): void {
  const heading = el('h2', 'title is-4', '1. Verify Setup Token');
  const intro = el(
    'p',
    'mb-4',
    'To prevent unauthorized first-run setup, enter the one-time setup token generated on the DotVault server.'
  );
  root.append(heading, intro);

  root.appendChild(
    createField(
      'Configuration Directory',
      createCopyBox(state.status.configurationDirectory),
      `Resolved absolute directory where .env.${state.status.environmentName} will be written.`
    )
  );

  if (state.status.tokenSource === 'File' && state.status.tokenFilePath) {
    const infoBox = el('div', 'notification is-info is-light');
    infoBox.appendChild(el('p', 'mb-2', 'Read the one-time token from this restricted file on the server:'));
    infoBox.appendChild(createCopyBox(state.status.tokenFilePath));
    root.appendChild(infoBox);
  } else {
    root.appendChild(
      createNotice('is-info', 'Setup token is configured via the DOTVAULT_SERVER_ONBOARDING_TOKEN environment variable.')
    );
  }

  if (state.tokenVerified) {
    root.appendChild(createNotice('is-success', 'Setup token is already verified for this browser session.'));
    const continueBtn = el('button', 'button is-primary', 'Next: Database');
    continueBtn.type = 'button';
    continueBtn.addEventListener('click', onNext);
    const verifiedActions = el('div', 'dv-actions');
    verifiedActions.append(el('span'), continueBtn);
    root.appendChild(verifiedActions);
    return;
  }

  const form = el('form');
  const tokenInput = el('input', 'input dv-mono');
  tokenInput.type = 'password';
  tokenInput.autocomplete = 'off';
  tokenInput.required = true;
  tokenInput.placeholder = 'Paste one-time setup token';

  const feedback = el('div', 'mt-3');
  const submitBtn = el('button', 'button is-primary', 'Verify & Continue');
  submitBtn.type = 'submit';

  const revealBtn = el('button', 'button is-light', 'Show');
  revealBtn.type = 'button';
  revealBtn.addEventListener('click', () => {
    const hidden = tokenInput.type === 'password';
    tokenInput.type = hidden ? 'text' : 'password';
    revealBtn.textContent = hidden ? 'Hide' : 'Show';
  });

  const inputGroup = el('div', 'field has-addons');
  const inputCtrl = el('div', 'control is-expanded');
  inputCtrl.appendChild(tokenInput);
  const revealCtrl = el('div', 'control');
  revealCtrl.appendChild(revealBtn);
  inputGroup.append(inputCtrl, revealCtrl);

  form.appendChild(createField('One-Time Setup Token', inputGroup, 'Kept in memory only; never stored in browser storage.'));
  form.appendChild(feedback);

  const actions = el('div', 'dv-actions');
  actions.append(el('span'), submitBtn);
  form.appendChild(actions);

  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    clear(feedback);
    submitBtn.classList.add('is-loading');
    submitBtn.disabled = true;

    try {
      await api.verifyToken(tokenInput.value);
      state.tokenVerified = true;
      onNext();
    } catch (err) {
      const msg =
        err instanceof OnboardingApiError
          ? err.payload.retryAfterSeconds
            ? `${err.payload.detail} (Retry after ${err.payload.retryAfterSeconds}s.)`
            : err.payload.detail
          : 'Failed to verify setup token.';
      feedback.appendChild(createNotice('is-danger', msg));
    } finally {
      submitBtn.classList.remove('is-loading');
      submitBtn.disabled = false;
    }
  });

  root.appendChild(form);
  tokenInput.focus();
}
