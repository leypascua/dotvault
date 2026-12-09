import { OnboardingApiClient, OnboardingApiError } from '../api';
import { clear, createField, el, renderDiagnostics } from '../dom';
import type { WizardState } from '../state';

export function renderOAuthStep(
  root: HTMLElement,
  state: WizardState,
  api: OnboardingApiClient,
  onBack: () => void,
  onNext: () => void
): void {
  root.append(
    el('h2', 'title is-4', '3. OAuth / OIDC Server Settings'),
    el(
      'p',
      'mb-4',
      'Point DotVault to your OpenID Connect provider. Click Discover OIDC to verify metadata reachability and live JWKS signing keys.'
    )
  );

  const form = el('form');
  const metadataInput = makeTextInput(state.oauthMetadataAddress, 'https://idp.example.com/.well-known/openid-configuration', true);
  const issuerInput = makeTextInput(state.oauthIssuer, 'https://idp.example.com', true);
  const audienceInput = makeTextInput(state.oauthAudience, 'dotvault-server', true);
  const rolesClaimInput = makeTextInput(state.oauthRolesClaim, 'roles', true);
  const adminRoleInput = makeTextInput(state.oauthAdminRole, 'dotvault.Admin', true);
  const clientIdClaimInput = makeTextInput(state.oauthClientIdClaim, 'Optional (defaults to azp, then client_id)', false);

  const httpsCheckbox = el('input');
  httpsCheckbox.type = 'checkbox';
  httpsCheckbox.checked = state.oauthRequireHttpsMetadata;
  const httpsLabel = el('label', 'checkbox');
  httpsLabel.append(httpsCheckbox, document.createTextNode(' Require HTTPS for OIDC metadata discovery (recommended)'));

  const discoverBtn = el('button', 'button is-info is-light', 'Discover & Verify JWKS');
  discoverBtn.type = 'button';
  const discoverFeedback = el('div', 'mt-2 mb-3');

  if (state.oauthTestResult?.diagnostics?.length) {
    renderDiagnostics(discoverFeedback, state.oauthTestResult.diagnostics);
  }

  const metaAddon = el('div', 'field has-addons');
  const metaCtrl = el('div', 'control is-expanded');
  metaCtrl.appendChild(metadataInput);
  const btnCtrl = el('div', 'control');
  btnCtrl.appendChild(discoverBtn);
  metaAddon.append(metaCtrl, btnCtrl);

  discoverBtn.addEventListener('click', async () => {
    clear(discoverFeedback);
    discoverBtn.classList.add('is-loading');
    discoverBtn.disabled = true;
    try {
      const res = await api.testOAuth({
        metadataAddress: metadataInput.value.trim(),
        requireHttpsMetadata: httpsCheckbox.checked,
        expectedIssuer: issuerInput.value.trim() || null,
      });
      state.oauthTestResult = res;
      if (res.reachable && res.issuer) {
        issuerInput.value = res.issuer;
      }
      renderDiagnostics(discoverFeedback, res.diagnostics ?? []);
    } catch (err) {
      const msg = err instanceof OnboardingApiError ? err.payload.detail : 'OIDC discovery request failed.';
      renderDiagnostics(discoverFeedback, [
        {
          severity: 'error',
          code: 'OAuthMetadataInvalid',
          title: 'Invalid OIDC Metadata Address',
          detail: msg,
          remediation: 'Enter a valid absolute URL (e.g. https://idp.example.com/.well-known/openid-configuration).',
        },
      ]);
    } finally {
      discoverBtn.classList.remove('is-loading');
      discoverBtn.disabled = false;
    }
  });

  // Collapsible advanced section
  const advDetails = el('details', 'dv-advanced');
  advDetails.appendChild(el('summary', undefined, 'Advanced Server Settings (Cache, KMS, Forwarded Headers)'));
  const advBody = el('div', 'mt-3');

  const cacheTtlInput = makeNumberInput(state.cacheSecretTtlMinutes, 1, 1440);
  const kekDaysInput = makeNumberInput(state.kmsKekLifetimeDays, 1, 3650);
  const kmsPathInput = makeTextInput(state.kmsPath, 'Leave blank to default to configuration directory', false);
  const pathBaseInput = makeTextInput(state.pathBase, 'Optional (e.g. /DotVault for sub-path reverse proxies)', false);

  const fhCheckbox = el('input');
  fhCheckbox.type = 'checkbox';
  fhCheckbox.checked = state.forwardedHeadersEnabled;
  const fhLabel = el('label', 'checkbox');
  fhLabel.append(
    fhCheckbox,
    document.createTextNode(' Trust X-Forwarded-For / X-Forwarded-Proto / X-Forwarded-Prefix from known proxies')
  );

  const proxiesInput = makeTextInput(state.knownProxiesText, '10.0.0.1, 127.0.0.1', false);
  const networksInput = makeTextInput(state.knownNetworksText, '10.0.0.0/8, 172.16.0.0/12', false);

  advBody.append(
    createField('Secret Cache TTL (minutes)', cacheTtlInput, 'Range: 1–1440.'),
    createField('KEK Rotation Lifetime (days)', kekDaysInput, 'Default: 90 days.'),
    createField('KMS Storage Path (optional)', kmsPathInput),
    createField(
      'Sub-Path Base (optional)',
      pathBaseInput,
      'Only needed when a reverse proxy forwards a path prefix (e.g. /DotVault) without stripping it. IIS virtual applications set this automatically.'
    ),
    el('div', 'field', undefined),
    fhLabel,
    createField('Known Proxies (comma-separated IPs)', proxiesInput),
    createField('Known Networks (comma-separated CIDRs)', networksInput)
  );
  advDetails.appendChild(advBody);

  const backBtn = el('button', 'button is-light', 'Back');
  backBtn.type = 'button';
  backBtn.addEventListener('click', () => {
    persist();
    onBack();
  });

  const nextBtn = el('button', 'button is-primary', 'Next: First Admin Client');
  nextBtn.type = 'submit';

  const persist = (): void => {
    state.oauthMetadataAddress = metadataInput.value.trim();
    state.oauthIssuer = issuerInput.value.trim();
    state.oauthAudience = audienceInput.value.trim();
    state.oauthRolesClaim = rolesClaimInput.value.trim();
    state.oauthAdminRole = adminRoleInput.value.trim();
    state.oauthClientIdClaim = clientIdClaimInput.value.trim();
    state.oauthRequireHttpsMetadata = httpsCheckbox.checked;
    state.cacheSecretTtlMinutes = Number.parseInt(cacheTtlInput.value, 10) || 15;
    state.kmsKekLifetimeDays = Number.parseInt(kekDaysInput.value, 10) || 90;
    state.kmsPath = kmsPathInput.value.trim();
    state.pathBase = pathBaseInput.value.trim();
    state.forwardedHeadersEnabled = fhCheckbox.checked;
    state.knownProxiesText = proxiesInput.value.trim();
    state.knownNetworksText = networksInput.value.trim();
  };

  form.addEventListener('submit', (ev) => {
    ev.preventDefault();
    persist();
    onNext();
  });

  const actions = el('div', 'dv-actions');
  actions.append(backBtn, nextBtn);

  form.append(
    createField('OIDC Metadata Address (.well-known/openid-configuration)', metaAddon),
    discoverFeedback,
    createField('Issuer', issuerInput),
    createField('Audience', audienceInput),
    createField('Admin Role', adminRoleInput),
    createField('Roles Claim', rolesClaimInput),
    createField('Client ID Claim (optional)', clientIdClaimInput, 'Leave blank to check azp, then client_id.'),
    createField('Transport Security', httpsLabel),
    advDetails,
    actions
  );
  root.appendChild(form);
}

function makeTextInput(value: string, placeholder: string, required: boolean): HTMLInputElement {
  const input = el('input', 'input');
  input.type = 'text';
  input.value = value;
  input.placeholder = placeholder;
  input.required = required;
  return input;
}

function makeNumberInput(value: number, min: number, max: number): HTMLInputElement {
  const input = el('input', 'input');
  input.type = 'number';
  input.min = String(min);
  input.max = String(max);
  input.value = String(value);
  input.required = true;
  return input;
}
