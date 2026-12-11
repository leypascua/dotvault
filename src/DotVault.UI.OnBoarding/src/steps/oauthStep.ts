import { OnboardingApiClient, OnboardingApiError } from '../api';
import {
  clear,
  createAdvancedDetails,
  createField,
  createNotice,
  createStepHeader,
  el,
  renderDiagnostics,
  setVisible,
} from '../dom';
import { createIcon, type IconName } from '../icons';
import { validateBearerPolicy, type WizardState } from '../state';
import type { AuthMode } from '../types';

export function renderOAuthStep(
  root: HTMLElement,
  state: WizardState,
  api: OnboardingApiClient,
  onBack: () => void,
  onNext: () => void
): void {
  root.appendChild(
    createStepHeader(
      '3. Authentication Mode',
      'Choose a single authentication mode for DotVault Server: external OAuth / OIDC (JWTs validated via JWKS) or Built-in Bearer Tokens (zero external IdP).'
    )
  );

  const form = el('form');

  // Rich mode selector cards
  const modeGrid = el('div', 'dv-mode-grid');
  modeGrid.setAttribute('role', 'radiogroup');
  modeGrid.setAttribute('aria-label', 'Authentication mode');

  const oauthCard = createModeCard(
    'OAuth / OIDC',
    'External IdP',
    'Validate JWT bearer tokens via OIDC discovery & JWKS (Entra ID, Keycloak, Okta, Auth0).',
    'key'
  );
  const bearerCard = createModeCard(
    'Built-in Bearer Tokens',
    'Self-Contained',
    'No external IdP required. DotVault mints SHA-256-hashed opaque tokens bound to Allowed IP ranges.',
    'lock'
  );
  modeGrid.append(oauthCard, bearerCard);

  // Custom auth request header (shared across both modes)
  const authHeaderInput = makeTextInput(
    state.authRequestHeader,
    'Optional (e.g. X-DOTVAULT-Authorization)',
    false,
    true
  );

  // OAuth section
  const oauthSection = el('div');
  const metadataInput = makeTextInput(
    state.oauthMetadataAddress,
    'https://idp.example.com/.well-known/openid-configuration',
    true,
    true
  );
  const issuerInput = makeTextInput(state.oauthIssuer, 'https://idp.example.com', true, true);
  const audienceInput = makeTextInput(state.oauthAudience, 'dotvault-server', true, true);
  const rolesClaimInput = makeTextInput(state.oauthRolesClaim, 'roles', true, true);
  const adminRoleInput = makeTextInput(state.oauthAdminRole, 'dotvault.Admin', true, true);
  const clientIdClaimInput = makeTextInput(
    state.oauthClientIdClaim,
    'Optional (defaults to azp, then client_id)',
    false,
    true
  );

  const httpsCheckbox = el('input');
  httpsCheckbox.type = 'checkbox';
  httpsCheckbox.checked = state.oauthRequireHttpsMetadata;
  const httpsRow = createCheckboxRow(
    httpsCheckbox,
    'Require HTTPS for OIDC metadata discovery (recommended for production)'
  );

  const discoverBtn = el('button', 'dv-btn dv-btn-secondary', 'Discover & Verify JWKS');
  discoverBtn.type = 'button';
  const discoverFeedback = el('div', 'dv-mt dv-mb');
  if (state.oauthTestResult?.diagnostics?.length) {
    renderDiagnostics(discoverFeedback, state.oauthTestResult.diagnostics);
  }

  const metaAddon = el('div', 'dv-input-group');
  metaAddon.append(metadataInput, discoverBtn);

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
      if (res.reachable && res.issuer) issuerInput.value = res.issuer;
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

  const issuerAudGrid = el('div', 'dv-field-grid');
  issuerAudGrid.append(createField('Issuer', issuerInput), createField('Audience', audienceInput));

  const rolesGrid = el('div', 'dv-field-grid');
  rolesGrid.append(createField('Admin Role', adminRoleInput), createField('Roles Claim', rolesClaimInput));

  oauthSection.append(
    createField('OIDC Metadata Address (.well-known/openid-configuration)', metaAddon),
    discoverFeedback,
    issuerAudGrid,
    rolesGrid,
    createField('Client ID Claim (optional)', clientIdClaimInput, 'Leave blank to check azp, then client_id.'),
    createField('Transport Security', httpsRow)
  );

  // Built-in Bearer section
  const bearerSection = el('div');
  const bearerDefaultDaysInput = makeNumberInput(state.bearerDefaultTokenLifetimeDays, 1, 3650);
  const bearerMaxDaysInput = makeNumberInput(state.bearerMaxTokenLifetimeDays, 1, 3650);
  const bearerGraceInput = makeNumberInput(state.bearerRotationGraceMinutes, 0, 43200);
  const selfRotateCheckbox = el('input');
  selfRotateCheckbox.type = 'checkbox';
  selfRotateCheckbox.checked = state.bearerAllowSelfRotation;
  const selfRotateRow = createCheckboxRow(
    selfRotateCheckbox,
    'Allow ContextClients to self-rotate their own bearer tokens (enables zero-admin scheduled rotation)'
  );

  const bearerTtlGrid = el('div', 'dv-field-grid');
  bearerTtlGrid.append(
    createField('Default Token Lifetime (days)', bearerDefaultDaysInput, 'Used when minting/rotating without --ttl-days (default: 90).'),
    createField('Maximum Token Lifetime (days)', bearerMaxDaysInput, 'Upper bound for --ttl-days (default: 365).')
  );

  bearerSection.append(
    createNotice(
      'is-info',
      'Built-in Bearer mode requires no external IdP. DotVault stores only SHA-256 token hashes and enforces IP/CIDR allowlists. Your initial Admin bearer token will be shown once upon completion.',
      'Self-Contained Bearer Authentication'
    ),
    bearerTtlGrid,
    createField('Rotation Grace Window (minutes)', bearerGraceInput, 'How long a previous token stays valid after rotation (default: 60).'),
    createField('Automated Client Cycling', selfRotateRow)
  );

  const validationArea = el('div', 'dv-mt');

  const applyMode = (mode: AuthMode): void => {
    state.authMode = mode;
    const isBearer = mode === 'Bearer';
    oauthCard.classList.toggle('is-selected', !isBearer);
    oauthCard.setAttribute('aria-checked', String(!isBearer));
    bearerCard.classList.toggle('is-selected', isBearer);
    bearerCard.setAttribute('aria-checked', String(isBearer));

    setVisible(oauthSection, !isBearer);
    setVisible(bearerSection, isBearer);
    clear(validationArea);

    metadataInput.required = !isBearer;
    issuerInput.required = !isBearer;
    audienceInput.required = !isBearer;
    rolesClaimInput.required = !isBearer;
    adminRoleInput.required = !isBearer;
  };

  oauthCard.addEventListener('click', () => applyMode('OAuth'));
  bearerCard.addEventListener('click', () => applyMode('Bearer'));
  applyMode(state.authMode);

  // Collapsible Advanced Server Settings
  const { details: advDetails, body: advBody } = createAdvancedDetails(
    'Advanced Server Settings (Cache, KMS, Proxy Header & Forwarded Headers)'
  );

  const cacheTtlInput = makeNumberInput(state.cacheSecretTtlMinutes, 1, 1440);
  const kekDaysInput = makeNumberInput(state.kmsKekLifetimeDays, 1, 3650);
  const kmsPathInput = makeTextInput(state.kmsPath, 'Leave blank to default to configuration directory', false, true);
  const pathBaseInput = makeTextInput(state.pathBase, 'Optional (e.g. /DotVault)', false, true);

  const fhCheckbox = el('input');
  fhCheckbox.type = 'checkbox';
  fhCheckbox.checked = state.forwardedHeadersEnabled;
  const fhRow = createCheckboxRow(
    fhCheckbox,
    'Trust X-Forwarded-For / X-Forwarded-Proto / X-Forwarded-Prefix from known proxies'
  );

  const proxiesInput = makeTextInput(state.knownProxiesText, '10.0.0.1, 127.0.0.1', false, true);
  const networksInput = makeTextInput(state.knownNetworksText, '10.0.0.0/8, 172.16.0.0/12', false, true);
  const proxyGrid = el('div', 'dv-field-grid dv-mt');
  proxyGrid.append(
    createField('Known Proxies (comma-separated IPs)', proxiesInput),
    createField('Known Networks (comma-separated CIDRs)', networksInput)
  );

  const syncProxyInputs = (): void => {
    const enabled = fhCheckbox.checked;
    proxiesInput.disabled = !enabled;
    networksInput.disabled = !enabled;
    proxyGrid.classList.toggle('dv-dimmed', !enabled);
  };
  fhCheckbox.addEventListener('change', syncProxyInputs);
  syncProxyInputs();

  const perfGrid = el('div', 'dv-field-grid');
  perfGrid.append(
    createField('Secret Cache TTL (minutes)', cacheTtlInput, 'Range: 1–1440 (default: 15).'),
    createField('KEK Rotation Lifetime (days)', kekDaysInput, 'Default: 90 days.')
  );

  const pathGrid = el('div', 'dv-field-grid');
  pathGrid.append(
    createField('KMS Storage Path (optional)', kmsPathInput),
    createField(
      'Sub-Path Base (optional)',
      pathBaseInput,
      'Only needed if a reverse proxy forwards a prefix (e.g. /DotVault) without stripping it.'
    )
  );

  advBody.append(
    createField(
      'Custom Auth Request Header (optional)',
      authHeaderInput,
      'When set (e.g. X-DOTVAULT-Authorization), DotVault reads Bearer tokens from this header before Authorization.'
    ),
    perfGrid,
    pathGrid,
    createField('Reverse Proxy Forwarded Headers', fhRow),
    proxyGrid
  );

  const persist = (): void => {
    state.authRequestHeader = authHeaderInput.value.trim();
    state.bearerDefaultTokenLifetimeDays = Number.parseInt(bearerDefaultDaysInput.value, 10) || 90;
    state.bearerMaxTokenLifetimeDays = Number.parseInt(bearerMaxDaysInput.value, 10) || 365;
    state.bearerRotationGraceMinutes = Math.max(0, Number.parseInt(bearerGraceInput.value, 10) || 0);
    state.bearerAllowSelfRotation = selfRotateCheckbox.checked;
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

  const backBtn = el('button', 'dv-btn dv-btn-ghost');
  backBtn.type = 'button';
  backBtn.append(createIcon('arrow-left', 'dv-icon dv-icon-sm'), document.createTextNode('Back'));
  backBtn.addEventListener('click', () => {
    persist();
    onBack();
  });

  const nextBtn = el('button', 'dv-btn dv-btn-primary');
  nextBtn.type = 'submit';
  nextBtn.append(document.createTextNode('Next: First Admin Client'), createIcon('arrow-right', 'dv-icon dv-icon-sm'));

  form.addEventListener('submit', (ev) => {
    ev.preventDefault();
    clear(validationArea);
    persist();

    if (state.authMode === 'Bearer') {
      const policyErr = validateBearerPolicy(
        state.bearerDefaultTokenLifetimeDays,
        state.bearerMaxTokenLifetimeDays,
        state.bearerRotationGraceMinutes
      );
      if (policyErr) {
        renderDiagnostics(validationArea, [
          {
            severity: 'error',
            code: 'InvalidBearerPolicy',
            title: 'Invalid Bearer Token Policy',
            detail: policyErr,
            remediation: 'Ensure Default Token Lifetime is less than or equal to Maximum Token Lifetime.',
          },
        ]);
        return;
      }
    }
    onNext();
  });

  const actions = el('div', 'dv-actions');
  actions.append(backBtn, nextBtn);

  form.append(modeGrid, oauthSection, bearerSection, advDetails, validationArea, actions);
  root.appendChild(form);
}

function createModeCard(
  title: string,
  badgeText: string,
  description: string,
  iconName: IconName
): HTMLButtonElement {
  const card = el('button', 'dv-mode-card');
  card.type = 'button';
  card.setAttribute('role', 'radio');
  card.setAttribute('aria-checked', 'false');

  const head = el('div', 'dv-mode-card-head');
  const titleWrap = el('span', 'dv-mode-card-title');
  titleWrap.append(createIcon(iconName), document.createTextNode(title));
  head.append(titleWrap, el('span', 'dv-badge dv-badge-info', badgeText));

  card.append(head, el('p', 'dv-mode-card-desc', description));
  return card;
}

function createCheckboxRow(checkbox: HTMLInputElement, text: string): HTMLLabelElement {
  const row = el('label', 'dv-checkbox-row');
  row.append(checkbox, el('span', undefined, text));
  return row;
}

function makeTextInput(value: string, placeholder: string, required: boolean, mono = false): HTMLInputElement {
  const input = el('input', mono ? 'dv-input dv-mono' : 'dv-input');
  input.type = 'text';
  input.value = value;
  input.placeholder = placeholder;
  input.required = required;
  return input;
}

function makeNumberInput(value: number, min: number, max: number): HTMLInputElement {
  const input = el('input', 'dv-input');
  input.type = 'number';
  input.min = String(min);
  input.max = String(max);
  input.value = String(value);
  return input;
}
