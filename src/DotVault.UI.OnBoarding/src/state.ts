import type {
  AuthMode,
  CompleteOnboardingRequest,
  OnboardingOAuthPayload,
  OnboardingStatusResponse,
  TestClientCredentialsResponse,
  TestDatabaseResponse,
  TestOAuthResponse,
} from './types';

export interface ContextClientDraft {
  clientId: string;
  allowedIpRanges: string;
  credTestResult: TestClientCredentialsResponse | null;
}

export interface WizardState {
  step: number;
  maxStepReached: number;
  completed: boolean;
  status: OnboardingStatusResponse;
  tokenVerified: boolean;
  dbProvider: string;
  dbConnectionString: string;
  dbVerified: boolean;
  dbTestResult: TestDatabaseResponse | null;
  authMode: AuthMode;
  authRequestHeader: string;
  bearerDefaultTokenLifetimeDays: number;
  bearerMaxTokenLifetimeDays: number;
  bearerRotationGraceMinutes: number;
  bearerAllowSelfRotation: boolean;
  oauthMetadataAddress: string;
  oauthIssuer: string;
  oauthAudience: string;
  oauthRolesClaim: string;
  oauthAdminRole: string;
  oauthClientIdClaim: string;
  oauthRequireHttpsMetadata: boolean;
  oauthTestResult: TestOAuthResponse | null;
  cacheSecretTtlMinutes: number;
  kmsKekLifetimeDays: number;
  kmsPath: string;
  pathBase: string;
  forwardedHeadersEnabled: boolean;
  knownProxiesText: string;
  knownNetworksText: string;
  adminClientId: string;
  adminAllowedIpRanges: string;
  adminDescription: string;
  adminCredTestResult: TestClientCredentialsResponse | null;
  includeInitialContext: boolean;
  initialContextName: string;
  initialContextDescription: string;
  initialContextClients: ContextClientDraft[];
}

const CONTEXT_NAME_RE = /^[A-Za-z0-9._-]{1,128}$/;

export function createInitialState(status: OnboardingStatusResponse): WizardState {
  const d = status.defaults;
  const prep = status.preparation;
  const prepDefaults = prep?.defaults ?? null;
  const initialProvider =
    prep?.isPrepared && prep.databaseProvider
      ? prep.databaseProvider
      : d.databaseProvider || 'Sqlite';
  const defaultIp = status.callerIp ? `${status.callerIp}/32` : '127.0.0.1/32';
  const initialAuthMode: AuthMode =
    prepDefaults?.authMode === 'Bearer' || d.authMode === 'Bearer' ? 'Bearer' : 'OAuth';
  return {
    step: 0,
    maxStepReached: 0,
    completed: false,
    status,
    tokenVerified: false,
    dbProvider: initialProvider,
    dbConnectionString: initialProvider === 'Sqlite' ? d.defaultSqliteConnectionString : '',
    dbVerified: false,
    dbTestResult: null,
    authMode: initialAuthMode,
    authRequestHeader: prepDefaults?.authRequestHeader ?? '',
    bearerDefaultTokenLifetimeDays: d.bearerDefaultTokenLifetimeDays ?? 90,
    bearerMaxTokenLifetimeDays: d.bearerMaxTokenLifetimeDays ?? 365,
    bearerRotationGraceMinutes: d.bearerRotationGraceMinutes ?? 60,
    bearerAllowSelfRotation: d.bearerAllowSelfRotation ?? true,
    oauthMetadataAddress: prepDefaults?.oauthMetadataAddress ?? '',
    oauthIssuer: prepDefaults?.oauthIssuer ?? '',
    oauthAudience: d.oauthAudience ?? 'dotvault-server',
    oauthRolesClaim: d.oauthRolesClaim ?? 'roles',
    oauthAdminRole: d.oauthAdminRole ?? 'dotvault.Admin',
    oauthClientIdClaim: d.oauthClientIdClaim ?? '',
    oauthRequireHttpsMetadata: prepDefaults?.oauthRequireHttpsMetadata ?? d.oauthRequireHttpsMetadata ?? true,
    oauthTestResult: null,
    cacheSecretTtlMinutes: d.cacheSecretTtlMinutes,
    kmsKekLifetimeDays: d.kmsKekLifetimeDays,
    kmsPath: prepDefaults?.kmsPath ?? '',
    pathBase: prepDefaults?.pathBase ?? '',
    forwardedHeadersEnabled: prepDefaults?.forwardedHeadersEnabled ?? false,
    knownProxiesText: '',
    knownNetworksText: '',
    adminClientId: '',
    adminAllowedIpRanges: defaultIp,
    adminDescription: 'Initial administrator client',
    adminCredTestResult: null,
    includeInitialContext: true,
    initialContextName: '',
    initialContextDescription: '',
    initialContextClients: [{ clientId: '', allowedIpRanges: defaultIp, credTestResult: null }],
  };
}

export function toOAuthPayload(state: WizardState): OnboardingOAuthPayload {
  return {
    metadataAddress: state.oauthMetadataAddress.trim(),
    issuer: state.oauthIssuer.trim(),
    audience: state.oauthAudience.trim(),
    rolesClaim: state.oauthRolesClaim.trim(),
    adminRole: state.oauthAdminRole.trim(),
    clientIdClaim: state.oauthClientIdClaim.trim(),
    requireHttpsMetadata: state.oauthRequireHttpsMetadata,
  };
}

export function toCompleteRequest(state: WizardState): CompleteOnboardingRequest {
  const trimmedCtx = state.initialContextName.trim();
  const initialContext =
    state.includeInitialContext && trimmedCtx.length > 0
      ? {
          name: trimmedCtx,
          description: state.initialContextDescription.trim() || null,
          clients: state.initialContextClients
            .map((c) => ({
              clientId: c.clientId.trim(),
              allowedIpRanges: c.allowedIpRanges.trim(),
            }))
            .filter((c) => c.clientId.length > 0),
        }
      : null;

  return {
    authMode: state.authMode,
    authRequestHeader: state.authRequestHeader.trim() || null,
    database: {
      provider: state.dbProvider,
      connectionString: state.dbConnectionString.trim(),
    },
    oauth: state.authMode === 'OAuth' ? toOAuthPayload(state) : null,
    bearer:
      state.authMode === 'Bearer'
        ? {
            defaultTokenLifetimeDays: state.bearerDefaultTokenLifetimeDays,
            maxTokenLifetimeDays: state.bearerMaxTokenLifetimeDays,
            defaultRotationGraceMinutes: state.bearerRotationGraceMinutes,
            allowSelfRotation: state.bearerAllowSelfRotation,
          }
        : null,
    adminClient: {
      clientId: state.adminClientId.trim(),
      allowedIpRanges: state.adminAllowedIpRanges.trim(),
      description: state.adminDescription.trim() || null,
    },
    advanced: {
      cacheSecretTtlMinutes: state.cacheSecretTtlMinutes,
      kmsKekLifetimeDays: state.kmsKekLifetimeDays,
      kmsPath: state.kmsPath.trim() || null,
      pathBase: state.pathBase.trim() || null,
      forwardedHeaders: {
        enabled: state.forwardedHeadersEnabled,
        knownProxies: splitCsv(state.knownProxiesText),
        knownNetworks: splitCsv(state.knownNetworksText),
      },
    },
    initialContext,
  };
}

export function sanitizeEnvSegment(value: string): string {
  return value.trim().toUpperCase().replace(/[.-]/g, '_');
}

export function isValidContextName(raw: string): boolean {
  return CONTEXT_NAME_RE.test(raw.trim());
}

export function validateBearerPolicy(
  defaultDays: number,
  maxDays: number,
  graceMinutes: number
): string | null {
  if (!Number.isInteger(defaultDays) || defaultDays < 1 || defaultDays > 3650) {
    return 'Default token lifetime must be between 1 and 3650 days.';
  }
  if (!Number.isInteger(maxDays) || maxDays < 1 || maxDays > 3650) {
    return 'Maximum token lifetime must be between 1 and 3650 days.';
  }
  if (defaultDays > maxDays) {
    return 'Default token lifetime cannot exceed the maximum token lifetime.';
  }
  if (!Number.isInteger(graceMinutes) || graceMinutes < 0 || graceMinutes > 43200) {
    return 'Rotation grace window must be between 0 and 43200 minutes.';
  }
  return null;
}

export function validateIpListSyntax(csv: string): string | null {
  const raw = csv.trim();
  if (!raw) return 'At least one IP address or CIDR range is required.';

  const tokens = raw.split(',').map((t) => t.trim());
  for (const token of tokens) {
    if (!token) return 'Remove empty entries around commas.';
    if (!isPlausibleIpOrCidr(token)) return `Invalid IP or CIDR entry: "${token}".`;
  }
  return null;
}

export function buildQuickStartSnippet(state: WizardState, origin: string): string | null {
  if (!state.includeInitialContext || !state.initialContextName.trim()) return null;

  const ctx = sanitizeEnvSegment(state.initialContextName);
  const env = sanitizeEnvSegment(state.status.environmentName || 'Production');
  const firstClient = state.initialContextClients.find((c) => c.clientId.trim().length > 0);
  const customHeader = state.authRequestHeader.trim();
  const headerLines = customHeader ? [`DV_${ctx}_${env}_AUTH_HEADER=${customHeader}`] : [];

  if (state.authMode === 'Bearer') {
    return [
      `# DotVault.Client environment variables for context "${state.initialContextName.trim()}" (Bearer mode)`,
      `DV_${ctx}_${env}_ENDPOINT_URL=${origin}`,
      ...headerLines,
      `DV_${ctx}_${env}_AUTH_BEARER_TOKEN=<minted-context-client-bearer-token>`,
      `# Recommended for IIS/servers: store in an encrypted .envx file and point DV_${ctx}_${env}_CONF to it via 'dotvault env apply'.`,
    ].join('\n');
  }

  const tokenUrl = state.oauthTestResult?.tokenEndpoint || 'https://<your-idp>/connect/token';
  const clientId = firstClient?.clientId.trim() || '<your-context-client-id>';

  return [
    `# DotVault.Client environment variables for context "${state.initialContextName.trim()}"`,
    `DV_${ctx}_${env}_ENDPOINT_URL=${origin}`,
    ...headerLines,
    `DV_${ctx}_${env}_OAUTH_TOKEN_URL=${tokenUrl}`,
    `DV_${ctx}_${env}_OAUTH_CLIENT_ID=${clientId}`,
    `DV_${ctx}_${env}_OAUTH_CLIENT_SECRET=<your-oauth-client-secret>`,
  ].join('\n');
}

export function maskConnectionString(raw: string): string {
  return raw.replace(/(Password|Pwd)\s*=\s*([^;]*)/gi, '$1=********');
}

function splitCsv(raw: string): string[] {
  return raw
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

function isPlausibleIpOrCidr(token: string): boolean {
  const parts = token.split('/');
  if (parts.length > 2) return false;
  const [addr, prefixStr] = parts;
  const isV4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(addr) && addr.split('.').every((n) => Number(n) <= 255);
  const isV6 = addr.includes(':') && /^[0-9a-fA-F:.]+$/.test(addr);
  if (!isV4 && !isV6) return false;
  if (prefixStr === undefined) return true;
  if (!/^\d{1,3}$/.test(prefixStr)) return false;
  const prefix = Number(prefixStr);
  return isV4 ? prefix >= 0 && prefix <= 32 : prefix >= 0 && prefix <= 128;
}
