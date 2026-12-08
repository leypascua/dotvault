import type {
  CompleteOnboardingRequest,
  OnboardingStatusResponse,
  TestDatabaseResponse,
  TestOAuthResponse,
} from './types';

export interface WizardState {
  step: number;
  status: OnboardingStatusResponse;
  tokenVerified: boolean;
  dbProvider: string;
  dbConnectionString: string;
  dbVerified: boolean;
  dbTestResult: TestDatabaseResponse | null;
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
  forwardedHeadersEnabled: boolean;
  knownProxiesText: string;
  knownNetworksText: string;
  adminClientId: string;
  adminAllowedIpRanges: string;
  adminDescription: string;
}

export function createInitialState(status: OnboardingStatusResponse): WizardState {
  const d = status.defaults;
  return {
    step: 0,
    status,
    tokenVerified: false,
    dbProvider: d.databaseProvider,
    dbConnectionString: d.databaseProvider === 'Sqlite' ? d.defaultSqliteConnectionString : '',
    dbVerified: false,
    dbTestResult: null,
    oauthMetadataAddress: '',
    oauthIssuer: '',
    oauthAudience: d.oauthAudience ?? 'dotvault-server',
    oauthRolesClaim: d.oauthRolesClaim ?? 'roles',
    oauthAdminRole: d.oauthAdminRole ?? 'dotvault.Admin',
    oauthClientIdClaim: d.oauthClientIdClaim ?? '',
    oauthRequireHttpsMetadata: d.oauthRequireHttpsMetadata ?? true,
    oauthTestResult: null,
    cacheSecretTtlMinutes: d.cacheSecretTtlMinutes,
    kmsKekLifetimeDays: d.kmsKekLifetimeDays,
    kmsPath: '',
    forwardedHeadersEnabled: false,
    knownProxiesText: '',
    knownNetworksText: '',
    adminClientId: '',
    adminAllowedIpRanges: status.callerIp ? `${status.callerIp}/32` : '127.0.0.1/32',
    adminDescription: 'Initial administrator client',
  };
}

export function toCompleteRequest(state: WizardState): CompleteOnboardingRequest {
  return {
    database: {
      provider: state.dbProvider,
      connectionString: state.dbConnectionString.trim(),
    },
    oauth: {
      metadataAddress: state.oauthMetadataAddress.trim(),
      issuer: state.oauthIssuer.trim(),
      audience: state.oauthAudience.trim(),
      rolesClaim: state.oauthRolesClaim.trim(),
      adminRole: state.oauthAdminRole.trim(),
      clientIdClaim: state.oauthClientIdClaim.trim(),
      requireHttpsMetadata: state.oauthRequireHttpsMetadata,
    },
    adminClient: {
      clientId: state.adminClientId.trim(),
      allowedIpRanges: state.adminAllowedIpRanges.trim(),
      description: state.adminDescription.trim() || null,
    },
    advanced: {
      cacheSecretTtlMinutes: state.cacheSecretTtlMinutes,
      kmsKekLifetimeDays: state.kmsKekLifetimeDays,
      kmsPath: state.kmsPath.trim() || null,
      forwardedHeaders: {
        enabled: state.forwardedHeadersEnabled,
        knownProxies: splitCsv(state.knownProxiesText),
        knownNetworks: splitCsv(state.knownNetworksText),
      },
    },
  };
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
