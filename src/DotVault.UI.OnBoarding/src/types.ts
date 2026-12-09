export type DiagnosticSeverity = 'success' | 'info' | 'warning' | 'error';

export interface OnboardingDiagnostic {
  severity: DiagnosticSeverity;
  code: string;
  title: string;
  detail: string;
  remediation: string | null;
}

export interface OnboardingExecutionStep {
  key: string;
  title: string;
  status: 'pending' | 'running' | DiagnosticSeverity;
  detail: string;
}

export interface OnboardingDefaults {
  databaseProvider: string;
  defaultSqliteConnectionString: string;
  oauthAudience: string;
  oauthRolesClaim: string;
  oauthAdminRole: string;
  oauthClientIdClaim: string;
  oauthRequireHttpsMetadata: boolean;
  cacheSecretTtlMinutes: number;
  kmsKekLifetimeDays: number;
}

export interface OnboardingPreparationDefaults {
  oauthMetadataAddress: string | null;
  oauthIssuer: string | null;
  oauthRequireHttpsMetadata: boolean | null;
  kmsPath: string | null;
  pathBase: string | null;
  forwardedHeadersEnabled: boolean | null;
}

export interface OnboardingPreparation {
  isPrepared: boolean;
  databaseProvider: string | null;
  preparedAtUtc: string | null;
  defaults: OnboardingPreparationDefaults | null;
}

export interface OnboardingStatusResponse {
  environmentName: string;
  configurationDirectory: string;
  tokenSource: 'File' | 'Environment' | string;
  tokenFilePath: string | null;
  callerIp: string;
  defaults: OnboardingDefaults;
  allowedDatabaseProviders: string[];
  databaseProviderLocked: boolean;
  preparation: OnboardingPreparation;
}

export interface TestDatabaseRequest {
  provider: string;
  connectionString: string;
}

export interface TestDatabaseResponse {
  canConnect: boolean;
  schemaReady: boolean;
  willCreateOnInitialize: boolean;
  appliedMigrationsCount: number;
  pendingMigrations: string[];
  existingAdminClientCount: number;
  existingContextCount: number;
  migrationCommandHint: string | null;
  diagnostics: OnboardingDiagnostic[];
}

export interface TestOAuthRequest {
  metadataAddress: string;
  requireHttpsMetadata: boolean;
  expectedIssuer?: string | null;
}

export interface TestOAuthResponse {
  reachable: boolean;
  jwksReachable: boolean;
  signingKeyCount: number;
  issuer: string;
  jwksUri: string;
  tokenEndpoint: string | null;
  diagnostics: OnboardingDiagnostic[];
}

export interface OnboardingOAuthPayload {
  metadataAddress: string;
  issuer: string;
  audience: string;
  rolesClaim: string;
  adminRole: string;
  clientIdClaim: string;
  requireHttpsMetadata: boolean;
}

export interface TestClientCredentialsRequest {
  oauth: OnboardingOAuthPayload;
  clientId: string;
  clientSecret: string;
  allowedIpRanges: string;
  targetRole: 'Admin' | 'ContextClient';
  tokenEndpoint: string | null;
  scope: string | null;
}

export interface TestClientCredentialsResponse {
  overallPassed: boolean;
  tokenAcquired: boolean;
  signatureValid: boolean;
  audienceValid: boolean;
  clientIdMatched: boolean;
  ipAllowedForCaller: boolean;
  hasAdminRole: boolean;
  resolvedClientId: string | null;
  diagnostics: OnboardingDiagnostic[];
}

export interface OnboardingContextClientInput {
  clientId: string;
  allowedIpRanges: string;
}

export interface OnboardingContextInput {
  name: string;
  description: string | null;
  clients: OnboardingContextClientInput[];
}

export interface CompleteOnboardingRequest {
  database: {
    provider: string;
    connectionString: string;
  };
  oauth: OnboardingOAuthPayload;
  adminClient: {
    clientId: string;
    allowedIpRanges: string;
    description: string | null;
  };
  advanced: {
    cacheSecretTtlMinutes: number;
    kmsKekLifetimeDays: number;
    kmsPath: string | null;
    pathBase: string | null;
    forwardedHeaders: {
      enabled: boolean;
      knownProxies: string[];
      knownNetworks: string[];
    };
  };
  initialContext: OnboardingContextInput | null;
}

export interface CompleteOnboardingResponse {
  initialized: boolean;
  environmentName: string;
  envFilePath: string;
  adminClientId: string;
  restarting: boolean;
  initialContextName: string | null;
  initialContextClientCount: number;
  executedSteps: OnboardingExecutionStep[] | null;
}

export interface ApiErrorPayload {
  status: number;
  title: string;
  detail: string;
  errorCode: string;
  retryAfterSeconds?: number;
}
