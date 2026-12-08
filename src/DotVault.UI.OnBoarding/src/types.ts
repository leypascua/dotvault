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

export interface OnboardingStatusResponse {
  environmentName: string;
  configurationDirectory: string;
  tokenSource: 'File' | 'Environment' | string;
  tokenFilePath: string | null;
  callerIp: string;
  defaults: OnboardingDefaults;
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
  migrationCommandHint: string | null;
}

export interface TestOAuthRequest {
  metadataAddress: string;
  requireHttpsMetadata: boolean;
}

export interface TestOAuthResponse {
  reachable: boolean;
  issuer: string;
  jwksUri: string;
  tokenEndpoint: string | null;
}

export interface CompleteOnboardingRequest {
  database: {
    provider: string;
    connectionString: string;
  };
  oauth: {
    metadataAddress: string;
    issuer: string;
    audience: string;
    rolesClaim: string;
    adminRole: string;
    clientIdClaim: string;
    requireHttpsMetadata: boolean;
  };
  adminClient: {
    clientId: string;
    allowedIpRanges: string;
    description: string | null;
  };
  advanced: {
    cacheSecretTtlMinutes: number;
    kmsKekLifetimeDays: number;
    kmsPath: string | null;
    forwardedHeaders: {
      enabled: boolean;
      knownProxies: string[];
      knownNetworks: string[];
    };
  };
}

export interface CompleteOnboardingResponse {
  initialized: boolean;
  environmentName: string;
  envFilePath: string;
  adminClientId: string;
  restarting: boolean;
}

export interface ApiErrorPayload {
  status: number;
  title: string;
  detail: string;
  errorCode: string;
  retryAfterSeconds?: number;
}
