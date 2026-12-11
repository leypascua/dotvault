using System.Text.Json.Serialization;

namespace DotVault.Server.Features.Onboarding;

public static class DiagnosticSeverity
{
    public const string Success = "success";
    public const string Info = "info";
    public const string Warning = "warning";
    public const string Error = "error";
}

public sealed record OnboardingDiagnostic(
    string Severity,
    string Code,
    string Title,
    string Detail,
    string? Remediation = null);

public sealed record OnboardingExecutionStep(
    string Key,
    string Title,
    string Status,
    string Detail);

public sealed record OnboardingDefaultsDto(
    string DatabaseProvider,
    string DefaultSqliteConnectionString,
    [property: JsonPropertyName("oauthAudience")] string OAuthAudience,
    [property: JsonPropertyName("oauthRolesClaim")] string OAuthRolesClaim,
    [property: JsonPropertyName("oauthAdminRole")] string OAuthAdminRole,
    [property: JsonPropertyName("oauthClientIdClaim")] string OAuthClientIdClaim,
    [property: JsonPropertyName("oauthRequireHttpsMetadata")] bool OAuthRequireHttpsMetadata,
    int CacheSecretTtlMinutes,
    int KmsKekLifetimeDays,
    string AuthMode = "OAuth",
    int BearerDefaultTokenLifetimeDays = 90,
    int BearerMaxTokenLifetimeDays = 365,
    int BearerRotationGraceMinutes = 60,
    bool BearerAllowSelfRotation = true);

public sealed record OnboardingPreparationDefaultsDto(
    [property: JsonPropertyName("oauthMetadataAddress")] string? OAuthMetadataAddress,
    [property: JsonPropertyName("oauthIssuer")] string? OAuthIssuer,
    [property: JsonPropertyName("oauthRequireHttpsMetadata")] bool? OAuthRequireHttpsMetadata,
    string? KmsPath,
    string? PathBase,
    bool? ForwardedHeadersEnabled,
    string? AuthMode = null,
    string? AuthRequestHeader = null);

public sealed record OnboardingPreparationDto(
    bool IsPrepared,
    string? DatabaseProvider,
    DateTimeOffset? PreparedAtUtc,
    OnboardingPreparationDefaultsDto? Defaults);

public sealed record OnboardingStatusResponse(
    string EnvironmentName,
    string ConfigurationDirectory,
    string TokenSource,
    string? TokenFilePath,
    string CallerIp,
    OnboardingDefaultsDto Defaults,
    IReadOnlyList<string> AllowedDatabaseProviders,
    bool DatabaseProviderLocked,
    OnboardingPreparationDto Preparation);

public sealed record TestDatabaseRequest(string Provider, string ConnectionString);

public sealed record TestDatabaseResponse(
    bool CanConnect,
    bool SchemaReady,
    bool WillCreateOnInitialize,
    int AppliedMigrationsCount,
    IReadOnlyList<string> PendingMigrations,
    int ExistingAdminClientCount,
    int ExistingContextCount,
    string? MigrationCommandHint,
    IReadOnlyList<OnboardingDiagnostic> Diagnostics);

public sealed record TestOAuthRequest(
    string MetadataAddress,
    bool RequireHttpsMetadata = true,
    string? ExpectedIssuer = null);

public sealed record TestOAuthResponse(
    bool Reachable,
    bool JwksReachable,
    int SigningKeyCount,
    string Issuer,
    string JwksUri,
    string? TokenEndpoint,
    IReadOnlyList<OnboardingDiagnostic> Diagnostics);

public sealed record TestClientCredentialsRequest(
    OnboardingOAuthInput OAuth,
    string ClientId,
    string ClientSecret,
    string AllowedIpRanges,
    string TargetRole = "Admin",
    string? TokenEndpoint = null,
    string? Scope = null);

public sealed record TestClientCredentialsResponse(
    bool OverallPassed,
    bool TokenAcquired,
    bool SignatureValid,
    bool AudienceValid,
    bool ClientIdMatched,
    bool IpAllowedForCaller,
    bool HasAdminRole,
    string? ResolvedClientId,
    IReadOnlyList<OnboardingDiagnostic> Diagnostics);

public sealed record OnboardingDatabaseInput(string Provider, string ConnectionString);

public sealed record OnboardingOAuthInput(
    string MetadataAddress,
    string Issuer,
    string? Audience = null,
    string? RolesClaim = null,
    string? AdminRole = null,
    string? ClientIdClaim = null,
    bool RequireHttpsMetadata = true);

public sealed record OnboardingAdminClientInput(
    string ClientId,
    string AllowedIpRanges,
    string? Description = null);

public sealed record OnboardingContextClientInput(
    string ClientId,
    string AllowedIpRanges);

public sealed record OnboardingContextInput(
    string Name,
    string? Description = null,
    IReadOnlyList<OnboardingContextClientInput>? Clients = null);

public sealed record OnboardingForwardedHeadersInput(
    bool Enabled = false,
    IReadOnlyList<string>? KnownProxies = null,
    IReadOnlyList<string>? KnownNetworks = null);

public sealed record OnboardingAdvancedInput(
    int CacheSecretTtlMinutes = 15,
    int KmsKekLifetimeDays = 90,
    string? KmsPath = null,
    OnboardingForwardedHeadersInput? ForwardedHeaders = null,
    string? PathBase = null);

public sealed record OnboardingBearerInput(
    int DefaultTokenLifetimeDays = 90,
    int MaxTokenLifetimeDays = 365,
    int DefaultRotationGraceMinutes = 60,
    bool AllowSelfRotation = true);

public sealed record OnboardingIssuedTokenDto(
    string ClientId,
    string BearerToken,
    DateTimeOffset TokenExpiresAtUtc);

public sealed record CompleteOnboardingRequest(
    OnboardingDatabaseInput Database,
    OnboardingOAuthInput? OAuth,
    OnboardingAdminClientInput AdminClient,
    OnboardingAdvancedInput? Advanced = null,
    OnboardingContextInput? InitialContext = null,
    string? AuthMode = null,
    string? AuthRequestHeader = null,
    OnboardingBearerInput? Bearer = null);

public sealed record CompleteOnboardingResponse(
    bool Initialized,
    string EnvironmentName,
    string EnvFilePath,
    string AdminClientId,
    bool Restarting,
    string? InitialContextName = null,
    int InitialContextClientCount = 0,
    IReadOnlyList<OnboardingExecutionStep>? ExecutedSteps = null,
    string AuthMode = "OAuth",
    string? AuthRequestHeader = null,
    string? AdminBearerToken = null,
    DateTimeOffset? AdminBearerTokenExpiresAtUtc = null,
    IReadOnlyList<OnboardingIssuedTokenDto>? InitialContextClientTokens = null);
