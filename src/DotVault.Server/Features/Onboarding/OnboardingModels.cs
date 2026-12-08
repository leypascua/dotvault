using System.Text.Json.Serialization;

namespace DotVault.Server.Features.Onboarding;

public sealed record OnboardingDefaultsDto(
    string DatabaseProvider,
    string DefaultSqliteConnectionString,
    [property: JsonPropertyName("oauthAudience")] string OAuthAudience,
    [property: JsonPropertyName("oauthRolesClaim")] string OAuthRolesClaim,
    [property: JsonPropertyName("oauthAdminRole")] string OAuthAdminRole,
    [property: JsonPropertyName("oauthClientIdClaim")] string OAuthClientIdClaim,
    [property: JsonPropertyName("oauthRequireHttpsMetadata")] bool OAuthRequireHttpsMetadata,
    int CacheSecretTtlMinutes,
    int KmsKekLifetimeDays);

public sealed record OnboardingStatusResponse(
    string EnvironmentName,
    string ConfigurationDirectory,
    string TokenSource,
    string? TokenFilePath,
    string CallerIp,
    OnboardingDefaultsDto Defaults);

public sealed record TestDatabaseRequest(string Provider, string ConnectionString);

public sealed record TestDatabaseResponse(
    bool CanConnect,
    bool SchemaReady,
    bool WillCreateOnInitialize,
    int AppliedMigrationsCount,
    IReadOnlyList<string> PendingMigrations,
    int ExistingAdminClientCount,
    string? MigrationCommandHint);

public sealed record TestOAuthRequest(string MetadataAddress, bool RequireHttpsMetadata = true);

public sealed record TestOAuthResponse(
    bool Reachable,
    string Issuer,
    string JwksUri,
    string? TokenEndpoint);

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

public sealed record OnboardingForwardedHeadersInput(
    bool Enabled = false,
    IReadOnlyList<string>? KnownProxies = null,
    IReadOnlyList<string>? KnownNetworks = null);

public sealed record OnboardingAdvancedInput(
    int CacheSecretTtlMinutes = 15,
    int KmsKekLifetimeDays = 90,
    string? KmsPath = null,
    OnboardingForwardedHeadersInput? ForwardedHeaders = null);

public sealed record CompleteOnboardingRequest(
    OnboardingDatabaseInput Database,
    OnboardingOAuthInput OAuth,
    OnboardingAdminClientInput AdminClient,
    OnboardingAdvancedInput? Advanced = null);

public sealed record CompleteOnboardingResponse(
    bool Initialized,
    string EnvironmentName,
    string EnvFilePath,
    string AdminClientId,
    bool Restarting);
