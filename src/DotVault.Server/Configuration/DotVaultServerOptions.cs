using DotVault.KeyManagement;
using Microsoft.Extensions.Options;

namespace DotVault.Server.Configuration;

public sealed record DotVaultBootstrapContext(string EnvironmentName, string ConfigurationDirectory);

public sealed class DotVaultServerOptions
{
    public const string SectionName = "DotVault:Server";

    public string? PathBase { get; set; }
    public DatabaseOptions Database { get; set; } = new();
    public CacheOptions Cache { get; set; } = new();
    public AuthOptions Auth { get; set; } = new();
    public KeyManagementOptions KeyManagement { get; set; } = new();
    public TransportEncryptionOptions TransportEncryption { get; set; } = new();
}

public sealed class TransportEncryptionOptions
{
    public const string ModeOptional = "Optional";
    public const string ModeRequired = "Required";

    public string Mode { get; set; } = ModeOptional;
    public int KeyRotationHours { get; set; } = 24;
    public int KeyGraceMinutes { get; set; } = 15;

    public bool IsRequired => string.Equals(Mode, ModeRequired, StringComparison.OrdinalIgnoreCase);
}

public sealed class DatabaseOptions
{
    public string Provider { get; set; } = "Sqlite";
}

public sealed class CacheOptions
{
    public int SecretTtlMinutes { get; set; } = 15;
}

public sealed class AuthOptions
{
    public const string ModeOAuth = "OAuth";
    public const string ModeBearer = "Bearer";

    public string Mode { get; set; } = ModeOAuth;
    public string? RequestHeader { get; set; }
    public OAuthOptions OAuth { get; set; } = new();
    public BearerAuthOptions Bearer { get; set; } = new();
    public ForwardedHeadersConfig ForwardedHeaders { get; set; } = new();

    public bool IsBearerMode => string.Equals(Mode, ModeBearer, StringComparison.OrdinalIgnoreCase);
    public bool IsOAuthMode => string.Equals(Mode, ModeOAuth, StringComparison.OrdinalIgnoreCase);
}

public sealed class BearerAuthOptions
{
    public int DefaultTokenLifetimeDays { get; set; } = 90;
    public int MaxTokenLifetimeDays { get; set; } = 365;
    public int DefaultRotationGraceMinutes { get; set; } = 60;
    public bool AllowSelfRotation { get; set; } = true;
}

public sealed class OAuthOptions
{
    public string MetadataAddress { get; set; } = string.Empty;
    public string Issuer { get; set; } = string.Empty;
    public string Audience { get; set; } = "dotvault-server";
    public string RolesClaim { get; set; } = "roles";
    public string AdminRole { get; set; } = "dotvault.Admin";
    public string? ClientIdClaim { get; set; }
    public bool RequireHttpsMetadata { get; set; } = true;
}

public sealed class ForwardedHeadersConfig
{
    public bool Enabled { get; set; }
    public List<string> KnownProxies { get; set; } = [];
    public List<string> KnownNetworks { get; set; } = [];
}

public sealed class KeyManagementOptions
{
    public string Type { get; set; } = "DotVault.KeyManagement.DPAPIEncodedKeyProvider,DotVault.Server";
    public int KekLifetimeDays { get; set; } = 90;
    public Dictionary<string, string?> Options { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}

public sealed class DotVaultServerOptionsValidator : IValidateOptions<DotVaultServerOptions>
{
    public const string DbConnectionStringName = "DotVault.Server.Data.Persistence.DotVaultDbContext";

    private readonly IConfiguration _configuration;
    private readonly Func<string, string?>? _getEnvironmentVariable;

    [ActivatorUtilitiesConstructor]
    public DotVaultServerOptionsValidator(IConfiguration configuration)
        : this(configuration, null)
    {
    }

    public DotVaultServerOptionsValidator(IConfiguration configuration, Func<string, string?>? getEnvironmentVariable)
    {
        _configuration = configuration;
        _getEnvironmentVariable = getEnvironmentVariable;
    }

    public ValidateOptionsResult Validate(string? name, DotVaultServerOptions options)
    {
        var failures = new List<string>();
        ValidatePathBase(options.PathBase, failures);
        ValidateDatabase(options.Database, failures);
        ValidateCache(options.Cache, failures);
        ValidateAuth(options.Auth, failures);
        ValidateKeyManagement(options.KeyManagement, failures);
        ValidateTransportEncryption(options.TransportEncryption, failures);
        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }

    private static void ValidatePathBase(string? pathBase, List<string> failures)
    {
        var normalized = SubPathHostingHelper.NormalizePathBase(pathBase);
        if (normalized.IsFailure)
            failures.Add($"DotVault:Server:PathBase is invalid: {normalized.Error.Message}");
    }

    private void ValidateDatabase(DatabaseOptions database, List<string> failures)
    {
        if (!string.Equals(database.Provider, "Sqlite", StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(database.Provider, "SqlServer", StringComparison.OrdinalIgnoreCase))
            failures.Add("DotVault:Server:Database:Provider must be 'Sqlite' or 'SqlServer'.");

        if (string.IsNullOrWhiteSpace(DatabaseConnectionStringResolver.Resolve(_configuration, database.Provider, _getEnvironmentVariable)))
            failures.Add($"ConnectionStrings:{DbConnectionStringName} is required.");
    }

    private static void ValidateCache(CacheOptions cache, List<string> failures)
    {
        if (cache.SecretTtlMinutes is < 1 or > 1440)
            failures.Add("DotVault:Server:Cache:SecretTtlMinutes must be between 1 and 1440.");
    }

    private static void ValidateAuth(AuthOptions auth, List<string> failures)
    {
        if (!auth.IsOAuthMode && !auth.IsBearerMode)
            failures.Add("DotVault:Server:Auth:Mode must be 'OAuth' or 'Bearer'.");

        var headerCheck = DotVault.Server.Auth.AuthHeaderExtractor.ValidateHeaderName(auth.RequestHeader);
        if (headerCheck.IsFailure)
            failures.Add($"DotVault:Server:Auth:RequestHeader is invalid: {headerCheck.Error.Message}");

        if (auth.IsOAuthMode)
            ValidateOAuth(auth.OAuth, failures);
        else if (auth.IsBearerMode)
            ValidateBearer(auth.Bearer, failures);
    }

    private static void ValidateOAuth(OAuthOptions oauth, List<string> failures)
    {
        RequireNonEmpty(oauth.MetadataAddress, "DotVault:Server:Auth:OAuth:MetadataAddress", failures);
        RequireNonEmpty(oauth.Issuer, "DotVault:Server:Auth:OAuth:Issuer", failures);
        RequireNonEmpty(oauth.Audience, "DotVault:Server:Auth:OAuth:Audience", failures);
        RequireNonEmpty(oauth.RolesClaim, "DotVault:Server:Auth:OAuth:RolesClaim", failures);
        RequireNonEmpty(oauth.AdminRole, "DotVault:Server:Auth:OAuth:AdminRole", failures);
    }

    private static void ValidateBearer(BearerAuthOptions bearer, List<string> failures)
    {
        if (bearer.MaxTokenLifetimeDays is < 1 or > 3650)
            failures.Add("DotVault:Server:Auth:Bearer:MaxTokenLifetimeDays must be between 1 and 3650.");

        if (bearer.DefaultTokenLifetimeDays < 1 || bearer.DefaultTokenLifetimeDays > bearer.MaxTokenLifetimeDays)
            failures.Add("DotVault:Server:Auth:Bearer:DefaultTokenLifetimeDays must be between 1 and MaxTokenLifetimeDays.");

        if (bearer.DefaultRotationGraceMinutes is < 0 or > 43200)
            failures.Add("DotVault:Server:Auth:Bearer:DefaultRotationGraceMinutes must be between 0 and 43200 (30 days).");
    }

    private static void ValidateKeyManagement(KeyManagementOptions kms, List<string> failures)
    {
        RequireNonEmpty(kms.Type, "DotVault:Server:KeyManagement:Type", failures);
        if (!string.IsNullOrWhiteSpace(kms.Type))
        {
            var resolved = Type.GetType(kms.Type, throwOnError: false);
            if (resolved is null || resolved.IsAbstract || resolved.IsInterface || !typeof(IKeyManagementProvider).IsAssignableFrom(resolved))
                failures.Add($"DotVault:Server:KeyManagement:Type '{kms.Type}' is not a valid IKeyManagementProvider.");
        }

        if (kms.KekLifetimeDays < 1)
            failures.Add("DotVault:Server:KeyManagement:KekLifetimeDays must be >= 1.");
    }

    private static void ValidateTransportEncryption(TransportEncryptionOptions transport, List<string> failures)
    {
        if (!string.Equals(transport.Mode, TransportEncryptionOptions.ModeOptional, StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(transport.Mode, TransportEncryptionOptions.ModeRequired, StringComparison.OrdinalIgnoreCase))
            failures.Add("DotVault:Server:TransportEncryption:Mode must be 'Optional' or 'Required'.");

        if (transport.KeyRotationHours is < 1 or > 720)
            failures.Add("DotVault:Server:TransportEncryption:KeyRotationHours must be between 1 and 720.");

        if (transport.KeyGraceMinutes is < 0 or > 1440)
            failures.Add("DotVault:Server:TransportEncryption:KeyGraceMinutes must be between 0 and 1440.");
    }

    private static void RequireNonEmpty(string? value, string path, List<string> failures)
    {
        if (string.IsNullOrWhiteSpace(value))
            failures.Add($"{path} is required.");
    }
}
