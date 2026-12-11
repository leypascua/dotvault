using DotVault.Server.Features.Onboarding;
using Microsoft.Data.Sqlite;

namespace DotVault.Server.Configuration;

public enum DotVaultStartupMode
{
    Normal,
    Onboarding
}

public static class StartupModeResolver
{
    public const string InitializedEnvVarName = ServerEnvVars.Initialized;

    private const string DbProviderKey = $"{DotVaultServerOptions.SectionName}:Database:Provider";
    private const string AuthModeKey = $"{DotVaultServerOptions.SectionName}:Auth:Mode";
    private const string OAuthMetadataKey = $"{DotVaultServerOptions.SectionName}:Auth:OAuth:MetadataAddress";
    private const string OAuthIssuerKey = $"{DotVaultServerOptions.SectionName}:Auth:OAuth:Issuer";

    public static DotVaultStartupMode DetermineMode(
        string configDirectory,
        string environmentName,
        IReadOnlyDictionary<string, string>? processEnvironment = null,
        string? fallbackDirectory = null)
    {
        var envFilePath = Path.Combine(configDirectory, $".env.{environmentName}");
        if (File.Exists(envFilePath))
            return DotVaultStartupMode.Normal;

        var procEnv = processEnvironment ?? DotEnvLoader.ReadProcessEnvironment();
        var mergedEnv = DotEnvLoader.LoadMergedEnvironment(configDirectory, environmentName, procEnv);
        if (IsInitializedFlagSet(mergedEnv))
            return DotVaultStartupMode.Normal;

        return AreRequiredSettingsResolved(configDirectory, fallbackDirectory, environmentName, procEnv, mergedEnv)
            ? DotVaultStartupMode.Normal
            : DotVaultStartupMode.Onboarding;
    }

    private static bool IsInitializedFlagSet(IReadOnlyDictionary<string, string> env) =>
        env.TryGetValue(InitializedEnvVarName, out var raw) &&
        string.Equals(raw.Trim(), "true", StringComparison.OrdinalIgnoreCase);

    private static bool AreRequiredSettingsResolved(
        string configDirectory,
        string? fallbackDirectory,
        string environmentName,
        IReadOnlyDictionary<string, string> processEnv,
        IReadOnlyDictionary<string, string> mergedEnv)
    {
        var snapshot = BuildSnapshot(configDirectory, fallbackDirectory, environmentName, processEnv);
        var provider = ResolveSettingOrDefault(snapshot[DbProviderKey], ServerEnvVars.DbProvider, mergedEnv, "Sqlite");
        var dbConnection = ResolveDatabaseConnectionString(snapshot, provider, mergedEnv);
        if (dbConnection is null)
            return false;

        if (string.Equals(provider, "Sqlite", StringComparison.OrdinalIgnoreCase) && !IsSqliteReadyForNormalMode(dbConnection))
            return false;

        var mode = ResolveSettingOrDefault(snapshot[AuthModeKey], ServerEnvVars.AuthMode, mergedEnv, AuthOptions.ModeOAuth);
        if (string.Equals(mode, AuthOptions.ModeBearer, StringComparison.OrdinalIgnoreCase))
            return true;

        return IsKeyResolved(snapshot[OAuthMetadataKey], mergedEnv)
            && IsKeyResolved(snapshot[OAuthIssuerKey], mergedEnv);
    }

    private static string ResolveSettingOrDefault(
        string? rawValue,
        string envVarFallback,
        IReadOnlyDictionary<string, string> mergedEnv,
        string fallback)
    {
        var expanded = ExpandNonEmpty(rawValue, mergedEnv);
        if (expanded is not null)
            return expanded;

        return mergedEnv.TryGetValue(envVarFallback, out var envValue) && !string.IsNullOrWhiteSpace(envValue)
            ? envValue.Trim()
            : fallback;
    }

    private static string? ResolveDatabaseConnectionString(
        IConfigurationRoot snapshot,
        string provider,
        IReadOnlyDictionary<string, string> mergedEnv)
    {
        foreach (var name in DatabaseConnectionStringResolver.GetConnectionStringNames(provider))
        {
            var expanded = ExpandNonEmpty(snapshot.GetConnectionString(name), mergedEnv);
            if (expanded is not null)
                return expanded;
        }

        return mergedEnv.TryGetValue(ServerEnvVars.DbConnectionString, out var envConn) && !string.IsNullOrWhiteSpace(envConn)
            ? envConn.Trim()
            : null;
    }

    private static bool IsSqliteReadyForNormalMode(string connectionString)
    {
        try
        {
            var builder = new SqliteConnectionStringBuilder(connectionString);
            var dataSource = builder.DataSource?.Trim();
            if (builder.Mode == SqliteOpenMode.Memory || string.Equals(dataSource, ":memory:", StringComparison.OrdinalIgnoreCase))
                return true;

            if (string.IsNullOrWhiteSpace(dataSource))
                return false;

            return OnboardingDatabaseValidator.IsExistingNonEmptySqliteFile(Path.GetFullPath(dataSource));
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
    }

    private static string? ExpandNonEmpty(string? rawValue, IReadOnlyDictionary<string, string> mergedEnv)
    {
        if (string.IsNullOrWhiteSpace(rawValue))
            return null;

        var expanded = PlaceholderExpander.ExpandString(rawValue, mergedEnv);
        return expanded.IsSuccess && !string.IsNullOrWhiteSpace(expanded.Value)
            ? expanded.Value.Trim()
            : null;
    }

    private static IConfigurationRoot BuildSnapshot(
        string configDirectory,
        string? fallbackDirectory,
        string environmentName,
        IReadOnlyDictionary<string, string> processEnv)
    {
        var appSettingsDir = ConfigurationBootstrap.ResolveAppSettingsDirectory(configDirectory, fallbackDirectory);
        var dotEnvOnly = DotEnvLoader.LoadDotEnvOnly(configDirectory, environmentName);
        var builder = new ConfigurationBuilder()
            .AddJsonFile(Path.Combine(appSettingsDir, "appsettings.json"), optional: true, reloadOnChange: false)
            .AddJsonFile(Path.Combine(configDirectory, $"appsettings.{environmentName}.json"), optional: true, reloadOnChange: false)
            .AddInMemoryCollection(ToPairs(dotEnvOnly))
            .AddInMemoryCollection(ToPairs(processEnv));
        return builder.Build();
    }

    private static bool IsKeyResolved(string? rawValue, IReadOnlyDictionary<string, string> mergedEnv) =>
        ExpandNonEmpty(rawValue, mergedEnv) is not null;

    private static IEnumerable<KeyValuePair<string, string?>> ToPairs(IReadOnlyDictionary<string, string> env) =>
        env.Select(p => new KeyValuePair<string, string?>(p.Key.Replace("__", ":", StringComparison.Ordinal), p.Value));
}
