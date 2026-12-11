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
        if (!IsDatabaseConnectionResolved(snapshot, mergedEnv))
            return false;

        var mode = ExpandOrDefault(snapshot[AuthModeKey], mergedEnv, AuthOptions.ModeOAuth);
        if (string.Equals(mode, AuthOptions.ModeBearer, StringComparison.OrdinalIgnoreCase))
            return true;

        return IsKeyResolved(snapshot[OAuthMetadataKey], mergedEnv)
            && IsKeyResolved(snapshot[OAuthIssuerKey], mergedEnv);
    }

    private static bool IsDatabaseConnectionResolved(IConfigurationRoot snapshot, IReadOnlyDictionary<string, string> mergedEnv)
    {
        var provider = ExpandOrDefault(snapshot[DbProviderKey], mergedEnv, "Sqlite");
        foreach (var name in DatabaseConnectionStringResolver.GetConnectionStringNames(provider))
        {
            if (IsKeyResolved(snapshot.GetConnectionString(name), mergedEnv))
                return true;
        }

        return mergedEnv.TryGetValue(ServerEnvVars.DbConnectionString, out var envConn)
            && !string.IsNullOrWhiteSpace(envConn);
    }

    private static string ExpandOrDefault(string? rawValue, IReadOnlyDictionary<string, string> mergedEnv, string fallback)
    {
        if (string.IsNullOrWhiteSpace(rawValue))
            return fallback;

        var expanded = PlaceholderExpander.ExpandString(rawValue, mergedEnv);
        return expanded.IsSuccess && !string.IsNullOrWhiteSpace(expanded.Value)
            ? expanded.Value.Trim()
            : fallback;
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

    private static bool IsKeyResolved(string? rawValue, IReadOnlyDictionary<string, string> mergedEnv)
    {
        if (string.IsNullOrWhiteSpace(rawValue))
            return false;

        var expanded = PlaceholderExpander.ExpandString(rawValue, mergedEnv);
        return expanded.IsSuccess && !string.IsNullOrWhiteSpace(expanded.Value);
    }

    private static IEnumerable<KeyValuePair<string, string?>> ToPairs(IReadOnlyDictionary<string, string> env) =>
        env.Select(p => new KeyValuePair<string, string?>(p.Key.Replace("__", ":", StringComparison.Ordinal), p.Value));
}
