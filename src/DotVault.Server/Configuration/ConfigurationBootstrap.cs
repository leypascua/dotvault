using Microsoft.Extensions.Configuration.CommandLine;
using Microsoft.Extensions.Options;

namespace DotVault.Server.Configuration;

public static class ConfigurationBootstrap
{
    public static string ResolveEnvironmentName(IReadOnlyDictionary<string, string>? processEnvironment = null)
    {
        var env = processEnvironment ?? DotEnvLoader.ReadProcessEnvironment();
        if (TryGetNonEmpty(env, "ASPNETCORE_ENVIRONMENT", out var aspNetEnv))
            return aspNetEnv;

        if (TryGetNonEmpty(env, "DOTNET_ENVIRONMENT", out var dotnetEnv))
            return dotnetEnv;

        return "Production";
    }

    public static string ResolveConfigurationDirectory(
        string environmentName,
        IReadOnlyDictionary<string, string>? processEnvironment = null,
        string? fallbackDirectory = null)
    {
        var env = processEnvironment ?? DotEnvLoader.ReadProcessEnvironment();
        var envVarName = $"DOTVAULT_SERVER_{environmentName.ToUpperInvariant()}_CONFIGURATION";
        if (!TryGetNonEmpty(env, envVarName, out var configuredDir))
            return Path.GetFullPath(fallbackDirectory ?? AppContext.BaseDirectory);

        if (!Directory.Exists(configuredDir))
            throw new DirectoryNotFoundException($"Configured directory from '{envVarName}' does not exist: {configuredDir}");

        return Path.GetFullPath(configuredDir);
    }

    public static DotVaultBootstrapContext ConfigureDotVaultConfiguration(
        this IConfigurationBuilder configurationBuilder,
        IReadOnlyDictionary<string, string>? processEnvironment = null,
        string? fallbackDirectory = null)
    {
        var procEnv = processEnvironment ?? DotEnvLoader.ReadProcessEnvironment();
        var envName = ResolveEnvironmentName(procEnv);
        var configDir = ResolveConfigurationDirectory(envName, procEnv, fallbackDirectory);
        var mergedEnv = DotEnvLoader.LoadMergedEnvironment(configDir, envName, procEnv);

        ApplyLayeredSources(configurationBuilder, configDir, fallbackDirectory, envName, procEnv);
        ApplyExpandedPlaceholders(configurationBuilder, mergedEnv);
        return new DotVaultBootstrapContext(envName, configDir);
    }

    public static IServiceCollection AddDotVaultOptions(
        this IServiceCollection services,
        IConfiguration configuration,
        DotVaultBootstrapContext bootstrapContext)
    {
        services.AddSingleton(bootstrapContext);
        services.AddSingleton<IValidateOptions<DotVaultServerOptions>, DotVaultServerOptionsValidator>();
        services.AddOptions<DotVaultServerOptions>()
            .Bind(configuration.GetSection(DotVaultServerOptions.SectionName))
            .ValidateOnStart();
        return services;
    }

    private static void ApplyLayeredSources(
        IConfigurationBuilder builder,
        string configDir,
        string? fallbackDirectory,
        string envName,
        IReadOnlyDictionary<string, string> processEnv)
    {
        var hostSources = builder.Sources.OfType<ChainedConfigurationSource>().ToList();
        var cliSources = builder.Sources.OfType<CommandLineConfigurationSource>().ToList();
        var dotEnvOnly = DotEnvLoader.LoadDotEnvOnly(configDir, envName);
        var appSettingsDir = ResolveAppSettingsDirectory(configDir, fallbackDirectory);

        builder.Sources.Clear();
        hostSources.ForEach(builder.Sources.Add);
        builder.AddJsonFile(Path.Combine(appSettingsDir, "appsettings.json"), optional: true, reloadOnChange: false);
        builder.AddJsonFile(Path.Combine(configDir, $"appsettings.{envName}.json"), optional: true, reloadOnChange: false);
        builder.AddInMemoryCollection(ToConfigurationPairs(dotEnvOnly));
        builder.AddInMemoryCollection(ToConfigurationPairs(processEnv));
        cliSources.ForEach(builder.Sources.Add);
    }

    internal static string ResolveAppSettingsDirectory(string configDir, string? fallbackDirectory)
    {
        if (File.Exists(Path.Combine(configDir, "appsettings.json")) || string.IsNullOrWhiteSpace(fallbackDirectory))
            return configDir;

        return Path.GetFullPath(fallbackDirectory);
    }

    private static void ApplyExpandedPlaceholders(
        IConfigurationBuilder builder,
        IReadOnlyDictionary<string, string> mergedEnv)
    {
        var snapshot = builder.Build();
        var expansion = PlaceholderExpander.ExpandAll(snapshot.AsEnumerable(), mergedEnv);
        if (expansion.IsFailure)
            throw new InvalidOperationException(expansion.Error.Message);

        if (expansion.Value.Count > 0)
            builder.AddInMemoryCollection(expansion.Value);
    }

    private static IEnumerable<KeyValuePair<string, string?>> ToConfigurationPairs(
        IReadOnlyDictionary<string, string> env) =>
        env.Select(pair => new KeyValuePair<string, string?>(
            pair.Key.Replace("__", ":", StringComparison.Ordinal),
            pair.Value));

    private static bool TryGetNonEmpty(IReadOnlyDictionary<string, string> env, string key, out string value)
    {
        if (env.TryGetValue(key, out var raw) && !string.IsNullOrWhiteSpace(raw))
        {
            value = raw.Trim();
            return true;
        }

        value = string.Empty;
        return false;
    }
}
