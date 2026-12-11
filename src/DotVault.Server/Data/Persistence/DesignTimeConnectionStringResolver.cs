using DotVault.Cli.Core;
using DotVault.Server.Configuration;

namespace DotVault.Server.Data.Persistence;

public static class DesignTimeConnectionStringResolver
{
    public static string Resolve<TContext>(string[] args, string defaultConnectionString)
    {
        DevelopmentDotEnvBootstrap.LoadIfDebugDevelopment("DOTVAULT_SERVER_DEVELOPMENT_CONFIGURATION");
        return Resolve<TContext>(args, defaultConnectionString, null, null, null);
    }

    public static string Resolve<TContext>(
        string[] args,
        string defaultConnectionString,
        IReadOnlyDictionary<string, string>? processEnvironment,
        string? currentDirectory,
        string? baseDirectory)
    {
        var procEnv = processEnvironment ?? DotEnvLoader.ReadProcessEnvironment();
        var envName = ConfigurationBootstrap.ResolveEnvironmentName(procEnv);
        var fallbackDir = currentDirectory ?? Directory.GetCurrentDirectory();
        var configDir = ConfigurationBootstrap.ResolveConfigurationDirectory(envName, procEnv, fallbackDir);
        var mergedEnv = DotEnvLoader.LoadMergedEnvironment(configDir, envName, procEnv);
        var configuration = BuildConfiguration(configDir, fallbackDir, baseDirectory ?? AppContext.BaseDirectory, envName, procEnv, args);

        return TryResolveFromConfiguration<TContext>(configuration, mergedEnv)
            ?? TryResolveFromEnvironment(configuration, mergedEnv)
            ?? defaultConnectionString;
    }

    private static IConfigurationRoot BuildConfiguration(
        string configDir,
        string fallbackDir,
        string baseDir,
        string envName,
        IReadOnlyDictionary<string, string> processEnv,
        string[] args)
    {
        var appSettingsDir = ResolveAppSettingsDirectory(configDir, fallbackDir, baseDir);
        var dotEnvOnly = DotEnvLoader.LoadDotEnvOnly(configDir, envName);
        var builder = new ConfigurationBuilder()
            .AddJsonFile(Path.Combine(appSettingsDir, "appsettings.json"), optional: true, reloadOnChange: false)
            .AddJsonFile(Path.Combine(configDir, $"appsettings.{envName}.json"), optional: true, reloadOnChange: false)
            .AddInMemoryCollection(ToConfigurationPairs(dotEnvOnly))
            .AddInMemoryCollection(ToConfigurationPairs(processEnv));

        var cliPairs = ParseCommandLinePairs(args);
        if (cliPairs.Count > 0)
            builder.AddInMemoryCollection(cliPairs);

        return builder.Build();
    }

    private static string ResolveAppSettingsDirectory(string configDir, string fallbackDir, string baseDir)
    {
        if (File.Exists(Path.Combine(configDir, "appsettings.json")))
            return configDir;

        if (File.Exists(Path.Combine(fallbackDir, "appsettings.json")))
            return Path.GetFullPath(fallbackDir);

        return Path.GetFullPath(baseDir);
    }

    private static string? TryResolveFromConfiguration<TContext>(
        IConfiguration configuration,
        IReadOnlyDictionary<string, string> mergedEnv)
    {
        foreach (var name in DatabaseConnectionStringResolver.GetContextConnectionStringNames(typeof(TContext)))
        {
            var resolved = ExpandCandidate(configuration.GetConnectionString(name), mergedEnv);
            if (resolved is not null)
                return resolved;
        }

        return null;
    }

    private static string? TryResolveFromEnvironment(
        IConfiguration configuration,
        IReadOnlyDictionary<string, string> mergedEnv)
    {
        var fromConfig = ExpandCandidate(configuration[ServerEnvVars.DbConnectionString], mergedEnv);
        if (fromConfig is not null)
            return fromConfig;

        return mergedEnv.TryGetValue(ServerEnvVars.DbConnectionString, out var raw) && !string.IsNullOrWhiteSpace(raw)
            ? raw.Trim()
            : null;
    }

    private static string? ExpandCandidate(string? rawValue, IReadOnlyDictionary<string, string> mergedEnv)
    {
        if (string.IsNullOrWhiteSpace(rawValue))
            return null;

        var expanded = PlaceholderExpander.ExpandString(rawValue, mergedEnv);
        return expanded.IsSuccess && !string.IsNullOrWhiteSpace(expanded.Value)
            ? expanded.Value.Trim()
            : null;
    }

    private static IEnumerable<KeyValuePair<string, string?>> ToConfigurationPairs(
        IReadOnlyDictionary<string, string> env) =>
        env.Select(pair => new KeyValuePair<string, string?>(
            pair.Key.Replace("__", ":", StringComparison.Ordinal),
            pair.Value));

    private static List<KeyValuePair<string, string?>> ParseCommandLinePairs(string[]? args)
    {
        var pairs = new List<KeyValuePair<string, string?>>();
        if (args is null || args.Length == 0)
            return pairs;

        for (var i = 0; i < args.Length; i++)
        {
            if (TryParseInlinePair(args[i], out var inlinePair))
                pairs.Add(inlinePair);
            else if (TryParseSplitPair(args, ref i, out var splitPair))
                pairs.Add(splitPair);
        }

        return pairs;
    }

    private static bool TryParseInlinePair(string arg, out KeyValuePair<string, string?> pair)
    {
        var eq = arg.IndexOf('=');
        if (eq <= 0)
        {
            pair = default;
            return false;
        }

        var key = NormalizeArgKey(arg[..eq]);
        if (string.IsNullOrWhiteSpace(key))
        {
            pair = default;
            return false;
        }

        pair = new KeyValuePair<string, string?>(key, arg[(eq + 1)..]);
        return true;
    }

    private static bool TryParseSplitPair(string[] args, ref int index, out KeyValuePair<string, string?> pair)
    {
        var arg = args[index];
        if ((!arg.StartsWith("--", StringComparison.Ordinal) && !arg.StartsWith('/')) || index + 1 >= args.Length)
        {
            pair = default;
            return false;
        }

        var key = NormalizeArgKey(arg);
        if (string.IsNullOrWhiteSpace(key))
        {
            pair = default;
            return false;
        }

        pair = new KeyValuePair<string, string?>(key, args[++index]);
        return true;
    }

    private static string NormalizeArgKey(string rawKey)
    {
        var trimmed = rawKey.StartsWith("--", StringComparison.Ordinal)
            ? rawKey[2..]
            : rawKey.StartsWith('/') ? rawKey[1..] : rawKey;
        return trimmed.Trim().Replace("__", ":", StringComparison.Ordinal);
    }
}
