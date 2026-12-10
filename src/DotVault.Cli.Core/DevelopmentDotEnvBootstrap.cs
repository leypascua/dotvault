#if DEBUG
using System.Text;
#endif

namespace DotVault.Cli.Core;

public static class DevelopmentDotEnvBootstrap
{
    private const string DevelopmentEnvironment = "Development";
    private const string SolutionFileName = "DotVault.slnx";

    public static string ResolveEnvironmentName(Func<string, string?>? getEnv = null)
    {
        var reader = getEnv ?? Environment.GetEnvironmentVariable;
        var aspNet = reader("ASPNETCORE_ENVIRONMENT")?.Trim();
        if (!string.IsNullOrEmpty(aspNet))
            return aspNet;

        var dotnet = reader("DOTNET_ENVIRONMENT")?.Trim();
        return !string.IsNullOrEmpty(dotnet) ? dotnet : "Production";
    }

    public static void LoadIfDebugDevelopment(string? configurationDirectoryEnvVar = null) =>
        LoadIfDebugDevelopment(
            Environment.CurrentDirectory,
            AppContext.BaseDirectory,
            Environment.GetEnvironmentVariable,
            Environment.SetEnvironmentVariable,
            configurationDirectoryEnvVar);

    public static void LoadIfDebugDevelopment(
        string currentDirectory,
        string baseDirectory,
        Func<string, string?> getEnv,
        Action<string, string> setEnv,
        string? configurationDirectoryEnvVar = null)
    {
#if DEBUG
        if (!string.Equals(ResolveEnvironmentName(getEnv), DevelopmentEnvironment, StringComparison.OrdinalIgnoreCase))
            return;

        LoadDevelopmentDotEnvFiles(currentDirectory, baseDirectory, getEnv, setEnv, configurationDirectoryEnvVar);
#endif
    }

#if DEBUG
    private static void LoadDevelopmentDotEnvFiles(
        string currentDirectory,
        string baseDirectory,
        Func<string, string?> getEnv,
        Action<string, string> setEnv,
        string? configurationDirectoryEnvVar)
    {
        var comparer = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        var values = new Dictionary<string, string>(comparer);

        foreach (var directory in CollectBaseDirectories(currentDirectory, baseDirectory, comparer))
            ApplyDirectoryFiles(directory, values);

        var configDir = ResolveOptionalConfigurationDirectory(configurationDirectoryEnvVar, getEnv, values);
        if (configDir is not null)
            ApplyDirectoryFiles(configDir, values);

        ApplyMissingProcessVariables(values, getEnv, setEnv);
    }

    private static IEnumerable<string> CollectBaseDirectories(
        string currentDirectory,
        string baseDirectory,
        StringComparer pathComparer)
    {
        var directories = new List<string>(3);
        var workspaceRoot = FindWorkspaceRoot(currentDirectory, baseDirectory, pathComparer);
        if (workspaceRoot is not null)
            directories.Add(workspaceRoot);

        AddIfNotBlank(directories, baseDirectory);
        AddIfNotBlank(directories, currentDirectory);
        return directories.Select(Path.GetFullPath).Distinct(pathComparer);
    }

    private static string? FindWorkspaceRoot(
        string currentDirectory,
        string baseDirectory,
        StringComparer pathComparer)
    {
        var starts = new List<string>(2);
        AddIfNotBlank(starts, currentDirectory);
        AddIfNotBlank(starts, baseDirectory);

        foreach (var start in starts.Select(Path.GetFullPath).Distinct(pathComparer))
        {
            var found = WalkUpForSolution(start);
            if (found is not null)
                return found;
        }

        return null;
    }

    private static string? WalkUpForSolution(string startDirectory)
    {
        var directory = new DirectoryInfo(startDirectory);
        while (directory is not null)
        {
            if (File.Exists(Path.Combine(directory.FullName, SolutionFileName)))
                return directory.FullName;

            directory = directory.Parent;
        }

        return null;
    }

    private static string? ResolveOptionalConfigurationDirectory(
        string? envVarName,
        Func<string, string?> getEnv,
        IReadOnlyDictionary<string, string> loadedValues)
    {
        if (string.IsNullOrWhiteSpace(envVarName))
            return null;

        var raw = getEnv(envVarName)?.Trim();
        if (string.IsNullOrEmpty(raw) && loadedValues.TryGetValue(envVarName, out var fromDotEnv))
            raw = fromDotEnv.Trim();

        return !string.IsNullOrEmpty(raw) && Directory.Exists(raw) ? Path.GetFullPath(raw) : null;
    }

    private static void ApplyDirectoryFiles(string directory, IDictionary<string, string> target)
    {
        ApplyFileIfExists(Path.Combine(directory, ".env"), target);
        ApplyFileIfExists(Path.Combine(directory, $".env.{DevelopmentEnvironment}"), target);
    }

    private static void ApplyFileIfExists(string filePath, IDictionary<string, string> target)
    {
        if (!File.Exists(filePath))
            return;

        foreach (var line in File.ReadLines(filePath))
        {
            if (TryParseLine(line, out var key, out var value))
                target[key] = value;
        }
    }

    private static void ApplyMissingProcessVariables(
        IReadOnlyDictionary<string, string> values,
        Func<string, string?> getEnv,
        Action<string, string> setEnv)
    {
        foreach (var (key, value) in values)
        {
            if (getEnv(key) is null)
                setEnv(key, value);
        }
    }

    private static bool TryParseLine(string rawLine, out string key, out string value)
    {
        key = string.Empty;
        value = string.Empty;
        var trimmed = rawLine.Trim();
        if (trimmed.Length == 0 || trimmed.StartsWith('#'))
            return false;

        if (trimmed.StartsWith("export ", StringComparison.Ordinal))
            trimmed = trimmed[7..].TrimStart();

        var equalsIndex = trimmed.IndexOf('=');
        if (equalsIndex <= 0)
            return false;

        key = trimmed[..equalsIndex].Trim();
        value = ParseValue(trimmed[(equalsIndex + 1)..]);
        return key.Length > 0;
    }

    private static string ParseValue(string rawValue)
    {
        var trimmed = rawValue.Trim();
        if (trimmed.Length >= 2 && trimmed[0] == '\'' && trimmed[^1] == '\'')
            return trimmed[1..^1];

        if (trimmed.Length >= 2 && trimmed[0] == '"' && trimmed[^1] == '"')
            return UnescapeDoubleQuoted(trimmed[1..^1]);

        return StripInlineComment(trimmed);
    }

    private static string StripInlineComment(string value)
    {
        for (var i = 1; i < value.Length; i++)
        {
            if (value[i] == '#' && char.IsWhiteSpace(value[i - 1]))
                return value[..i].TrimEnd();
        }

        return value;
    }

    private static string UnescapeDoubleQuoted(string inner)
    {
        var sb = new StringBuilder(inner.Length);
        for (var i = 0; i < inner.Length; i++)
        {
            if (inner[i] == '\\' && i + 1 < inner.Length)
                sb.Append(UnescapeChar(inner[++i]));
            else
                sb.Append(inner[i]);
        }

        return sb.ToString();
    }

    private static char UnescapeChar(char escaped) => escaped switch
    {
        'n' => '\n',
        'r' => '\r',
        't' => '\t',
        '"' => '"',
        '\\' => '\\',
        _ => escaped
    };

    private static void AddIfNotBlank(List<string> list, string? value)
    {
        if (!string.IsNullOrWhiteSpace(value))
            list.Add(value);
    }
#endif
}
