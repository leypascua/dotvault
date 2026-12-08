using System.Text;

namespace DotVault.Server.Configuration;

public static class DotEnvLoader
{
    public static Dictionary<string, string> LoadMergedEnvironment(
        string configDirectory,
        string environmentName,
        IReadOnlyDictionary<string, string>? processEnvironment = null)
    {
        var merged = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        ApplyFileIfExists(Path.Combine(configDirectory, ".env"), merged);
        ApplyFileIfExists(Path.Combine(configDirectory, $".env.{environmentName}"), merged);
        ApplyProcessEnvironment(processEnvironment ?? ReadProcessEnvironment(), merged);
        return merged;
    }

    public static Dictionary<string, string> LoadDotEnvOnly(string configDirectory, string environmentName)
    {
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        ApplyFileIfExists(Path.Combine(configDirectory, ".env"), values);
        ApplyFileIfExists(Path.Combine(configDirectory, $".env.{environmentName}"), values);
        return values;
    }

    public static Dictionary<string, string> Parse(IEnumerable<string> lines)
    {
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var rawLine in lines)
        {
            if (TryParseLine(rawLine, out var key, out var value))
                values[key] = value;
        }

        return values;
    }

    public static IReadOnlyDictionary<string, string> ReadProcessEnvironment()
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (System.Collections.DictionaryEntry entry in Environment.GetEnvironmentVariables())
        {
            if (entry.Key is string key && entry.Value is string value)
                result[key] = value;
        }

        return result;
    }

    private static void ApplyFileIfExists(string filePath, Dictionary<string, string> target)
    {
        if (!File.Exists(filePath))
            return;

        foreach (var (key, value) in Parse(File.ReadLines(filePath)))
            target[key] = value;
    }

    private static void ApplyProcessEnvironment(
        IReadOnlyDictionary<string, string> source,
        Dictionary<string, string> target)
    {
        foreach (var (key, value) in source)
            target[key] = value;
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
        if (trimmed.Length < 2)
            return trimmed;

        if (trimmed[0] == '\'' && trimmed[^1] == '\'')
            return trimmed[1..^1];

        if (trimmed[0] == '"' && trimmed[^1] == '"')
            return UnescapeDoubleQuoted(trimmed[1..^1]);

        return trimmed;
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
}
