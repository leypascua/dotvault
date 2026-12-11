namespace DotVault.Cli.Common;

public static class DotEnvParser
{
    public static Result<Dictionary<string, string>> ParseFile(string filePath)
    {
        var fullPath = Path.GetFullPath(filePath);
        if (!File.Exists(fullPath))
            return CliError.Io("FileNotFound", $"File not found: '{fullPath}'.");

        try
        {
            return Parse(File.ReadAllLines(fullPath));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return CliError.Io("FileReadFailed", $"Failed to read '{fullPath}': {ex.Message}");
        }
    }

    public static Result<Dictionary<string, string>> ParseText(string content) =>
        Parse(content.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'));

    public static Result<Dictionary<string, string>> Parse(IEnumerable<string> lines)
    {
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var lineNumber = 0;

        foreach (var rawLine in lines)
        {
            lineNumber++;
            var parsed = ParseLine(rawLine, lineNumber);
            if (parsed.IsFailure)
                return parsed.Error;

            if (parsed.Value is { } entry)
                values[entry.Key] = entry.Value;
        }

        return values;
    }

    private static Result<(string Key, string Value)?> ParseLine(string rawLine, int lineNumber)
    {
        var trimmed = rawLine.Trim();
        if (trimmed.Length == 0 || trimmed.StartsWith('#'))
            return ((string, string)?)null;

        if (trimmed.StartsWith("export ", StringComparison.Ordinal))
            trimmed = trimmed["export ".Length..].TrimStart();

        var eqIndex = trimmed.IndexOf('=');
        if (eqIndex <= 0)
            return CliError.Validation("InvalidDotEnvSyntax", $"Invalid .env entry on line {lineNumber}: expected KEY=VALUE.");

        var key = trimmed[..eqIndex].Trim();
        var rawValue = trimmed[(eqIndex + 1)..].Trim();
        return (key, Unquote(rawValue));
    }

    private static string Unquote(string value)
    {
        if (value.Length < 2)
            return StripInlineComment(value);

        if (value[0] == '"' && value[^1] == '"')
            return UnescapeDoubleQuoted(value[1..^1]);

        if (value[0] == '\'' && value[^1] == '\'')
            return value[1..^1];

        return StripInlineComment(value);
    }

    private static string UnescapeDoubleQuoted(string value) => value
        .Replace("\\n", "\n", StringComparison.Ordinal)
        .Replace("\\r", "\r", StringComparison.Ordinal)
        .Replace("\\t", "\t", StringComparison.Ordinal)
        .Replace("\\\"", "\"", StringComparison.Ordinal)
        .Replace("\\\\", "\\", StringComparison.Ordinal);

    private static string StripInlineComment(string value)
    {
        var hashIndex = value.IndexOf(" #", StringComparison.Ordinal);
        return hashIndex >= 0 ? value[..hashIndex].TrimEnd() : value;
    }
}
