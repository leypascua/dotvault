namespace DotVault.Client.Internal;

internal static class DotEnvFileParser
{
    public static ClientResult<IReadOnlyDictionary<string, string>> Parse(string content, string sourceLabel)
    {
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        using var reader = new StringReader(content);
        var lineNumber = 0;

        while (reader.ReadLine() is { } rawLine)
        {
            lineNumber++;
            var parsed = ParseLine(rawLine, lineNumber, sourceLabel);
            if (parsed.IsFailure)
                return parsed.Error;

            if (parsed.Value is { } entry)
                values[entry.Key] = entry.Value;
        }

        return values;
    }

    private static ClientResult<(string Key, string Value)?> ParseLine(string rawLine, int lineNumber, string sourceLabel)
    {
        var trimmed = rawLine.Trim();
        if (trimmed.Length == 0 || trimmed[0] == '#')
            return ((string, string)?)null;

        if (trimmed.StartsWith("export ", StringComparison.Ordinal))
            trimmed = trimmed.Substring("export ".Length).TrimStart();

        var eqIndex = trimmed.IndexOf('=');
        if (eqIndex <= 0)
            return new ClientError(
                "InvalidConfFile",
                $"Invalid .env entry on line {lineNumber} in '{sourceLabel}': expected KEY=VALUE.");

        var key = trimmed.Substring(0, eqIndex).Trim();
        var rawValue = trimmed.Substring(eqIndex + 1).Trim();
        return (key, Unquote(rawValue));
    }

    private static string Unquote(string value)
    {
        if (value.Length < 2)
            return StripInlineComment(value);

        var last = value.Length - 1;
        if (value[0] == '"' && value[last] == '"')
            return UnescapeDoubleQuoted(value.Substring(1, value.Length - 2));

        if (value[0] == '\'' && value[last] == '\'')
            return value.Substring(1, value.Length - 2);

        return StripInlineComment(value);
    }

    private static string UnescapeDoubleQuoted(string value) => value
        .Replace("\\n", "\n")
        .Replace("\\r", "\r")
        .Replace("\\t", "\t")
        .Replace("\\\"", "\"")
        .Replace("\\\\", "\\");

    private static string StripInlineComment(string value)
    {
        var hashIndex = value.IndexOf(" #", StringComparison.Ordinal);
        return hashIndex >= 0 ? value.Substring(0, hashIndex).TrimEnd() : value;
    }
}
