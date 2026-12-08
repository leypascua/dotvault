using System.Text;

namespace DotVault.Client.Internal;

internal sealed record PlaceholderExpandResult(string ExpandedValue, bool HadPlaceholders);

internal static class PlaceholderExpander
{
    public static bool ContainsPlaceholder(string? input) =>
        !string.IsNullOrEmpty(input) && input!.IndexOf("${", StringComparison.Ordinal) >= 0;

    public static ClientResult<PlaceholderExpandResult> Expand(
        string input,
        Func<string, (bool Found, string? Value)> lookup,
        bool allowMissing = false)
    {
        if (!ContainsPlaceholder(input))
            return new PlaceholderExpandResult(input, HadPlaceholders: false);

        var sb = new StringBuilder(input.Length);
        var index = 0;

        while (index < input.Length)
        {
            var start = input.IndexOf("${", index, StringComparison.Ordinal);
            if (start < 0)
            {
                sb.Append(input, index, input.Length - index);
                break;
            }

            sb.Append(input, index, start - index);
            var resolved = ResolveToken(input, start, lookup, allowMissing);
            if (resolved.IsFailure)
                return resolved.Error;

            sb.Append(resolved.Value.Replacement);
            index = resolved.Value.NextIndex;
        }

        return new PlaceholderExpandResult(sb.ToString(), HadPlaceholders: true);
    }

    private static ClientResult<(string Replacement, int NextIndex)> ResolveToken(
        string input,
        int start,
        Func<string, (bool Found, string? Value)> lookup,
        bool allowMissing)
    {
        var end = input.IndexOf('}', start + 2);
        if (end < 0)
            return new ClientError("InvalidPlaceholder", "Unclosed placeholder '${' in configuration value.");

        var token = input.Substring(start + 2, end - start - 2);
        var (key, hasDefault, defaultValue) = ParseToken(token);
        if (string.IsNullOrEmpty(key))
            return new ClientError("InvalidPlaceholder", "Empty placeholder '${}' in configuration value.");

        var (found, value) = lookup(key);
        if (found)
            return (value ?? string.Empty, end + 1);

        if (hasDefault)
            return (defaultValue, end + 1);

        if (allowMissing)
            return (input.Substring(start, end - start + 1), end + 1);

        return new ClientError("MissingSecret", $"Secret '{key}' referenced in placeholder '${{{key}}}' was not found.");
    }

    private static (string Key, bool HasDefault, string DefaultValue) ParseToken(string token)
    {
        var separatorIndex = token.IndexOf(":-", StringComparison.Ordinal);
        if (separatorIndex < 0)
            return (token.Trim(), false, string.Empty);

        var key = token.Substring(0, separatorIndex).Trim();
        var defaultValue = token.Substring(separatorIndex + 2);
        return (key, true, defaultValue);
    }
}
