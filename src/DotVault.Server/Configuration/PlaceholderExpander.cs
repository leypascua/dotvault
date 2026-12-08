using System.Text.RegularExpressions;
using DotVault.Server.Common;

namespace DotVault.Server.Configuration;

public static partial class PlaceholderExpander
{
    [GeneratedRegex(@"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-(.*?))?\}", RegexOptions.CultureInvariant)]
    private static partial Regex PlaceholderPattern();

    public static Result<string> ExpandString(string input, IReadOnlyDictionary<string, string> environment)
    {
        var missing = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var expanded = ExpandWithTracking(input, environment, missing);
        return missing.Count == 0
            ? Result.Success(expanded)
            : BuildMissingVariablesError(missing);
    }

    public static Result<Dictionary<string, string?>> ExpandAll(
        IEnumerable<KeyValuePair<string, string?>> entries,
        IReadOnlyDictionary<string, string> environment)
    {
        var missing = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var expanded = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);

        foreach (var (key, value) in entries)
        {
            if (value is null || !value.Contains("${", StringComparison.Ordinal))
                continue;

            expanded[key] = ExpandWithTracking(value, environment, missing);
        }

        return missing.Count == 0
            ? Result.Success(expanded)
            : BuildMissingVariablesError<Dictionary<string, string?>>(missing);
    }

    private static string ExpandWithTracking(
        string input,
        IReadOnlyDictionary<string, string> environment,
        HashSet<string> missing) =>
        PlaceholderPattern().Replace(input, match => ResolveMatch(match, environment, missing));

    private static string ResolveMatch(
        Match match,
        IReadOnlyDictionary<string, string> environment,
        HashSet<string> missing)
    {
        var variableName = match.Groups[1].Value;
        var hasDefault = match.Groups[2].Success;
        if (environment.TryGetValue(variableName, out var resolved) && !string.IsNullOrEmpty(resolved))
            return resolved;

        if (hasDefault)
            return match.Groups[2].Value;

        missing.Add(variableName);
        return match.Value;
    }

    private static Result<string> BuildMissingVariablesError(HashSet<string> missing) =>
        BuildMissingVariablesError<string>(missing);

    private static Result<T> BuildMissingVariablesError<T>(HashSet<string> missing)
    {
        var ordered = string.Join(", ", missing.OrderBy(name => name, StringComparer.OrdinalIgnoreCase));
        return Error.Validation("MissingEnvironmentVariables", $"Unresolved configuration placeholder(s): {ordered}");
    }
}
