using System.Text.RegularExpressions;

namespace DotVault.Cli.Common;

public static partial class CliInputNormalizer
{
    private const int MaxContextLength = 128;
    private const int MaxEnvironmentLength = 64;
    private const int MaxProfileNameLength = 64;
    private const int MaxPathLength = 512;
    private const int MaxKeyLength = 256;

    [GeneratedRegex("^[A-Za-z0-9._-]+$", RegexOptions.CultureInvariant)]
    private static partial Regex IdentifierPattern();

    [GeneratedRegex("^[A-Za-z0-9._:-]+$", RegexOptions.CultureInvariant)]
    private static partial Regex KeyPattern();

    [GeneratedRegex("^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$", RegexOptions.CultureInvariant)]
    private static partial Regex HeaderNamePattern();

    public static Result<string> NormalizeAuthHeaderName(string? raw)
    {
        var trimmed = raw?.Trim();
        if (string.IsNullOrEmpty(trimmed))
            return "Authorization";

        if (trimmed.Length > 128 || !HeaderNamePattern().IsMatch(trimmed))
            return CliError.Validation("InvalidAuthHeader", $"Auth header name '{trimmed}' must be 1-128 ASCII letters, digits, or hyphens.");

        return trimmed;
    }

    public static Result<string> NormalizeProfileName(string? raw) =>
        NormalizeIdentifier(raw, MaxProfileNameLength, "InvalidProfileName", "Profile name");

    public static Result<string> NormalizeContextName(string? raw) =>
        NormalizeIdentifier(raw, MaxContextLength, "InvalidContextName", "Context name");

    public static Result<string> NormalizeEnvironment(string? raw) =>
        NormalizeIdentifier(raw, MaxEnvironmentLength, "InvalidEnvironment", "Environment");

    public static Result<string> NormalizeKey(string? raw)
    {
        var trimmed = raw?.Trim();
        if (string.IsNullOrEmpty(trimmed) || trimmed.Length > MaxKeyLength || !KeyPattern().IsMatch(trimmed))
            return CliError.Validation("InvalidSecretKey", $"Secret key must be 1-{MaxKeyLength} chars matching [A-Za-z0-9._:-].");

        return trimmed;
    }

    public static Result<string> NormalizePath(string? raw, bool defaultToRoot)
    {
        var trimmed = raw?.Trim();
        if (string.IsNullOrEmpty(trimmed))
            return defaultToRoot
                ? "/"
                : CliError.Validation("InvalidPath", "Secret path is required.");

        var normalized = CollapseSlashes(trimmed.Replace('\\', '/'));
        if (!normalized.StartsWith('/'))
            normalized = "/" + normalized;
        if (normalized.Length > 1 && normalized.EndsWith('/'))
            normalized = normalized.TrimEnd('/');

        return ValidateNormalizedPath(normalized);
    }

    public static Result<string> NormalizeHttpUrl(string? raw, string fieldName)
    {
        var trimmed = raw?.Trim();
        if (string.IsNullOrEmpty(trimmed))
            return CliError.Validation("InvalidUrl", $"{fieldName} is required.");

        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
            return CliError.Validation("InvalidUrl", $"{fieldName} must be a valid http:// or https:// URL.");

        return trimmed.TrimEnd('/');
    }

    public static string SanitizeEnvSegment(string value) =>
        value.Trim().ToUpperInvariant().Replace('.', '_').Replace('-', '_');

    private static Result<string> NormalizeIdentifier(string? raw, int maxLength, string code, string label)
    {
        var trimmed = raw?.Trim();
        if (string.IsNullOrEmpty(trimmed) || trimmed.Length > maxLength || !IdentifierPattern().IsMatch(trimmed))
            return CliError.Validation(code, $"{label} must be 1-{maxLength} chars matching [A-Za-z0-9._-].");

        return trimmed;
    }

    private static Result<string> ValidateNormalizedPath(string normalized)
    {
        if (normalized.Length > MaxPathLength)
            return CliError.Validation("InvalidPath", $"Secret path must not exceed {MaxPathLength} characters.");

        if (normalized.Split('/', StringSplitOptions.RemoveEmptyEntries).Any(segment => segment == ".."))
            return CliError.Validation("InvalidPath", "Secret path must not contain '..' segments.");

        return normalized;
    }

    private static string CollapseSlashes(string value)
    {
        while (value.Contains("//", StringComparison.Ordinal))
            value = value.Replace("//", "/", StringComparison.Ordinal);

        return value;
    }
}
