using System.Text.RegularExpressions;

namespace DotVault.Server.Common;

public sealed record NormalizedIdentifier(string Value, string Normalized);

public static partial class InputNormalizer
{
    private const int MaxContextLength = 128;
    private const int MaxEnvironmentLength = 64;
    private const int MaxPathLength = 512;
    private const int MaxKeyLength = 256;

    [GeneratedRegex("^[A-Za-z0-9._-]+$", RegexOptions.CultureInvariant)]
    private static partial Regex IdentifierPattern();

    [GeneratedRegex("^[A-Za-z0-9._:-]+$", RegexOptions.CultureInvariant)]
    private static partial Regex KeyPattern();

    [GeneratedRegex("/{2,}", RegexOptions.CultureInvariant)]
    private static partial Regex RepeatedSlashPattern();

    public static Result<NormalizedIdentifier> NormalizeContextName(string? raw) =>
        NormalizeIdentifier(raw, MaxContextLength, "InvalidContextName", "Context name");

    public static Result<NormalizedIdentifier> NormalizeEnvironment(string? raw) =>
        NormalizeIdentifier(raw, MaxEnvironmentLength, "InvalidEnvironment", "Environment");

    public static Result<string> NormalizeKey(string? raw)
    {
        var trimmed = raw?.Trim();
        if (string.IsNullOrEmpty(trimmed))
            return Error.Validation("InvalidKey", "Secret key is required.");

        if (trimmed.Length > MaxKeyLength || !KeyPattern().IsMatch(trimmed))
            return Error.Validation("InvalidKey", $"Secret key must be 1-{MaxKeyLength} chars matching [A-Za-z0-9._:-].");

        return Result.Success(trimmed);
    }

    public static Result<string> NormalizePath(string? raw, bool defaultToRoot = false)
    {
        var trimmed = raw?.Trim();
        if (string.IsNullOrEmpty(trimmed))
            return defaultToRoot ? Result.Success("/") : Error.Validation("InvalidPath", "Secret path is required.");

        var canonical = CanonicalizePath(trimmed);
        return ValidateCanonicalPath(canonical);
    }

    private static Result<NormalizedIdentifier> NormalizeIdentifier(
        string? raw,
        int maxLength,
        string errorCode,
        string label)
    {
        var trimmed = raw?.Trim();
        if (string.IsNullOrEmpty(trimmed))
            return Error.Validation(errorCode, $"{label} is required.");

        if (trimmed.Length > maxLength || !IdentifierPattern().IsMatch(trimmed))
            return Error.Validation(errorCode, $"{label} must be 1-{maxLength} chars matching [A-Za-z0-9._-].");

        return new NormalizedIdentifier(trimmed, trimmed.ToUpperInvariant());
    }

    private static string CanonicalizePath(string trimmed)
    {
        var withForwardSlashes = trimmed.Replace('\\', '/');
        var withLeadingSlash = withForwardSlashes.StartsWith('/') ? withForwardSlashes : "/" + withForwardSlashes;
        var collapsed = RepeatedSlashPattern().Replace(withLeadingSlash, "/");
        return collapsed.Length > 1 ? collapsed.TrimEnd('/') : collapsed;
    }

    private static Result<string> ValidateCanonicalPath(string canonical)
    {
        if (canonical.Length > MaxPathLength)
            return Error.Validation("InvalidPath", $"Secret path must not exceed {MaxPathLength} characters.");

        if (HasUnsafePathContent(canonical))
            return Error.Validation("InvalidPath", "Secret path must not contain control characters or '.' / '..' segments.");

        return Result.Success(canonical);
    }

    private static bool HasUnsafePathContent(string canonical)
    {
        if (canonical.Any(char.IsControl))
            return true;

        var segments = canonical.Split('/', StringSplitOptions.RemoveEmptyEntries);
        return segments.Any(segment => segment is "." or "..");
    }
}
