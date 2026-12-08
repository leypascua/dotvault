using System.Text.RegularExpressions;

namespace DotVault.Client.Internal;

internal sealed record NormalizedIdentifier(string Value, string Normalized);

internal static class ClientInputNormalizer
{
    private const int MaxContextLength = 128;
    private const int MaxEnvironmentLength = 64;
    private const int MaxPathLength = 512;
    private const int MaxKeyLength = 256;

    private static readonly Regex IdentifierPattern = new("^[A-Za-z0-9._-]+$", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly Regex KeyPattern = new("^[A-Za-z0-9._:-]+$", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly Regex RepeatedSlashPattern = new("/{2,}", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    public static ClientResult<NormalizedIdentifier> NormalizeContextName(string? raw) =>
        NormalizeIdentifier(raw, MaxContextLength, "InvalidContextName", "Context name");

    public static ClientResult<NormalizedIdentifier> NormalizeEnvironment(string? raw) =>
        NormalizeIdentifier(raw, MaxEnvironmentLength, "InvalidEnvironment", "Environment");

    public static ClientResult<string> NormalizeKey(string? raw)
    {
        var trimmed = raw?.Trim();
        if (string.IsNullOrEmpty(trimmed))
            return new ClientError("InvalidKey", "Secret key is required.");

        if (trimmed!.Length > MaxKeyLength || !KeyPattern.IsMatch(trimmed))
            return new ClientError("InvalidKey", $"Secret key must be 1-{MaxKeyLength} chars matching [A-Za-z0-9._:-].");

        return trimmed;
    }

    public static ClientResult<string> NormalizePath(string? raw, bool defaultToRoot = true)
    {
        var trimmed = raw?.Trim();
        if (string.IsNullOrEmpty(trimmed))
            return defaultToRoot
                ? ClientResult<string>.Success("/")
                : new ClientError("InvalidPath", "Secret path is required.");

        var canonical = CanonicalizePath(trimmed!);
        return ValidateCanonicalPath(canonical);
    }

    private static ClientResult<NormalizedIdentifier> NormalizeIdentifier(
        string? raw,
        int maxLength,
        string errorCode,
        string label)
    {
        var trimmed = raw?.Trim();
        if (string.IsNullOrEmpty(trimmed))
            return new ClientError(errorCode, $"{label} is required.");

        if (trimmed!.Length > maxLength || !IdentifierPattern.IsMatch(trimmed))
            return new ClientError(errorCode, $"{label} must be 1-{maxLength} chars matching [A-Za-z0-9._-].");

        return new NormalizedIdentifier(trimmed, trimmed.ToUpperInvariant());
    }

    private static string CanonicalizePath(string trimmed)
    {
        var withForwardSlashes = trimmed.Replace('\\', '/');
        var withLeadingSlash = withForwardSlashes.StartsWith("/", StringComparison.Ordinal)
            ? withForwardSlashes
            : "/" + withForwardSlashes;
        var collapsed = RepeatedSlashPattern.Replace(withLeadingSlash, "/");
        return collapsed.Length > 1 ? collapsed.TrimEnd('/') : collapsed;
    }

    private static ClientResult<string> ValidateCanonicalPath(string canonical)
    {
        if (canonical.Length > MaxPathLength)
            return new ClientError("InvalidPath", $"Secret path must not exceed {MaxPathLength} characters.");

        if (HasUnsafePathContent(canonical))
            return new ClientError("InvalidPath", "Secret path must not contain control characters or '.' / '..' segments.");

        return canonical;
    }

    private static bool HasUnsafePathContent(string canonical)
    {
        if (canonical.Any(char.IsControl))
            return true;

        var segments = canonical.Split(new[] { '/' }, StringSplitOptions.RemoveEmptyEntries);
        return segments.Any(segment => segment is "." or "..");
    }
}
