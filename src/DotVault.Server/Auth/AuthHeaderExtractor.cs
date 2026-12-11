using System.Text.RegularExpressions;
using DotVault.Server.Common;
using Microsoft.Extensions.Primitives;

namespace DotVault.Server.Auth;

public static partial class AuthHeaderExtractor
{
    public const string DefaultHeaderName = "Authorization";
    private const string BearerPrefix = "Bearer ";
    private const int MaxHeaderLength = 128;

    private static readonly HashSet<string> ReservedHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "Host",
        "Content-Type",
        "Content-Length",
        "Transfer-Encoding",
        "Connection",
        "Cookie",
        "Set-Cookie",
        "Accept",
        "User-Agent",
        "X-Forwarded-For",
        "X-Forwarded-Proto",
        "X-Forwarded-Prefix",
        "X-DotVault-Transport-Key",
        "X-DotVault-Setup-Token"
    };

    [GeneratedRegex("^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$", RegexOptions.CultureInvariant)]
    private static partial Regex HeaderNamePattern();

    public static Result<string?> ValidateHeaderName(string? rawHeaderName)
    {
        var trimmed = rawHeaderName?.Trim();
        if (string.IsNullOrEmpty(trimmed))
            return Result.Success<string?>(null);

        if (trimmed.Length > MaxHeaderLength || !HeaderNamePattern().IsMatch(trimmed))
            return Error.Validation("InvalidAuthRequestHeader",
                $"Header name '{trimmed}' must be 1-{MaxHeaderLength} ASCII letters, digits, or hyphens.");

        if (ReservedHeaders.Contains(trimmed))
            return Error.Validation("ReservedAuthRequestHeader",
                $"Header name '{trimmed}' is reserved and cannot be used as an authentication header.");

        return Result.Success<string?>(trimmed);
    }

    public static bool TryExtractBearerToken(
        IHeaderDictionary headers,
        string? customHeaderName,
        out string? token,
        out bool headerPresent)
    {
        if (!string.IsNullOrWhiteSpace(customHeaderName) &&
            !string.Equals(customHeaderName.Trim(), DefaultHeaderName, StringComparison.OrdinalIgnoreCase) &&
            headers.TryGetValue(customHeaderName.Trim(), out var customValues) &&
            !StringValues.IsNullOrEmpty(customValues))
        {
            headerPresent = true;
            return TryParseBearerValues(customValues, out token);
        }

        if (headers.TryGetValue(DefaultHeaderName, out var standardValues) && !StringValues.IsNullOrEmpty(standardValues))
        {
            headerPresent = true;
            return TryParseBearerValues(standardValues, out token);
        }

        token = null;
        headerPresent = false;
        return false;
    }

    private static bool TryParseBearerValues(StringValues values, out string? token)
    {
        token = null;
        if (values.Count != 1)
            return false;

        var raw = values[0]?.Trim();
        if (string.IsNullOrEmpty(raw) || !raw.StartsWith(BearerPrefix, StringComparison.OrdinalIgnoreCase))
            return false;

        var value = raw[BearerPrefix.Length..].Trim();
        if (string.IsNullOrEmpty(value) || value.Any(char.IsWhiteSpace))
            return false;

        token = value;
        return true;
    }
}
