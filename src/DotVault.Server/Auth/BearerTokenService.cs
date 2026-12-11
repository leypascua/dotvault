using System.Security.Cryptography;
using System.Text;
using DotVault.Server.Common;
using DotVault.Server.Configuration;
using DotVault.Server.Data.Persistence.Entities;

namespace DotVault.Server.Auth;

public enum BearerTokenKind
{
    Admin,
    Context
}

public sealed record ParsedBearerToken(BearerTokenKind Kind, string TokenId, string Secret);

public sealed record IssuedBearerToken(
    string Token,
    string TokenId,
    DateTimeOffset ExpiresAtUtc,
    DateTimeOffset? PreviousTokenExpiresAtUtc);

public static class BearerTokenService
{
    public const string AdminPrefix = "dv_a_";
    public const string ContextPrefix = "dv_c_";
    private const int TokenIdBytes = 8;
    private const int SecretBytes = 32;

    public static Result<int> ResolveLifetimeDays(int? requestedDays, BearerAuthOptions options)
    {
        var effective = requestedDays ?? options.DefaultTokenLifetimeDays;
        if (effective < 1 || effective > options.MaxTokenLifetimeDays)
            return Error.Validation("InvalidTokenLifetime",
                $"Token lifetime must be between 1 and {options.MaxTokenLifetimeDays} days.");

        return Result.Success(effective);
    }

    public static Result<int> ResolveGraceMinutes(int? requestedMinutes, BearerAuthOptions options)
    {
        var effective = requestedMinutes ?? options.DefaultRotationGraceMinutes;
        if (effective < 0 || effective > 43200)
            return Error.Validation("InvalidRotationGrace",
                "Rotation grace window must be between 0 and 43200 minutes (30 days).");

        return Result.Success(effective);
    }

    public static IssuedBearerToken IssueInitialToken(
        IBearerTokenHolder holder,
        BearerTokenKind kind,
        int lifetimeDays,
        DateTimeOffset now)
    {
        var (token, tokenId, secretHash) = CreateTokenMaterial(kind);
        var expiresAt = now.AddDays(lifetimeDays);
        holder.TokenId = tokenId;
        holder.TokenHash = secretHash;
        holder.TokenExpiresAtUtc = expiresAt;
        holder.PreviousTokenId = null;
        holder.PreviousTokenHash = null;
        holder.PreviousTokenExpiresAtUtc = null;
        return new IssuedBearerToken(token, tokenId, expiresAt, null);
    }

    public static IssuedBearerToken RotateToken(
        IBearerTokenHolder holder,
        BearerTokenKind kind,
        int lifetimeDays,
        int graceMinutes,
        DateTimeOffset now)
    {
        var prevExpiry = ApplyGraceWindow(holder, graceMinutes, now);
        var (token, tokenId, secretHash) = CreateTokenMaterial(kind);
        var expiresAt = now.AddDays(lifetimeDays);
        holder.TokenId = tokenId;
        holder.TokenHash = secretHash;
        holder.TokenExpiresAtUtc = expiresAt;
        return new IssuedBearerToken(token, tokenId, expiresAt, prevExpiry);
    }

    public static bool TryParse(string? rawToken, out ParsedBearerToken? parsed)
    {
        parsed = null;
        if (string.IsNullOrWhiteSpace(rawToken))
            return false;

        var trimmed = rawToken.Trim();
        var kind = DetectKind(trimmed, out var prefixLength);
        if (kind is null)
            return false;

        var body = trimmed[prefixLength..];
        var dotIndex = body.IndexOf('.');
        if (dotIndex <= 0 || dotIndex != body.LastIndexOf('.') || dotIndex == body.Length - 1)
            return false;

        var tokenId = body[..dotIndex];
        var secret = body[(dotIndex + 1)..];
        if (!IsHexTokenId(tokenId) || secret.Length < 32 || secret.Length > 128)
            return false;

        parsed = new ParsedBearerToken(kind.Value, tokenId, secret);
        return true;
    }

    public static bool VerifyHolderToken(
        IBearerTokenHolder holder,
        ParsedBearerToken parsed,
        DateTimeOffset now)
    {
        if (MatchesSlot(holder.TokenId, holder.TokenHash, holder.TokenExpiresAtUtc, parsed, now))
            return true;

        return MatchesSlot(holder.PreviousTokenId, holder.PreviousTokenHash, holder.PreviousTokenExpiresAtUtc, parsed, now);
    }

    private static DateTimeOffset? ApplyGraceWindow(IBearerTokenHolder holder, int graceMinutes, DateTimeOffset now)
    {
        if (graceMinutes <= 0 ||
            string.IsNullOrEmpty(holder.TokenId) ||
            string.IsNullOrEmpty(holder.TokenHash) ||
            holder.TokenExpiresAtUtc is not { } currentExpiry ||
            currentExpiry <= now)
        {
            holder.PreviousTokenId = null;
            holder.PreviousTokenHash = null;
            holder.PreviousTokenExpiresAtUtc = null;
            return null;
        }

        var graceExpiry = now.AddMinutes(graceMinutes);
        var effectivePrevExpiry = graceExpiry < currentExpiry ? graceExpiry : currentExpiry;
        holder.PreviousTokenId = holder.TokenId;
        holder.PreviousTokenHash = holder.TokenHash;
        holder.PreviousTokenExpiresAtUtc = effectivePrevExpiry;
        return effectivePrevExpiry;
    }

    private static (string Token, string TokenId, string SecretHash) CreateTokenMaterial(BearerTokenKind kind)
    {
        var idBytes = RandomNumberGenerator.GetBytes(TokenIdBytes);
        var secretBytes = RandomNumberGenerator.GetBytes(SecretBytes);
        try
        {
            var tokenId = Convert.ToHexString(idBytes).ToLowerInvariant();
            var secret = Base64UrlEncode(secretBytes);
            var prefix = kind == BearerTokenKind.Admin ? AdminPrefix : ContextPrefix;
            return ($"{prefix}{tokenId}.{secret}", tokenId, ComputeSha256Hex(secret));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(idBytes);
            CryptographicOperations.ZeroMemory(secretBytes);
        }
    }

    private static bool MatchesSlot(
        string? expectedId,
        string? expectedHashHex,
        DateTimeOffset? expiresAtUtc,
        ParsedBearerToken parsed,
        DateTimeOffset now)
    {
        if (string.IsNullOrEmpty(expectedId) ||
            string.IsNullOrEmpty(expectedHashHex) ||
            expiresAtUtc is null ||
            expiresAtUtc.Value <= now ||
            !string.Equals(expectedId, parsed.TokenId, StringComparison.Ordinal))
        {
            return false;
        }

        var actualBytes = SHA256.HashData(Encoding.UTF8.GetBytes(parsed.Secret));
        byte[]? expectedBytes = null;
        try
        {
            expectedBytes = Convert.FromHexString(expectedHashHex);
            return actualBytes.Length == expectedBytes.Length &&
                   CryptographicOperations.FixedTimeEquals(actualBytes, expectedBytes);
        }
        catch (FormatException)
        {
            return false;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(actualBytes);
            if (expectedBytes is not null)
                CryptographicOperations.ZeroMemory(expectedBytes);
        }
    }

    private static BearerTokenKind? DetectKind(string token, out int prefixLength)
    {
        if (token.StartsWith(AdminPrefix, StringComparison.Ordinal))
        {
            prefixLength = AdminPrefix.Length;
            return BearerTokenKind.Admin;
        }

        if (token.StartsWith(ContextPrefix, StringComparison.Ordinal))
        {
            prefixLength = ContextPrefix.Length;
            return BearerTokenKind.Context;
        }

        prefixLength = 0;
        return null;
    }

    private static bool IsHexTokenId(string tokenId) =>
        tokenId.Length == TokenIdBytes * 2 && tokenId.All(Uri.IsHexDigit);

    private static string ComputeSha256Hex(string secret)
    {
        var bytes = Encoding.UTF8.GetBytes(secret);
        var hash = SHA256.HashData(bytes);
        try
        {
            return Convert.ToHexString(hash).ToLowerInvariant();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
            CryptographicOperations.ZeroMemory(hash);
        }
    }

    private static string Base64UrlEncode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
