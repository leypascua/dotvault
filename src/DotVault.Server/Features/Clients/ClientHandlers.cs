using DotVault.Server.Auth;
using DotVault.Server.Common;
using DotVault.Server.Configuration;
using DotVault.Server.Data.Persistence;
using DotVault.Server.Data.Persistence.Entities;

namespace DotVault.Server.Features.Clients;

public static class ClientHandlers
{
    private const int MaxClientIdLength = 256;

    public static async Task<Result<UpsertClientOutcome>> UpsertClientAsync(
        string context,
        UpsertClientRequest request,
        AuthOptions authOptions,
        DotVaultDbContext db,
        TimeProvider clock,
        ILogger logger,
        CancellationToken ct)
    {
        var validated = ValidateUpsertRequest(context, request, authOptions);
        if (validated.IsFailure)
            return validated.Error;

        var vaultContext = await db.FindContextByNormalizedNameAsync(validated.Value.Context.Normalized, ct);
        if (vaultContext is null)
            return Error.NotFound("ContextNotFound", $"Context '{validated.Value.Context.Value}' was not found.");

        var now = clock.GetUtcNow().ToUniversalTime();
        var outcome = await db.UpsertContextClientAsync(
            vaultContext.Id, validated.Value.ClientId, validated.Value.AllowedIpRanges, now, ct);

        string? mintedToken = null;
        if (outcome.Created && authOptions.IsBearerMode)
        {
            var issued = BearerTokenService.IssueInitialToken(outcome.Client, BearerTokenKind.Context, validated.Value.LifetimeDays, now);
            mintedToken = issued.Token;
            logger.LogInformation("Issued initial bearer token {TokenId} for context client {ClientId} in context {Context} expiring {ExpiresAtUtc:O}.",
                issued.TokenId, outcome.Client.OAuthClientId, vaultContext.Name, issued.ExpiresAtUtc);
        }

        await db.SaveChangesAsync(ct);
        return new UpsertClientOutcome(ToDto(outcome.Client, mintedToken), outcome.Created);
    }

    public static async Task<Result<RotatedBearerTokenResponse>> RotateTokenAsync(
        string context,
        string clientId,
        RotateClientTokenRequest? request,
        AuthOptions authOptions,
        DotVaultDbContext db,
        TimeProvider clock,
        ILogger logger,
        CancellationToken ct)
    {
        if (!authOptions.IsBearerMode)
            return Error.Validation("BearerAuthDisabled", "Bearer token rotation is only available when Auth:Mode is 'Bearer'.");

        var resolved = ResolveRotationParams(context, clientId, request, authOptions.Bearer);
        if (resolved.IsFailure)
            return resolved.Error;

        var vaultContext = await db.FindContextByNormalizedNameAsync(resolved.Value.Context.Normalized, ct);
        if (vaultContext is null)
            return Error.NotFound("ContextNotFound", $"Context '{resolved.Value.Context.Value}' was not found.");

        var client = await db.FindContextClientForUpdateAsync(vaultContext.Id, resolved.Value.ClientId, ct);
        if (client is null)
            return Error.NotFound("ClientNotFound", $"Client '{resolved.Value.ClientId}' was not found in context '{vaultContext.Name}'.");

        var now = clock.GetUtcNow().ToUniversalTime();
        var issued = BearerTokenService.RotateToken(client, BearerTokenKind.Context, resolved.Value.LifetimeDays, resolved.Value.GraceMinutes, now);
        client.UpdatedAtUtc = now;
        await db.SaveChangesAsync(ct);

        logger.LogInformation("Admin rotated bearer token {TokenId} for context client {ClientId} in context {Context} expiring {ExpiresAtUtc:O}.",
            issued.TokenId, client.OAuthClientId, vaultContext.Name, issued.ExpiresAtUtc);
        return new RotatedBearerTokenResponse(client.OAuthClientId, issued.Token, issued.ExpiresAtUtc, issued.PreviousTokenExpiresAtUtc);
    }

    public static async Task<Result<ContextClientListResponse>> ListClientsAsync(
        string context,
        DotVaultDbContext db,
        CancellationToken ct)
    {
        var normalizedCtx = InputNormalizer.NormalizeContextName(context);
        if (normalizedCtx.IsFailure)
            return normalizedCtx.Error;

        var vaultContext = await db.FindContextByNormalizedNameAsync(normalizedCtx.Value.Normalized, ct);
        if (vaultContext is null)
            return Error.NotFound("ContextNotFound", $"Context '{normalizedCtx.Value.Value}' was not found.");

        var clients = await db.ListContextClientsAsync(vaultContext.Id, ct);
        return new ContextClientListResponse(clients.Select(c => ToDto(c)).ToList());
    }

    public static async Task<Result> DeleteClientAsync(
        string context,
        string clientId,
        DotVaultDbContext db,
        CancellationToken ct)
    {
        var normalizedCtx = InputNormalizer.NormalizeContextName(context);
        if (normalizedCtx.IsFailure)
            return normalizedCtx.Error;

        var vaultContext = await db.FindContextByNormalizedNameAsync(normalizedCtx.Value.Normalized, ct);
        if (vaultContext is null)
            return Error.NotFound("ContextNotFound", $"Context '{normalizedCtx.Value.Value}' was not found.");

        var client = await db.FindContextClientForUpdateAsync(vaultContext.Id, clientId.Trim(), ct);
        if (client is null)
            return Error.NotFound("ClientNotFound", $"Client '{clientId}' was not found in context '{vaultContext.Name}'.");

        db.RemoveContextClient(client);
        await db.SaveChangesAsync(ct);
        return Result.Success();
    }

    public static ContextClientDto ToDto(ContextClient c, string? mintedBearerToken = null) =>
        new(c.Id, c.OAuthClientId, c.AllowedIpRanges, c.CreatedAtUtc, c.UpdatedAtUtc, c.TokenExpiresAtUtc, mintedBearerToken);

    public static Result<string> ValidateClientId(string? rawClientId)
    {
        var trimmed = rawClientId?.Trim();
        if (string.IsNullOrEmpty(trimmed) || trimmed.Length > MaxClientIdLength)
            return Error.Validation("InvalidClientId", $"ClientId must be 1-{MaxClientIdLength} non-whitespace characters.");

        return Result.Success(trimmed);
    }

    private static Result<ValidatedUpsert> ValidateUpsertRequest(
        string context,
        UpsertClientRequest request,
        AuthOptions authOptions)
    {
        var normalizedCtx = InputNormalizer.NormalizeContextName(context);
        if (normalizedCtx.IsFailure) return normalizedCtx.Error;

        var validatedClientId = ValidateClientId(request.ClientId);
        if (validatedClientId.IsFailure) return validatedClientId.Error;

        var normalizedIps = IpAllowlistMatcher.ValidateAndNormalize(request.AllowedIpRanges);
        if (normalizedIps.IsFailure) return normalizedIps.Error;

        var lifetimeDays = authOptions.IsBearerMode
            ? BearerTokenService.ResolveLifetimeDays(request.TokenLifetimeDays, authOptions.Bearer)
            : Result.Success(0);
        if (lifetimeDays.IsFailure) return lifetimeDays.Error;

        return new ValidatedUpsert(normalizedCtx.Value, validatedClientId.Value, normalizedIps.Value, lifetimeDays.Value);
    }

    private static Result<ValidatedRotation> ResolveRotationParams(
        string context,
        string clientId,
        RotateClientTokenRequest? request,
        BearerAuthOptions bearerOptions)
    {
        var normalizedCtx = InputNormalizer.NormalizeContextName(context);
        if (normalizedCtx.IsFailure) return normalizedCtx.Error;

        var validatedClientId = ValidateClientId(clientId);
        if (validatedClientId.IsFailure) return validatedClientId.Error;

        var lifetime = BearerTokenService.ResolveLifetimeDays(request?.TokenLifetimeDays, bearerOptions);
        if (lifetime.IsFailure) return lifetime.Error;

        var grace = BearerTokenService.ResolveGraceMinutes(request?.GraceMinutes, bearerOptions);
        if (grace.IsFailure) return grace.Error;

        return new ValidatedRotation(normalizedCtx.Value, validatedClientId.Value, lifetime.Value, grace.Value);
    }

    private sealed record ValidatedUpsert(NormalizedIdentifier Context, string ClientId, string AllowedIpRanges, int LifetimeDays);
    private sealed record ValidatedRotation(NormalizedIdentifier Context, string ClientId, int LifetimeDays, int GraceMinutes);
}
