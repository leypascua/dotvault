using DotVault.Server.Auth;
using DotVault.Server.Common;
using DotVault.Server.Data.Persistence;
using DotVault.Server.Data.Persistence.Entities;

namespace DotVault.Server.Features.Clients;

public static class ClientHandlers
{
    private const int MaxClientIdLength = 256;

    public static async Task<Result<UpsertClientOutcome>> UpsertClientAsync(
        string context,
        UpsertClientRequest request,
        DotVaultDbContext db,
        TimeProvider clock,
        CancellationToken ct)
    {
        var normalizedCtx = InputNormalizer.NormalizeContextName(context);
        if (normalizedCtx.IsFailure)
            return normalizedCtx.Error;

        var validatedClientId = ValidateClientId(request.ClientId);
        if (validatedClientId.IsFailure)
            return validatedClientId.Error;

        var normalizedIps = IpAllowlistMatcher.ValidateAndNormalize(request.AllowedIpRanges);
        if (normalizedIps.IsFailure)
            return normalizedIps.Error;

        var vaultContext = await db.FindContextByNormalizedNameAsync(normalizedCtx.Value.Normalized, ct);
        if (vaultContext is null)
            return Error.NotFound("ContextNotFound", $"Context '{normalizedCtx.Value.Value}' was not found.");

        var outcome = await db.UpsertContextClientAsync(
            vaultContext.Id, validatedClientId.Value, normalizedIps.Value, clock.GetUtcNow().ToUniversalTime(), ct);
        await db.SaveChangesAsync(ct);
        return new UpsertClientOutcome(ToDto(outcome.Client), outcome.Created);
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
        return new ContextClientListResponse(clients.Select(ToDto).ToList());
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

    public static ContextClientDto ToDto(ContextClient c) =>
        new(c.Id, c.OAuthClientId, c.AllowedIpRanges, c.CreatedAtUtc, c.UpdatedAtUtc);

    private static Result<string> ValidateClientId(string? rawClientId)
    {
        var trimmed = rawClientId?.Trim();
        if (string.IsNullOrEmpty(trimmed) || trimmed.Length > MaxClientIdLength)
            return Error.Validation("InvalidClientId", $"ClientId must be 1-{MaxClientIdLength} non-whitespace characters.");

        return Result.Success(trimmed);
    }
}
