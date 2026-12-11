using DotVault.Server.Auth;
using DotVault.Server.Common;
using DotVault.Server.Configuration;
using DotVault.Server.Data.Persistence;
using DotVault.Server.Data.Persistence.Entities;
using DotVault.Server.Features.Clients;

namespace DotVault.Server.Features.AdminClients;

public static class AdminClientHandlers
{
    private const int MaxClientIdLength = 256;
    private const int MaxDescriptionLength = 512;

    public static async Task<Result<AdminClientListResponse>> ListAsync(DotVaultDbContext db, CancellationToken ct)
    {
        var clients = await db.ListAdminClientsAsync(ct);
        return new AdminClientListResponse(clients.Select(c => ToDto(c)).ToList());
    }

    public static async Task<Result<AdminClientDto>> CreateAsync(
        CreateAdminClientRequest request,
        AuthOptions authOptions,
        DotVaultDbContext db,
        TimeProvider clock,
        ILogger logger,
        CancellationToken ct)
    {
        var validated = ValidateInput(request.ClientId, request.AllowedIpRanges, request.Description);
        if (validated.IsFailure)
            return validated.Error;

        var lifetime = authOptions.IsBearerMode
            ? BearerTokenService.ResolveLifetimeDays(request.TokenLifetimeDays, authOptions.Bearer)
            : Result.Success(0);
        if (lifetime.IsFailure)
            return lifetime.Error;

        var existing = await db.FindAdminClientByClientIdAsync(validated.Value.ClientId, ct);
        if (existing is not null)
            return Error.Conflict("AdminClientAlreadyExists", $"Admin client '{validated.Value.ClientId}' already exists.");

        var now = clock.GetUtcNow().ToUniversalTime();
        var entity = BuildEntity(validated.Value, now);
        var mintedToken = MintInitialTokenIfBearer(entity, authOptions, lifetime.Value, now, logger);
        db.AddAdminClient(entity);
        await db.SaveChangesAsync(ct);
        return ToDto(entity, mintedToken);
    }

    public static async Task<Result<RotatedBearerTokenResponse>> RotateTokenAsync(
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

        var lifetime = BearerTokenService.ResolveLifetimeDays(request?.TokenLifetimeDays, authOptions.Bearer);
        if (lifetime.IsFailure) return lifetime.Error;

        var grace = BearerTokenService.ResolveGraceMinutes(request?.GraceMinutes, authOptions.Bearer);
        if (grace.IsFailure) return grace.Error;

        var entity = await db.FindAdminClientForUpdateAsync(clientId.Trim(), ct);
        if (entity is null)
            return Error.NotFound("AdminClientNotFound", $"Admin client '{clientId.Trim()}' was not found.");

        var now = clock.GetUtcNow().ToUniversalTime();
        var issued = BearerTokenService.RotateToken(entity, BearerTokenKind.Admin, lifetime.Value, grace.Value, now);
        entity.UpdatedAtUtc = now;
        await db.SaveChangesAsync(ct);

        logger.LogInformation("Rotated bearer token {TokenId} for admin client {ClientId} expiring {ExpiresAtUtc:O}.",
            issued.TokenId, entity.OAuthClientId, issued.ExpiresAtUtc);
        return new RotatedBearerTokenResponse(entity.OAuthClientId, issued.Token, issued.ExpiresAtUtc, issued.PreviousTokenExpiresAtUtc);
    }

    public static async Task<Result<AdminClientDto>> UpdateAsync(
        string clientId,
        UpdateAdminClientRequest request,
        DotVaultDbContext db,
        TimeProvider clock,
        CancellationToken ct)
    {
        var validated = ValidateInput(clientId, request.AllowedIpRanges, request.Description);
        if (validated.IsFailure)
            return validated.Error;

        var entity = await db.FindAdminClientForUpdateAsync(validated.Value.ClientId, ct);
        if (entity is null)
            return Error.NotFound("AdminClientNotFound", $"Admin client '{validated.Value.ClientId}' was not found.");

        entity.AllowedIpRanges = validated.Value.AllowedIpRanges;
        entity.Description = validated.Value.Description;
        entity.UpdatedAtUtc = clock.GetUtcNow().ToUniversalTime();
        await db.SaveChangesAsync(ct);
        return ToDto(entity);
    }

    public static async Task<Result> DeleteAsync(
        string clientId,
        bool callerHasAdminRole,
        DotVaultDbContext db,
        CancellationToken ct)
    {
        var trimmed = clientId.Trim();
        var entity = await db.FindAdminClientForUpdateAsync(trimmed, ct);
        if (entity is null)
            return Error.NotFound("AdminClientNotFound", $"Admin client '{trimmed}' was not found.");

        if (!callerHasAdminRole && await db.CountAdminClientsAsync(ct) <= 1)
            return Error.Conflict(
                "CannotDeleteLastAdminClient",
                "Cannot delete the last remaining admin client while authenticating solely as an admin client.");

        db.RemoveAdminClient(entity);
        await db.SaveChangesAsync(ct);
        return Result.Success();
    }

    public static Result<ValidatedAdminClientInput> ValidateInput(
        string? rawClientId,
        string? rawAllowedIpRanges,
        string? rawDescription)
    {
        var clientId = ValidateClientId(rawClientId);
        if (clientId.IsFailure)
            return clientId.Error;

        var ipRanges = IpAllowlistMatcher.ValidateAndNormalize(rawAllowedIpRanges);
        if (ipRanges.IsFailure)
            return ipRanges.Error;

        var description = ValidateDescription(rawDescription);
        if (description.IsFailure)
            return description.Error;

        return new ValidatedAdminClientInput(clientId.Value, ipRanges.Value, description.Value);
    }

    public static AdminClientDto ToDto(AdminClient c, string? mintedBearerToken = null) =>
        new(c.Id, c.OAuthClientId, c.AllowedIpRanges, c.Description, c.CreatedAtUtc, c.UpdatedAtUtc, c.TokenExpiresAtUtc, mintedBearerToken);

    private static AdminClient BuildEntity(ValidatedAdminClientInput input, DateTimeOffset now) => new()
    {
        Id = Guid.NewGuid(),
        OAuthClientId = input.ClientId,
        AllowedIpRanges = input.AllowedIpRanges,
        Description = input.Description,
        CreatedAtUtc = now,
        UpdatedAtUtc = now
    };

    private static string? MintInitialTokenIfBearer(
        AdminClient entity,
        AuthOptions authOptions,
        int lifetimeDays,
        DateTimeOffset now,
        ILogger logger)
    {
        if (!authOptions.IsBearerMode)
            return null;

        var issued = BearerTokenService.IssueInitialToken(entity, BearerTokenKind.Admin, lifetimeDays, now);
        logger.LogInformation("Issued initial bearer token {TokenId} for admin client {ClientId} expiring {ExpiresAtUtc:O}.",
            issued.TokenId, entity.OAuthClientId, issued.ExpiresAtUtc);
        return issued.Token;
    }

    private static Result<string> ValidateClientId(string? rawClientId)
    {
        var trimmed = rawClientId?.Trim();
        if (string.IsNullOrEmpty(trimmed) || trimmed.Length > MaxClientIdLength || trimmed.Any(char.IsControl))
            return Error.Validation("InvalidClientId", $"ClientId must be 1-{MaxClientIdLength} printable characters.");

        return Result.Success(trimmed);
    }

    private static Result<string?> ValidateDescription(string? rawDescription)
    {
        var trimmed = rawDescription?.Trim();
        if (string.IsNullOrEmpty(trimmed))
            return Result.Success<string?>(null);

        if (trimmed.Length > MaxDescriptionLength || trimmed.Any(char.IsControl))
            return Error.Validation("InvalidDescription", $"Description must be <= {MaxDescriptionLength} printable characters.");

        return Result.Success<string?>(trimmed);
    }
}

public sealed record ValidatedAdminClientInput(string ClientId, string AllowedIpRanges, string? Description);
