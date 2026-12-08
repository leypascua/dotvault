using DotVault.Server.Auth;
using DotVault.Server.Common;
using DotVault.Server.Data.Persistence;
using DotVault.Server.Data.Persistence.Entities;

namespace DotVault.Server.Features.AdminClients;

public static class AdminClientHandlers
{
    private const int MaxClientIdLength = 256;
    private const int MaxDescriptionLength = 512;

    public static async Task<Result<AdminClientListResponse>> ListAsync(DotVaultDbContext db, CancellationToken ct)
    {
        var clients = await db.ListAdminClientsAsync(ct);
        return new AdminClientListResponse(clients.Select(ToDto).ToList());
    }

    public static async Task<Result<AdminClientDto>> CreateAsync(
        CreateAdminClientRequest request,
        DotVaultDbContext db,
        TimeProvider clock,
        CancellationToken ct)
    {
        var validated = ValidateInput(request.ClientId, request.AllowedIpRanges, request.Description);
        if (validated.IsFailure)
            return validated.Error;

        var existing = await db.FindAdminClientByClientIdAsync(validated.Value.ClientId, ct);
        if (existing is not null)
            return Error.Conflict("AdminClientAlreadyExists", $"Admin client '{validated.Value.ClientId}' already exists.");

        var now = clock.GetUtcNow().ToUniversalTime();
        var entity = new AdminClient
        {
            Id = Guid.NewGuid(),
            OAuthClientId = validated.Value.ClientId,
            AllowedIpRanges = validated.Value.AllowedIpRanges,
            Description = validated.Value.Description,
            CreatedAtUtc = now,
            UpdatedAtUtc = now
        };
        db.AddAdminClient(entity);
        await db.SaveChangesAsync(ct);
        return ToDto(entity);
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

    public static AdminClientDto ToDto(AdminClient c) =>
        new(c.Id, c.OAuthClientId, c.AllowedIpRanges, c.Description, c.CreatedAtUtc, c.UpdatedAtUtc);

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
