using DotVault.Server.Caching;
using DotVault.Server.Common;
using DotVault.Server.Data.Persistence;
using DotVault.Server.Data.Persistence.Entities;
using DotVault.Server.Features.Clients;

namespace DotVault.Server.Features.Contexts;

public static class ContextHandlers
{
    private const int MaxDescriptionLength = 512;

    public static async Task<Result<ContextSummaryDto>> CreateContextAsync(
        CreateContextRequest request,
        DotVaultDbContext db,
        TimeProvider clock,
        CancellationToken ct)
    {
        var normalized = InputNormalizer.NormalizeContextName(request.Name);
        if (normalized.IsFailure)
            return normalized.Error;

        if (request.Description?.Length > MaxDescriptionLength)
            return Error.Validation("InvalidDescription", $"Description must not exceed {MaxDescriptionLength} characters.");

        if (await db.FindContextByNormalizedNameAsync(normalized.Value.Normalized, ct) is not null)
            return Error.Conflict("ContextAlreadyExists", $"Context '{normalized.Value.Value}' already exists.");

        var entity = BuildContextEntity(normalized.Value, request.Description?.Trim(), clock.GetUtcNow().ToUniversalTime());
        db.AddContext(entity);
        await db.SaveChangesAsync(ct);
        return ToSummaryDto(entity);
    }

    public static async Task<ContextListResponse> ListContextsAsync(DotVaultDbContext db, CancellationToken ct)
    {
        var contexts = await db.ListContextsAsync(ct);
        return new ContextListResponse(contexts.Select(ToSummaryDto).ToList());
    }

    public static async Task<Result<ContextDetailDto>> GetContextAsync(
        string context,
        DotVaultDbContext db,
        CancellationToken ct)
    {
        var normalized = InputNormalizer.NormalizeContextName(context);
        if (normalized.IsFailure)
            return normalized.Error;

        var entity = await db.FindContextWithClientsAsync(normalized.Value.Normalized, ct);
        if (entity is null)
            return Error.NotFound("ContextNotFound", $"Context '{normalized.Value.Value}' was not found.");

        var clients = entity.Clients.Select(c => ClientHandlers.ToDto(c)).ToList();
        return new ContextDetailDto(entity.Id, entity.Name, entity.Description, entity.CreatedAtUtc, entity.UpdatedAtUtc, clients);
    }

    public static async Task<Result> DeleteContextAsync(
        string context,
        DotVaultDbContext db,
        SecretMemoryCache cache,
        CancellationToken ct)
    {
        var normalized = InputNormalizer.NormalizeContextName(context);
        if (normalized.IsFailure)
            return normalized.Error;

        var entity = await db.FindContextForUpdateAsync(normalized.Value.Normalized, ct);
        if (entity is null)
            return Error.NotFound("ContextNotFound", $"Context '{normalized.Value.Value}' was not found.");

        db.RemoveContext(entity);
        await db.SaveChangesAsync(ct);
        cache.InvalidateContext(entity.NormalizedName);
        return Result.Success();
    }

    private static VaultContext BuildContextEntity(NormalizedIdentifier id, string? description, DateTimeOffset now) => new()
    {
        Id = Guid.NewGuid(),
        Name = id.Value,
        NormalizedName = id.Normalized,
        Description = string.IsNullOrEmpty(description) ? null : description,
        CreatedAtUtc = now,
        UpdatedAtUtc = now
    };

    private static ContextSummaryDto ToSummaryDto(VaultContext x) =>
        new(x.Id, x.Name, x.Description, x.CreatedAtUtc, x.UpdatedAtUtc);
}
