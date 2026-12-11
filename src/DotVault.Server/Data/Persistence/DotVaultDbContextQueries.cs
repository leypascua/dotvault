using DotVault.Server.Data.Persistence.Entities;
using Microsoft.EntityFrameworkCore;

namespace DotVault.Server.Data.Persistence;

public sealed record SecretVersionLookup(Secret Secret, SecretVersion Version);

public static class DotVaultDbContextQueries
{
    public static Task<VaultContext?> FindContextByNormalizedNameAsync(
        this DotVaultDbContext db,
        string normalizedName,
        CancellationToken ct = default) =>
        db.Contexts.AsNoTracking()
            .FirstOrDefaultAsync(x => x.NormalizedName == normalizedName, ct);

    public static Task<VaultContext?> FindContextWithClientsAsync(
        this DotVaultDbContext db,
        string normalizedName,
        CancellationToken ct = default) =>
        db.Contexts.AsNoTracking()
            .Include(x => x.Clients.OrderBy(c => c.OAuthClientId))
            .FirstOrDefaultAsync(x => x.NormalizedName == normalizedName, ct);

    public static Task<List<VaultContext>> ListContextsAsync(
        this DotVaultDbContext db,
        CancellationToken ct = default) =>
        db.Contexts.AsNoTracking()
            .OrderBy(x => x.Name)
            .ToListAsync(ct);

    public static Task<ContextClient?> FindContextClientAsync(
        this DotVaultDbContext db,
        Guid contextId,
        string oauthClientId,
        CancellationToken ct = default) =>
        db.ContextClients.AsNoTracking()
            .FirstOrDefaultAsync(x => x.ContextId == contextId && x.OAuthClientId == oauthClientId, ct);

    public static Task<ContextClient?> FindContextClientByTokenIdAsync(
        this DotVaultDbContext db,
        string tokenId,
        CancellationToken ct = default) =>
        db.ContextClients.AsNoTracking()
            .FirstOrDefaultAsync(x => x.TokenId == tokenId || x.PreviousTokenId == tokenId, ct);

    public static Task<ContextClient?> FindContextClientByIdForUpdateAsync(
        this DotVaultDbContext db,
        Guid id,
        CancellationToken ct = default) =>
        db.ContextClients.FirstOrDefaultAsync(x => x.Id == id, ct);

    public static Task<List<ContextClient>> ListContextClientsAsync(
        this DotVaultDbContext db,
        Guid contextId,
        CancellationToken ct = default) =>
        db.ContextClients.AsNoTracking()
            .Where(x => x.ContextId == contextId)
            .OrderBy(x => x.OAuthClientId)
            .ToListAsync(ct);

    public static Task<AdminClient?> FindAdminClientByClientIdAsync(
        this DotVaultDbContext db,
        string oauthClientId,
        CancellationToken ct = default) =>
        db.AdminClients.AsNoTracking()
            .FirstOrDefaultAsync(x => x.OAuthClientId == oauthClientId, ct);

    public static Task<AdminClient?> FindAdminClientByTokenIdAsync(
        this DotVaultDbContext db,
        string tokenId,
        CancellationToken ct = default) =>
        db.AdminClients.AsNoTracking()
            .FirstOrDefaultAsync(x => x.TokenId == tokenId || x.PreviousTokenId == tokenId, ct);

    public static Task<AdminClient?> FindAdminClientByIdForUpdateAsync(
        this DotVaultDbContext db,
        Guid id,
        CancellationToken ct = default) =>
        db.AdminClients.FirstOrDefaultAsync(x => x.Id == id, ct);

    public static Task<List<AdminClient>> ListAdminClientsAsync(
        this DotVaultDbContext db,
        CancellationToken ct = default) =>
        db.AdminClients.AsNoTracking()
            .OrderBy(x => x.OAuthClientId)
            .ToListAsync(ct);

    public static Task<int> CountAdminClientsAsync(
        this DotVaultDbContext db,
        CancellationToken ct = default) =>
        db.AdminClients.CountAsync(ct);

    public static Task<int> CountContextsAsync(
        this DotVaultDbContext db,
        CancellationToken ct = default) =>
        db.Contexts.CountAsync(ct);

    public static async Task<SecretVersionLookup?> FindActiveSecretWithVersionAsync(
        this DotVaultDbContext db,
        Guid contextId,
        string normalizedEnv,
        string path,
        string key,
        int? version,
        CancellationToken ct = default)
    {
        var secret = await db.Secrets.AsNoTracking()
            .FirstOrDefaultAsync(x =>
                x.ContextId == contextId &&
                x.NormalizedEnvironment == normalizedEnv &&
                x.Path == path &&
                x.Key == key &&
                x.DeletedAtUtc == null, ct);

        if (secret is null)
            return null;

        var targetVersion = version ?? secret.CurrentVersion;
        var secretVersion = await db.SecretVersions.AsNoTracking()
            .FirstOrDefaultAsync(v => v.SecretId == secret.Id && v.Version == targetVersion, ct);

        return secretVersion is null ? null : new SecretVersionLookup(secret, secretVersion);
    }

    public static Task<List<SecretVersionLookup>> ListActiveLatestSecretsAtPathAsync(
        this DotVaultDbContext db,
        Guid contextId,
        string normalizedEnv,
        string path,
        CancellationToken ct = default) =>
        db.Secrets.AsNoTracking()
            .Where(s =>
                s.ContextId == contextId &&
                s.NormalizedEnvironment == normalizedEnv &&
                s.Path == path &&
                s.DeletedAtUtc == null)
            .Join(
                db.SecretVersions.AsNoTracking(),
                s => new { SecretId = s.Id, Version = s.CurrentVersion },
                v => new { v.SecretId, v.Version },
                (s, v) => new { Secret = s, Version = v })
            .OrderBy(x => x.Secret.Key)
            .Select(x => new SecretVersionLookup(x.Secret, x.Version))
            .ToListAsync(ct);

    public static Task<Secret?> FindSecretForManagementAsync(
        this DotVaultDbContext db,
        Guid contextId,
        string normalizedEnv,
        string path,
        string key,
        CancellationToken ct = default) =>
        db.Secrets.FirstOrDefaultAsync(x =>
            x.ContextId == contextId &&
            x.NormalizedEnvironment == normalizedEnv &&
            x.Path == path &&
            x.Key == key, ct);

    public static Task<SecretVersion?> FindSecretVersionAsync(
        this DotVaultDbContext db,
        Guid secretId,
        int version,
        CancellationToken ct = default) =>
        db.SecretVersions.AsNoTracking()
            .FirstOrDefaultAsync(v => v.SecretId == secretId && v.Version == version, ct);

    public static Task<Secret?> FindSecretWithVersionsAsync(
        this DotVaultDbContext db,
        Guid contextId,
        string normalizedEnv,
        string path,
        string key,
        CancellationToken ct = default) =>
        db.Secrets.AsNoTracking()
            .Include(x => x.Versions.OrderBy(v => v.Version))
            .FirstOrDefaultAsync(x =>
                x.ContextId == contextId &&
                x.NormalizedEnvironment == normalizedEnv &&
                x.Path == path &&
                x.Key == key, ct);
}
