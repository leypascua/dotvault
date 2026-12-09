using DotVault.Server.Data.Persistence.Entities;
using Microsoft.EntityFrameworkCore;

namespace DotVault.Server.Data.Persistence;

public sealed record ClientUpsertOutcome(ContextClient Client, bool Created);

public static class DotVaultDbContextCommands
{
    public static void AddContext(this DotVaultDbContext db, VaultContext context) =>
        db.Contexts.Add(context);

    public static async Task<VaultContext> UpsertContextAsync(
        this DotVaultDbContext db,
        string name,
        string normalizedName,
        string? description,
        DateTimeOffset now,
        CancellationToken ct = default)
    {
        var existing = await db.FindContextForUpdateAsync(normalizedName, ct);
        if (existing is not null)
        {
            if (!string.IsNullOrWhiteSpace(description))
                existing.Description = description;
            existing.UpdatedAtUtc = now;
            return existing;
        }

        var created = new VaultContext
        {
            Id = Guid.NewGuid(),
            Name = name,
            NormalizedName = normalizedName,
            Description = string.IsNullOrWhiteSpace(description) ? null : description,
            CreatedAtUtc = now,
            UpdatedAtUtc = now
        };
        db.Contexts.Add(created);
        return created;
    }

    public static Task<VaultContext?> FindContextForUpdateAsync(
        this DotVaultDbContext db,
        string normalizedName,
        CancellationToken ct = default) =>
        db.Contexts.FirstOrDefaultAsync(x => x.NormalizedName == normalizedName, ct);

    public static void RemoveContext(this DotVaultDbContext db, VaultContext context) =>
        db.Contexts.Remove(context);

    public static async Task<ClientUpsertOutcome> UpsertContextClientAsync(
        this DotVaultDbContext db,
        Guid contextId,
        string oauthClientId,
        string allowedIpRanges,
        DateTimeOffset now,
        CancellationToken ct = default)
    {
        var existing = await db.ContextClients
            .FirstOrDefaultAsync(x => x.ContextId == contextId && x.OAuthClientId == oauthClientId, ct);

        if (existing is not null)
        {
            existing.AllowedIpRanges = allowedIpRanges;
            existing.UpdatedAtUtc = now;
            return new ClientUpsertOutcome(existing, Created: false);
        }

        var created = new ContextClient
        {
            Id = Guid.NewGuid(),
            ContextId = contextId,
            OAuthClientId = oauthClientId,
            AllowedIpRanges = allowedIpRanges,
            CreatedAtUtc = now,
            UpdatedAtUtc = now
        };
        db.ContextClients.Add(created);
        return new ClientUpsertOutcome(created, Created: true);
    }

    public static Task<ContextClient?> FindContextClientForUpdateAsync(
        this DotVaultDbContext db,
        Guid contextId,
        string oauthClientId,
        CancellationToken ct = default) =>
        db.ContextClients.FirstOrDefaultAsync(x => x.ContextId == contextId && x.OAuthClientId == oauthClientId, ct);

    public static void RemoveContextClient(this DotVaultDbContext db, ContextClient client) =>
        db.ContextClients.Remove(client);

    public static void AddAdminClient(this DotVaultDbContext db, AdminClient client) =>
        db.AdminClients.Add(client);

    public static Task<AdminClient?> FindAdminClientForUpdateAsync(
        this DotVaultDbContext db,
        string oauthClientId,
        CancellationToken ct = default) =>
        db.AdminClients.FirstOrDefaultAsync(x => x.OAuthClientId == oauthClientId, ct);

    public static async Task<AdminClient> UpsertAdminClientAsync(
        this DotVaultDbContext db,
        string oauthClientId,
        string allowedIpRanges,
        string? description,
        DateTimeOffset now,
        CancellationToken ct = default)
    {
        var existing = await db.FindAdminClientForUpdateAsync(oauthClientId, ct);
        if (existing is not null)
        {
            existing.AllowedIpRanges = allowedIpRanges;
            existing.Description = description;
            existing.UpdatedAtUtc = now;
            return existing;
        }

        var created = new AdminClient
        {
            Id = Guid.NewGuid(),
            OAuthClientId = oauthClientId,
            AllowedIpRanges = allowedIpRanges,
            Description = description,
            CreatedAtUtc = now,
            UpdatedAtUtc = now
        };
        db.AdminClients.Add(created);
        return created;
    }

    public static void RemoveAdminClient(this DotVaultDbContext db, AdminClient client) =>
        db.AdminClients.Remove(client);

    public static void AddSecretWithVersion(this DotVaultDbContext db, Secret secret, SecretVersion version)
    {
        db.Secrets.Add(secret);
        db.SecretVersions.Add(version);
    }

    public static void AppendSecretVersion(
        this DotVaultDbContext db,
        Secret secret,
        SecretVersion version,
        DateTimeOffset now)
    {
        secret.CurrentVersion = version.Version;
        secret.UpdatedAtUtc = now;
        db.SecretVersions.Add(version);
    }

    public static async Task<bool> UpdateVersionWrappedDekAsync(
        this DotVaultDbContext db,
        Guid versionId,
        string newKekId,
        byte[] newWrappedDek,
        DateTimeOffset now,
        CancellationToken ct = default)
    {
        var tracked = await db.SecretVersions.FirstOrDefaultAsync(v => v.Id == versionId, ct);
        if (tracked is null)
            return false;

        tracked.KekId = newKekId;
        tracked.WrappedDek = newWrappedDek;
        tracked.RewrappedAtUtc = now;
        return true;
    }

    public static void SoftDeleteSecret(this DotVaultDbContext db, Secret secret, DateTimeOffset now)
    {
        secret.DeletedAtUtc = now;
        secret.UpdatedAtUtc = now;
    }

    public static void RecoverSecret(this DotVaultDbContext db, Secret secret, DateTimeOffset now)
    {
        secret.DeletedAtUtc = null;
        secret.UpdatedAtUtc = now;
    }

    public static void PurgeSecret(this DotVaultDbContext db, Secret secret) =>
        db.Secrets.Remove(secret);
}
