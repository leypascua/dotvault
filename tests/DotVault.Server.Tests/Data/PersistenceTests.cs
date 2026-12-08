using DotVault.Server.Data.Persistence;
using DotVault.Server.Data.Persistence.Entities;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Xunit;

namespace DotVault.Server.Tests.Data;

public sealed class PersistenceTests
{
    [Fact]
    public async Task SqliteMigration_AppliesCleanlyAndEnforcesConstraintsAndQueries()
    {
        await using var conn = new SqliteConnection("Data Source=:memory:");
        await conn.OpenAsync();
        var options = new DbContextOptionsBuilder<SqliteDotVaultDbContext>().UseSqlite(conn).Options;

        await using var db = new SqliteDotVaultDbContext(options);
        await db.Database.MigrateAsync();

        var now = new DateTimeOffset(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);
        var context = new VaultContext
        {
            Id = Guid.NewGuid(),
            Name = "GreeNova.OpsBackend",
            NormalizedName = "GREENOVA.OPSBACKEND",
            CreatedAtUtc = now,
            UpdatedAtUtc = now
        };
        db.AddContext(context);
        await db.SaveChangesAsync();

        var clientInsert = await db.UpsertContextClientAsync(context.Id, "ops-svc", "10.0.0.0/24", now);
        await db.SaveChangesAsync();
        Assert.True(clientInsert.Created);

        var clientUpdate = await db.UpsertContextClientAsync(context.Id, "ops-svc", "10.0.0.0/24,::1", now.AddMinutes(1));
        await db.SaveChangesAsync();
        Assert.False(clientUpdate.Created);
        Assert.Equal("10.0.0.0/24,::1", clientUpdate.Client.AllowedIpRanges);

        var secret = new Secret
        {
            Id = Guid.NewGuid(),
            ContextId = context.Id,
            Environment = "Production",
            NormalizedEnvironment = "PRODUCTION",
            Path = "/ConnectionStrings",
            Key = "MainDb",
            CurrentVersion = 1,
            CreatedAtUtc = now,
            UpdatedAtUtc = now
        };
        var v1 = new SecretVersion
        {
            Id = Guid.NewGuid(),
            SecretId = secret.Id,
            Version = 1,
            KekId = "kek-1",
            WrappedDek = [1, 2, 3],
            Ciphertext = [4, 5, 6],
            CreatedAtUtc = now
        };
        db.AddSecretWithVersion(secret, v1);
        await db.SaveChangesAsync();

        var v2 = new SecretVersion
        {
            Id = Guid.NewGuid(),
            SecretId = secret.Id,
            Version = 2,
            KekId = "kek-1",
            WrappedDek = [7, 8, 9],
            Ciphertext = [10, 11, 12],
            CreatedAtUtc = now.AddMinutes(5)
        };
        db.AppendSecretVersion(secret, v2, now.AddMinutes(5));
        await db.SaveChangesAsync();

        var latest = await db.FindActiveSecretWithVersionAsync(context.Id, "PRODUCTION", "/ConnectionStrings", "MainDb", null);
        Assert.NotNull(latest);
        Assert.Equal(2, latest.Version.Version);

        var historical = await db.FindActiveSecretWithVersionAsync(context.Id, "PRODUCTION", "/ConnectionStrings", "MainDb", 1);
        Assert.NotNull(historical);
        Assert.Equal(1, historical.Version.Version);

        var pathRows = await db.ListActiveLatestSecretsAtPathAsync(context.Id, "PRODUCTION", "/ConnectionStrings");
        Assert.Single(pathRows);
        Assert.Equal(2, pathRows[0].Version.Version);

        var updated = await db.UpdateVersionWrappedDekAsync(v2.Id, "kek-2", [99, 100], now.AddDays(91));
        await db.SaveChangesAsync();
        Assert.True(updated);

        var afterRewrap = await db.FindActiveSecretWithVersionAsync(context.Id, "PRODUCTION", "/ConnectionStrings", "MainDb", 2);
        Assert.Equal("kek-2", afterRewrap!.Version.KekId);
        Assert.Equal(now.AddDays(91), afterRewrap.Version.RewrappedAtUtc);

        db.SoftDeleteSecret(secret, now.AddDays(92));
        await db.SaveChangesAsync();
        Assert.Null(await db.FindActiveSecretWithVersionAsync(context.Id, "PRODUCTION", "/ConnectionStrings", "MainDb", null));
        Assert.Empty(await db.ListActiveLatestSecretsAtPathAsync(context.Id, "PRODUCTION", "/ConnectionStrings"));
    }

    [Fact]
    public async Task CascadeDeleteContext_RemovesClientsSecretsAndVersions()
    {
        await using var conn = new SqliteConnection("Data Source=:memory:");
        await conn.OpenAsync();
        var options = new DbContextOptionsBuilder<SqliteDotVaultDbContext>().UseSqlite(conn).Options;

        await using var db = new SqliteDotVaultDbContext(options);
        await db.Database.MigrateAsync();

        var now = DateTimeOffset.UtcNow;
        var context = new VaultContext { Id = Guid.NewGuid(), Name = "App", NormalizedName = "APP", CreatedAtUtc = now, UpdatedAtUtc = now };
        db.AddContext(context);
        await db.UpsertContextClientAsync(context.Id, "client-1", "127.0.0.1", now);
        var secret = new Secret { Id = Guid.NewGuid(), ContextId = context.Id, Environment = "Dev", NormalizedEnvironment = "DEV", Path = "/", Key = "K", CurrentVersion = 1, CreatedAtUtc = now, UpdatedAtUtc = now };
        db.AddSecretWithVersion(secret, new SecretVersion { Id = Guid.NewGuid(), SecretId = secret.Id, Version = 1, KekId = "k", WrappedDek = [1], Ciphertext = [2], CreatedAtUtc = now });
        await db.SaveChangesAsync();

        db.RemoveContext(context);
        await db.SaveChangesAsync();

        Assert.Empty(await db.Contexts.ToListAsync());
        Assert.Empty(await db.ContextClients.ToListAsync());
        Assert.Empty(await db.Secrets.ToListAsync());
        Assert.Empty(await db.SecretVersions.ToListAsync());
    }
}
