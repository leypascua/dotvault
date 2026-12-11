using System.Data.Common;
using DotVault.Server.Configuration;
using DotVault.Server.Features.Onboarding;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace DotVault.Server.Data.Persistence;

public sealed class DatabaseSchemaVerificationHostedService(
    IServiceScopeFactory scopeFactory,
    IOptions<DotVaultServerOptions> serverOptions,
    ILogger<DatabaseSchemaVerificationHostedService> logger) : IHostedService
{
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        var provider = serverOptions.Value.Database.Provider;
        await using var scope = scopeFactory.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<DotVaultDbContext>();
        await VerifySchemaAsync(db, provider, cancellationToken);
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    private async Task VerifySchemaAsync(DotVaultDbContext db, string provider, CancellationToken ct)
    {
        await EnsureReachableAsync(db, provider, ct);

        var known = db.Database.GetMigrations().ToList();
        var applied = (await db.Database.GetAppliedMigrationsAsync(ct)).ToList();
        var pending = known.Except(applied, StringComparer.Ordinal).ToList();
        var unknown = applied.Except(known, StringComparer.Ordinal).ToList();

        EnsureNoPendingMigrations(provider, pending);
        EnsureNoUnknownMigrations(provider, unknown);

        logger.LogInformation(
            "Verified {DatabaseProvider} database schema compatibility ({AppliedCount} migration(s) applied).",
            provider,
            applied.Count);
    }

    private async Task EnsureReachableAsync(DotVaultDbContext db, string provider, CancellationToken ct)
    {
        try
        {
            if (string.Equals(provider, "Sqlite", StringComparison.OrdinalIgnoreCase))
                OnboardingDatabaseValidator.EnsureSqliteDirectoryIfPersistent(db.Database.GetConnectionString());

            await db.Database.OpenConnectionAsync(ct);
            await db.Database.CloseConnectionAsync();
        }
        catch (Exception ex) when (ex is DbException or OperationCanceledException or InvalidOperationException or IOException or UnauthorizedAccessException)
        {
            logger.LogCritical(
                "DotVault.Server startup aborted: unable to connect to the configured {DatabaseProvider} database.",
                provider);
            throw new InvalidOperationException(
                $"Database schema verification failed: unable to connect to the configured {provider} database.", ex);
        }
    }

    private void EnsureNoPendingMigrations(string provider, List<string> pending)
    {
        if (pending.Count == 0)
            return;

        var list = string.Join(", ", pending);
        logger.LogCritical(
            "DotVault.Server startup aborted: {DatabaseProvider} database has {PendingCount} pending migration(s) ({PendingMigrations}). Run 'DotVault.Server database migrate' with a DDL-privileged account.",
            provider, pending.Count, list);
        throw new InvalidOperationException(
            $"Incompatible database schema: {pending.Count} pending migration(s) for {provider} ({list}). Run 'DotVault.Server database migrate' with a DDL-privileged account before starting DotVault.Server.");
    }

    private void EnsureNoUnknownMigrations(string provider, List<string> unknown)
    {
        if (unknown.Count == 0)
            return;

        var list = string.Join(", ", unknown);
        logger.LogCritical(
            "DotVault.Server startup aborted: {DatabaseProvider} database contains {UnknownCount} migration(s) newer than this binary ({UnknownMigrations}).",
            provider, unknown.Count, list);
        throw new InvalidOperationException(
            $"Incompatible database schema: {provider} database contains {unknown.Count} migration(s) unknown to this DotVault.Server binary ({list}). Deploy a compatible version.");
    }
}
