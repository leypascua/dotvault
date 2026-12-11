using DotVault.Server.Configuration;
using DotVault.Server.Data.Persistence;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

namespace DotVault.Server.Tests.Data;

public sealed class DatabaseSchemaVerificationTests : IDisposable
{
    private readonly string _tempDir;

    public DatabaseSchemaVerificationTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "dotvault-schema-gate-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    [Fact]
    public async Task StartAsync_ThrowsInvalidOperationException_WhenDatabaseHasPendingMigrations()
    {
        var dbPath = Path.Combine(_tempDir, "unmigrated.db");
        var conn = $"Data Source={dbPath}";
        var service = CreateVerifier(conn);

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => service.StartAsync(CancellationToken.None));
        Assert.Contains("pending migration", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("database migrate", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(dbPath, ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task StartAsync_CreatesMissingSqliteParentDirectory_BeforeCheckingMigrations()
    {
        var nestedDir = Path.Combine(_tempDir, "nested", "sqlite-dir");
        var dbPath = Path.Combine(nestedDir, "unmigrated.db");
        Assert.False(Directory.Exists(nestedDir));

        var service = CreateVerifier($"Data Source={dbPath}");
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => service.StartAsync(CancellationToken.None));

        Assert.True(Directory.Exists(nestedDir));
        Assert.Contains("pending migration", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task StartAsync_ThrowsInvalidOperationException_WhenDatabaseHasUnknownNewerMigration()
    {
        var dbPath = Path.Combine(_tempDir, "future.db");
        var conn = $"Data Source={dbPath}";
        var opts = new DbContextOptionsBuilder<SqliteDotVaultDbContext>().UseSqlite(conn).Options;
        await using (var db = new SqliteDotVaultDbContext(opts))
        {
            await db.Database.MigrateAsync();
            await db.Database.ExecuteSqlRawAsync(
                "INSERT INTO __EFMigrationsHistory (MigrationId, ProductVersion) VALUES ('20990101000000_FutureSchema', '10.0.14');");
        }

        var service = CreateVerifier(conn);
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => service.StartAsync(CancellationToken.None));
        Assert.Contains("20990101000000_FutureSchema", ex.Message);
        Assert.Contains("unknown", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task StartAsync_Succeeds_WhenDatabaseSchemaMatchesBinary()
    {
        var dbPath = Path.Combine(_tempDir, "ready.db");
        var conn = $"Data Source={dbPath}";
        var opts = new DbContextOptionsBuilder<SqliteDotVaultDbContext>().UseSqlite(conn).Options;
        await using (var db = new SqliteDotVaultDbContext(opts))
            await db.Database.MigrateAsync();

        var service = CreateVerifier(conn);
        await service.StartAsync(CancellationToken.None);
    }

    private static DatabaseSchemaVerificationHostedService CreateVerifier(string connectionString)
    {
        var services = new ServiceCollection();
        services.AddDbContext<SqliteDotVaultDbContext>(o => o.UseSqlite(connectionString));
        services.AddScoped<DotVaultDbContext>(sp => sp.GetRequiredService<SqliteDotVaultDbContext>());
        var provider = services.BuildServiceProvider();

        var options = Options.Create(new DotVaultServerOptions
        {
            Database = new DatabaseOptions { Provider = "Sqlite" }
        });

        return new DatabaseSchemaVerificationHostedService(
            provider.GetRequiredService<IServiceScopeFactory>(),
            options,
            NullLogger<DatabaseSchemaVerificationHostedService>.Instance);
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, recursive: true);
    }
}
