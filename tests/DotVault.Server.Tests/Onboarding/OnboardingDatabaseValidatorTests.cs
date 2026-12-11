using DotVault.Server.Data.Persistence;
using DotVault.Server.Features.Onboarding;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Xunit;

namespace DotVault.Server.Tests.Onboarding;

public sealed class OnboardingDatabaseValidatorTests : IDisposable
{
    private readonly string _tempDir;

    public OnboardingDatabaseValidatorTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "dotvault-onboard-db-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    [Fact]
    public async Task InitializeNewSqliteAsync_CreatesMissingParentDirectoryAndMigrates()
    {
        var nestedDir = Path.Combine(_tempDir, "missing", "nested");
        var dbPath = Path.Combine(nestedDir, "dotvault.db");
        var conn = $"Data Source={dbPath}";

        var result = await OnboardingDatabaseValidator.InitializeNewSqliteAsync(conn, CancellationToken.None);

        Assert.True(result.IsSuccess);
        Assert.True(Directory.Exists(nestedDir));
        Assert.True(File.Exists(dbPath));
        Assert.True(new FileInfo(dbPath).Length > 0);
        Assert.Empty(await GetPendingMigrationsAsync(conn));
    }

    [Fact]
    public async Task InitializeNewSqliteAsync_MigratesEmptyZeroByteSqliteFile()
    {
        var dbPath = Path.Combine(_tempDir, "empty.db");
        File.WriteAllBytes(dbPath, []);
        var conn = $"Data Source={dbPath}";

        var result = await OnboardingDatabaseValidator.InitializeNewSqliteAsync(conn, CancellationToken.None);

        Assert.True(result.IsSuccess);
        Assert.True(File.Exists(dbPath));
        Assert.True(new FileInfo(dbPath).Length > 0);
        Assert.Empty(await GetPendingMigrationsAsync(conn));
    }

    [Fact]
    public async Task InitializeNewSqliteAsync_RejectsExistingNonEmptySqliteFile()
    {
        var dbPath = Path.Combine(_tempDir, "existing.db");
        var conn = $"Data Source={dbPath}";
        await using (var sqlite = new SqliteConnection(conn))
        {
            await sqlite.OpenAsync();
            await using var cmd = sqlite.CreateCommand();
            cmd.CommandText = "CREATE TABLE ExistingTable (Id INTEGER PRIMARY KEY);";
            await cmd.ExecuteNonQueryAsync();
        }

        var result = await OnboardingDatabaseValidator.InitializeNewSqliteAsync(conn, CancellationToken.None);

        Assert.True(result.IsFailure);
        Assert.Equal("DatabaseMigrationsPending", result.Error.Code);
    }

    private static async Task<List<string>> GetPendingMigrationsAsync(string connectionString)
    {
        var opts = new DbContextOptionsBuilder<SqliteDotVaultDbContext>().UseSqlite(connectionString).Options;
        await using var db = new SqliteDotVaultDbContext(opts);
        return (await db.Database.GetPendingMigrationsAsync()).ToList();
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, recursive: true);
    }
}
