using System.Data.Common;
using DotVault.Server.Common;
using DotVault.Server.Data.Persistence;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace DotVault.Server.Features.Onboarding;

public static class OnboardingDatabaseValidator
{
    private static readonly TimeSpan DatabaseProbeTimeout = TimeSpan.FromSeconds(10);

    public static Result<string> NormalizeProvider(string? rawProvider)
    {
        var trimmed = rawProvider?.Trim();
        if (string.Equals(trimmed, "Sqlite", StringComparison.OrdinalIgnoreCase))
            return Result.Success("Sqlite");

        if (string.Equals(trimmed, "SqlServer", StringComparison.OrdinalIgnoreCase))
            return Result.Success("SqlServer");

        return Error.Validation("InvalidDatabaseProvider", "Database provider must be 'Sqlite' or 'SqlServer'.");
    }

    public static Result<DotVaultDbContext> CreateContext(string provider, string? connectionString)
    {
        var normalizedProvider = NormalizeProvider(provider);
        if (normalizedProvider.IsFailure)
            return normalizedProvider.Error;

        var trimmedConn = connectionString?.Trim();
        if (string.IsNullOrWhiteSpace(trimmedConn))
            return Error.Validation("InvalidConnectionString", "Database connection string is required.");

        return CreateProviderContext(normalizedProvider.Value, trimmedConn);
    }

    public static async Task<Result<TestDatabaseResponse>> TestAsync(TestDatabaseRequest request, CancellationToken ct)
    {
        var providerResult = NormalizeProvider(request.Provider);
        if (providerResult.IsFailure)
            return providerResult.Error;

        if (providerResult.Value == "Sqlite")
            return await TestSqliteAsync(request.ConnectionString, ct);

        return await TestExistingContextAsync(providerResult.Value, request.ConnectionString, ct);
    }

    public static async Task<Result> InitializeNewSqliteAsync(string connectionString, CancellationToken ct)
    {
        var pathResult = ResolvePersistentSqlitePath(connectionString);
        if (pathResult.IsFailure)
            return pathResult.Error;

        if (File.Exists(pathResult.Value))
            return Error.Validation("DatabaseMigrationsPending", "SQLite database file already exists with pending migrations.");

        var parentDir = Path.GetDirectoryName(pathResult.Value);
        if (!string.IsNullOrWhiteSpace(parentDir))
            Directory.CreateDirectory(parentDir);

        var ctxResult = CreateProviderContext("Sqlite", connectionString.Trim());
        if (ctxResult.IsFailure)
            return ctxResult.Error;

        await using var db = ctxResult.Value;
        await db.Database.MigrateAsync(ct);
        return Result.Success();
    }

    public static Result<string> ResolvePersistentSqlitePath(string? connectionString)
    {
        if (string.IsNullOrWhiteSpace(connectionString))
            return Error.Validation("InvalidConnectionString", "Database connection string is required.");

        try
        {
            var builder = new SqliteConnectionStringBuilder(connectionString.Trim());
            var dataSource = builder.DataSource?.Trim();
            if (string.IsNullOrWhiteSpace(dataSource) ||
                string.Equals(dataSource, ":memory:", StringComparison.OrdinalIgnoreCase) ||
                builder.Mode == SqliteOpenMode.Memory)
            {
                return Error.Validation("InvalidConnectionString", "SQLite Data Source must be a persistent file path (not :memory:).");
            }

            return Result.Success(Path.GetFullPath(dataSource));
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return Error.Validation("InvalidConnectionString", "SQLite connection string or Data Source path is invalid.");
        }
    }

    public static string FormatMigrationHint(string provider)
    {
        var contextName = string.Equals(provider, "SqlServer", StringComparison.OrdinalIgnoreCase)
            ? nameof(SqlServerDotVaultDbContext)
            : nameof(SqliteDotVaultDbContext);

        return $"dotnet ef database update --project src/DotVault.Server --context {contextName}";
    }

    private static async Task<Result<TestDatabaseResponse>> TestSqliteAsync(string? connectionString, CancellationToken ct)
    {
        var pathResult = ResolvePersistentSqlitePath(connectionString);
        if (pathResult.IsFailure)
            return pathResult.Error;

        if (!File.Exists(pathResult.Value))
            return ProbeNewSqliteFile(pathResult.Value, connectionString!.Trim());

        return await TestExistingContextAsync("Sqlite", connectionString, ct);
    }

    private static Result<TestDatabaseResponse> ProbeNewSqliteFile(string fullPath, string connectionString)
    {
        var writable = ValidateTargetDirectoryWritable(fullPath);
        if (writable.IsFailure)
            return writable.Error;

        var ctxResult = CreateProviderContext("Sqlite", connectionString);
        if (ctxResult.IsFailure)
            return ctxResult.Error;

        using var db = ctxResult.Value;
        var allMigrations = db.Database.GetMigrations().ToList();
        return new TestDatabaseResponse(
            CanConnect: false,
            SchemaReady: false,
            WillCreateOnInitialize: true,
            AppliedMigrationsCount: 0,
            PendingMigrations: allMigrations,
            ExistingAdminClientCount: 0,
            MigrationCommandHint: null);
    }

    private static Result ValidateTargetDirectoryWritable(string fullPath)
    {
        var dir = Path.GetDirectoryName(fullPath);
        var existingDir = FindNearestExistingDirectory(dir);
        if (existingDir is null)
            return Error.Validation("DatabasePathInvalid", "Target SQLite directory root does not exist.");

        var probeFile = Path.Combine(existingDir, $".dotvault-probe-{Guid.NewGuid():N}.tmp");
        try
        {
            using var _ = new FileStream(probeFile, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, FileOptions.DeleteOnClose);
            return Result.Success();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            return Error.Validation("DatabasePathNotWritable", "DotVault does not have write permission to the target SQLite directory.");
        }
    }

    private static string? FindNearestExistingDirectory(string? dir)
    {
        var current = dir;
        while (!string.IsNullOrEmpty(current))
        {
            if (Directory.Exists(current))
                return current;

            current = Path.GetDirectoryName(current);
        }

        return null;
    }

    private static async Task<Result<TestDatabaseResponse>> TestExistingContextAsync(
        string provider,
        string? connectionString,
        CancellationToken ct)
    {
        var contextResult = CreateContext(provider, connectionString);
        if (contextResult.IsFailure)
            return contextResult.Error;

        await using var db = contextResult.Value;
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(DatabaseProbeTimeout);

        return await ProbeDatabaseAsync(db, provider, cts.Token);
    }

    private static Result<DotVaultDbContext> CreateProviderContext(string provider, string connectionString)
    {
        try
        {
            if (provider == "Sqlite")
            {
                var opts = new DbContextOptionsBuilder<SqliteDotVaultDbContext>().UseSqlite(connectionString).Options;
                return Result.Success<DotVaultDbContext>(new SqliteDotVaultDbContext(opts));
            }

            var sqlOpts = new DbContextOptionsBuilder<SqlServerDotVaultDbContext>().UseSqlServer(connectionString).Options;
            return Result.Success<DotVaultDbContext>(new SqlServerDotVaultDbContext(sqlOpts));
        }
        catch (ArgumentException)
        {
            return Error.Validation("InvalidConnectionString", "Database connection string syntax is invalid.");
        }
    }

    private static async Task<Result<TestDatabaseResponse>> ProbeDatabaseAsync(
        DotVaultDbContext db,
        string provider,
        CancellationToken ct)
    {
        try
        {
            if (!await db.Database.CanConnectAsync(ct))
                return Error.Validation("DatabaseConnectionFailed", "Could not connect to the configured database.");

            var applied = (await db.Database.GetAppliedMigrationsAsync(ct)).ToList();
            var pending = (await db.Database.GetPendingMigrationsAsync(ct)).ToList();
            var schemaReady = pending.Count == 0;
            var adminCount = schemaReady ? await db.CountAdminClientsAsync(ct) : 0;
            var hint = schemaReady ? null : FormatMigrationHint(provider);

            return new TestDatabaseResponse(true, schemaReady, false, applied.Count, pending, adminCount, hint);
        }
        catch (Exception ex) when (ex is DbException or OperationCanceledException or InvalidOperationException)
        {
            return Error.Validation(
                "DatabaseConnectionFailed",
                "Failed to connect to or inspect the configured database. Verify server reachability, credentials, and permissions.");
        }
    }
}
