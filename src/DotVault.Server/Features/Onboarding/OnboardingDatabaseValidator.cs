using System.Data.Common;
using DotVault.Server.Common;
using DotVault.Server.Configuration;
using DotVault.Server.Data.Persistence;
using Microsoft.Data.SqlClient;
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

    public static Result<string> ValidateAllowedProvider(string? rawProvider, InstallationPreparationMarker? preparation)
    {
        var normalized = NormalizeProvider(rawProvider);
        if (normalized.IsFailure)
            return normalized.Error;

        if (preparation is null)
            return normalized.Value == "Sqlite"
                ? normalized
                : Error.Validation(
                    "SqlServerRequiresCliInstall",
                    "SQL Server onboarding requires running 'DotVault.Server prepare' and 'DotVault.Server install' first with a DDL-privileged account.");

        if (!string.Equals(normalized.Value, preparation.DatabaseProvider, StringComparison.OrdinalIgnoreCase))
            return Error.Validation(
                "DatabaseProviderLocked",
                $"Database provider is locked to '{preparation.DatabaseProvider}' by CLI installation preparation.");

        return normalized;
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

        return await TestExistingContextAsync(providerResult.Value, request.ConnectionString, isRelativeSqlite: false, ct);
    }

    public static async Task<Result> InitializeNewSqliteAsync(string connectionString, CancellationToken ct)
    {
        var pathResult = ResolvePersistentSqlitePath(connectionString);
        if (pathResult.IsFailure)
            return pathResult.Error;

        if (IsExistingNonEmptySqliteFile(pathResult.Value.FullPath))
            return Error.Validation("DatabaseMigrationsPending", "SQLite database file already exists with pending migrations.");

        var parentDir = Path.GetDirectoryName(pathResult.Value.FullPath);
        if (!string.IsNullOrWhiteSpace(parentDir))
            Directory.CreateDirectory(parentDir);

        var ctxResult = CreateProviderContext("Sqlite", connectionString.Trim());
        if (ctxResult.IsFailure)
            return ctxResult.Error;

        await using var db = ctxResult.Value;
        await db.Database.MigrateAsync(ct);
        return Result.Success();
    }

    internal static bool IsExistingNonEmptySqliteFile(string fullPath)
    {
        var info = new FileInfo(fullPath);
        return info.Exists && info.Length > 0;
    }

    internal static void EnsureSqliteDirectoryIfPersistent(string? connectionString)
    {
        var pathResult = ResolvePersistentSqlitePath(connectionString);
        if (pathResult.IsFailure)
            return;

        var parentDir = Path.GetDirectoryName(pathResult.Value.FullPath);
        if (!string.IsNullOrWhiteSpace(parentDir))
            Directory.CreateDirectory(parentDir);
    }

    public static Result<SqlitePathInfo> ResolvePersistentSqlitePath(string? connectionString)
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

            return Result.Success(new SqlitePathInfo(Path.GetFullPath(dataSource), !Path.IsPathFullyQualified(dataSource)));
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return Error.Validation("InvalidConnectionString", "SQLite connection string or Data Source path is invalid.");
        }
    }

    public static string FormatMigrationHint(string provider)
    {
        var normalized = string.Equals(provider, "SqlServer", StringComparison.OrdinalIgnoreCase)
            ? "SqlServer"
            : "Sqlite";

        return $"DotVault.Server database migrate --provider {normalized} --connection \"<ddl-connection-string>\"";
    }

    private static async Task<Result<TestDatabaseResponse>> TestSqliteAsync(string? connectionString, CancellationToken ct)
    {
        var pathResult = ResolvePersistentSqlitePath(connectionString);
        if (pathResult.IsFailure)
            return pathResult.Error;

        if (!IsExistingNonEmptySqliteFile(pathResult.Value.FullPath))
            return ProbeNewSqliteFile(pathResult.Value, connectionString!.Trim());

        return await TestExistingContextAsync("Sqlite", connectionString, pathResult.Value.IsRelative, ct);
    }

    private static Result<TestDatabaseResponse> ProbeNewSqliteFile(SqlitePathInfo pathInfo, string connectionString)
    {
        var writable = ValidateTargetDirectoryWritable(pathInfo.FullPath);
        if (writable.IsFailure)
            return BuildFailedProbe(new OnboardingDiagnostic(
                DiagnosticSeverity.Error,
                writable.Error.Code,
                "SQLite directory is not writable",
                writable.Error.Message,
                "Grant write permissions to the DotVault process / IIS AppPool identity on the target folder, or choose a writable directory."));

        var ctxResult = CreateProviderContext("Sqlite", connectionString);
        if (ctxResult.IsFailure)
            return ctxResult.Error;

        using var db = ctxResult.Value;
        var allMigrations = db.Database.GetMigrations().ToList();
        var diagnostics = BuildNewSqliteDiagnostics(pathInfo, allMigrations.Count);
        return new TestDatabaseResponse(false, false, true, 0, allMigrations, 0, 0, null, diagnostics);
    }

    private static List<OnboardingDiagnostic> BuildNewSqliteDiagnostics(SqlitePathInfo pathInfo, int migrationCount)
    {
        var initDetail = File.Exists(pathInfo.FullPath)
            ? $"The existing SQLite file is empty (0 bytes). DotVault will initialize it and apply all {migrationCount} schema migration(s) during Step 6 initialization."
            : $"The file does not exist yet. DotVault will create any missing directory and the database file, and apply all {migrationCount} schema migration(s) during Step 6 initialization.";

        var diagnostics = new List<OnboardingDiagnostic>
        {
            new(DiagnosticSeverity.Success, "SqliteDirectoryWritable", "Target directory is writable",
                $"Verified write access for '{pathInfo.FullPath}' without creating the file yet."),
            new(DiagnosticSeverity.Info, "SqliteWillInitialize", "New SQLite database will be created", initDetail)
        };

        if (pathInfo.IsRelative)
        {
            diagnostics.Add(new OnboardingDiagnostic(
                DiagnosticSeverity.Warning, "SqliteRelativePath", "Relative SQLite path detected",
                $"Resolved to '{pathInfo.FullPath}' relative to the current working directory.",
                "Use an absolute file path in Data Source so service/IIS restarts do not point to a different directory."));
        }

        return diagnostics;
    }

    internal static Result ValidateTargetDirectoryWritable(string fullPath)
    {
        var existingDir = FindNearestExistingDirectory(Path.GetDirectoryName(fullPath));
        return existingDir is null
            ? Error.Validation("DatabasePathInvalid", "Target directory root does not exist.")
            : ValidateDirectoryWritable(existingDir);
    }

    internal static Result ValidateDirectoryWritable(string existingDir)
    {
        var probeFile = Path.Combine(existingDir, $".dotvault-probe-{Guid.NewGuid():N}.tmp");
        try
        {
            using var _ = new FileStream(probeFile, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, FileOptions.DeleteOnClose);
            return Result.Success();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            return Error.Validation("DatabasePathNotWritable", "DotVault does not have write permission to the target directory.");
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
        bool isRelativeSqlite,
        CancellationToken ct)
    {
        var contextResult = CreateContext(provider, connectionString);
        if (contextResult.IsFailure)
            return contextResult.Error;

        await using var db = contextResult.Value;
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(DatabaseProbeTimeout);

        return await ProbeDatabaseAsync(db, provider, isRelativeSqlite, cts.Token);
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
        bool isRelativeSqlite,
        CancellationToken ct)
    {
        try
        {
            await db.Database.OpenConnectionAsync(ct);
            await db.Database.CloseConnectionAsync();

            var applied = (await db.Database.GetAppliedMigrationsAsync(ct)).ToList();
            var pending = (await db.Database.GetPendingMigrationsAsync(ct)).ToList();
            var schemaReady = pending.Count == 0;
            var adminCount = schemaReady ? await db.CountAdminClientsAsync(ct) : 0;
            var contextCount = schemaReady ? await db.CountContextsAsync(ct) : 0;
            var hint = schemaReady ? null : FormatMigrationHint(provider);
            var diagnostics = BuildExistingDbDiagnostics(provider, applied.Count, pending.Count, adminCount, contextCount, hint, isRelativeSqlite);

            return new TestDatabaseResponse(true, schemaReady, false, applied.Count, pending, adminCount, contextCount, hint, diagnostics);
        }
        catch (Exception ex) when (ex is DbException or OperationCanceledException or InvalidOperationException)
        {
            return BuildFailedProbe(ClassifyDatabaseException(ex, provider));
        }
    }

    private static List<OnboardingDiagnostic> BuildExistingDbDiagnostics(
        string provider,
        int appliedCount,
        int pendingCount,
        int adminCount,
        int contextCount,
        string? hint,
        bool isRelativeSqlite)
    {
        var list = new List<OnboardingDiagnostic>
        {
            new(DiagnosticSeverity.Success, "DatabaseConnected", "Database connection succeeded",
                $"Successfully connected to {provider}.")
        };

        if (pendingCount == 0)
        {
            list.Add(new OnboardingDiagnostic(
                DiagnosticSeverity.Success, "DatabaseSchemaReady", "Schema is up to date",
                $"All {appliedCount} EF Core migration(s) are applied."));
            AddExistingDataInfo(list, adminCount, contextCount);
        }
        else
        {
            list.Add(new OnboardingDiagnostic(
                DiagnosticSeverity.Warning, "DatabaseMigrationsPending", $"{pendingCount} migration(s) pending",
                "Existing databases are never auto-migrated by DotVault.",
                $"Apply pending migrations via CLI and click Test again: {hint}"));
        }

        if (isRelativeSqlite)
        {
            list.Add(new OnboardingDiagnostic(
                DiagnosticSeverity.Warning, "SqliteRelativePath", "Relative SQLite path detected",
                "The Data Source uses a relative path.",
                "Switch to an absolute path so restarts under IIS or a Windows Service always open the same file."));
        }

        return list;
    }

    private static void AddExistingDataInfo(List<OnboardingDiagnostic> list, int adminCount, int contextCount)
    {
        if (adminCount == 0 && contextCount == 0)
            return;

        list.Add(new OnboardingDiagnostic(
            DiagnosticSeverity.Info, "ExistingDataDetected", "Existing DotVault data found",
            $"Database already contains {adminCount} admin client(s) and {contextCount} context(s). Onboarding will upsert your entries without removing existing data."));
    }

    internal static OnboardingDiagnostic ClassifyDatabaseException(Exception ex, string provider)
    {
        if (ex is OperationCanceledException)
        {
            return new OnboardingDiagnostic(
                DiagnosticSeverity.Error, "DatabaseTimeout", "Database connection timed out",
                $"Could not connect to {provider} within {(int)DatabaseProbeTimeout.TotalSeconds} seconds.",
                "Verify the server hostname/port, network reachability, and firewall rules.");
        }

        if (ex is SqlException sqlEx)
            return ClassifySqlServerException(sqlEx);

        if (ex is SqliteException sqliteEx)
            return ClassifySqliteException(sqliteEx);

        return new OnboardingDiagnostic(
            DiagnosticSeverity.Error, "DatabaseConnectionFailed", "Database connection failed",
            $"Could not connect to or inspect the configured {provider} database.",
            "Verify the connection string, server reachability, credentials, and permissions.");
    }

    private static OnboardingDiagnostic ClassifySqlServerException(SqlException ex)
    {
        if (ex.Number is -2146893019 || ex.Message.Contains("certificate", StringComparison.OrdinalIgnoreCase))
            return SqlError("SqlTlsCertificateError", "SQL Server TLS certificate not trusted",
                "The TLS handshake with SQL Server failed certificate validation.",
                "Install a trusted TLS certificate on SQL Server, or add 'TrustServerCertificate=True' for local/internal setups.");

        return ex.Number switch
        {
            18456 or 18452 => SqlError("SqlLoginFailed", "SQL Server authentication failed",
                "SQL Server rejected the configured credentials or Windows identity.",
                "Verify User ID / Password, or grant login access to the IIS AppPool / service account for Integrated Security."),
            4060 => SqlError("SqlDatabaseNotFound", "SQL Server database not found or inaccessible",
                "The target database does not exist or the login lacks permission.",
                "Create the database in SQL Server, grant read-write access, and apply EF Core migrations first."),
            -2 => SqlError("SqlTimeout", "SQL Server connection timed out",
                "The SQL Server host did not respond before the timeout elapsed.",
                "Verify SQL Server is running, TCP/IP is enabled, and port 1433 (or custom port) is open."),
            _ => SqlError("SqlConnectionFailed", "Could not connect to SQL Server",
                $"SQL Server connection failed (error code {ex.Number}).",
                "Verify server name, instance/port, TCP/IP protocol, firewall rules, and credentials.")
        };
    }

    private static OnboardingDiagnostic SqlError(string code, string title, string detail, string remediation) =>
        new(DiagnosticSeverity.Error, code, title, detail, remediation);

    private static OnboardingDiagnostic ClassifySqliteException(SqliteException ex) => ex.SqliteErrorCode switch
    {
        14 => new(
            DiagnosticSeverity.Error, "SqliteCannotOpen", "Unable to open SQLite file",
            "SQLite could not open the database file at the configured path.",
            "Verify the directory exists and the DotVault process identity has read/write permission."),
        8 => new(
            DiagnosticSeverity.Error, "SqliteReadOnly", "SQLite database is read-only",
            "The SQLite database file or directory does not permit write operations.",
            "Grant Modify/Write NTFS permissions on both the .db file and its parent directory (needed for WAL/journal files)."),
        26 => new(
            DiagnosticSeverity.Error, "SqliteNotADatabase", "File is not a valid SQLite database",
            "The existing file at Data Source could not be read as a SQLite database.",
            "Point Data Source to a valid DotVault SQLite database or a new .db file path."),
        5 => new(
            DiagnosticSeverity.Error, "SqliteBusy", "SQLite database is locked",
            "Another process currently holds an exclusive lock on this SQLite file.",
            "Stop any other DotVault or database tool locking the file, then click Test again."),
        _ => new(
            DiagnosticSeverity.Error, "SqliteConnectionFailed", "SQLite probe failed",
            $"SQLite returned error code {ex.SqliteErrorCode}.",
            "Verify the Data Source file path and folder permissions.")
    };

    private static TestDatabaseResponse BuildFailedProbe(OnboardingDiagnostic errorDiagnostic) =>
        new(false, false, false, 0, [], 0, 0, null, [errorDiagnostic]);

    public sealed record SqlitePathInfo(string FullPath, bool IsRelative);
}
