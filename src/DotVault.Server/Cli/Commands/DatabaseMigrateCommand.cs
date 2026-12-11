using System.Data.Common;
using DotVault.Cli.Core;
using DotVault.Server.Common;
using DotVault.Server.Configuration;
using DotVault.Server.Data.Persistence;
using DotVault.Server.Features.Onboarding;
using Microsoft.EntityFrameworkCore;

namespace DotVault.Server.Cli.Commands;

public sealed class DatabaseMigrateCommand : IConsoleCommand
{
    public void Configure(IConsoleCommandBuilder command) => command
        .SetName("database", "migrate", "Apply pending EF Core migrations using a DDL-privileged connection string")
        .AddOption("--provider|-p", "Database provider ('SqlServer' or 'Sqlite')",
            (value, opts) => opts.Provider = value)
        .AddOption("--connection|-c", "DDL-privileged database connection string",
            (value, opts) => opts.Connection = value)
        .AddOption("--config|-f", $"Optional .env file supplying {InstallConfigLoader.DbProviderKey} and connection string",
            (value, opts) => opts.Config = value)
        .AddFlag("--delete-config", "Delete the --config file after migration succeeds",
            (value, opts) => opts.DeleteConfig = value);

    public async Task<int> ExecuteAsync(IConsoleInput input, IConsoleOutput output, CancellationToken cancellationToken = default)
    {
        var options = input.OptionsAs<MigrateOptions>();
        var resolved = ResolveTarget(options);
        if (resolved.IsFailure)
        {
            output.Error(resolved.Error.Message);
            return 1;
        }

        var exitCode = await ApplyMigrationsAsync(resolved.Value.Provider, resolved.Value.ConnectionString, output, cancellationToken);
        if (exitCode == 0 && options.DeleteConfig && !string.IsNullOrWhiteSpace(options.Config))
            DeleteConfigFile(Path.GetFullPath(options.Config.Trim()), output);

        return exitCode;
    }

    private static Result<MigrationTarget> ResolveTarget(MigrateOptions options)
    {
        var fileValues = LoadOptionalConfigFile(options.Config);
        if (fileValues.IsFailure)
            return fileValues.Error;

        var env = DotEnvLoader.ReadProcessEnvironment();
        var rawProvider = FirstNonEmpty(
            options.Provider,
            Lookup(fileValues.Value, InstallConfigLoader.DbProviderKey),
            Lookup(env, InstallConfigLoader.DbProviderKey));
        var provider = OnboardingDatabaseValidator.NormalizeProvider(rawProvider);
        if (provider.IsFailure)
            return provider.Error;

        var conn = FirstNonEmpty(
            options.Connection,
            Lookup(fileValues.Value, InstallConfigLoader.InstallDbConnectionKey),
            Lookup(fileValues.Value, ServerEnvVars.DbConnectionString),
            Lookup(env, InstallConfigLoader.InstallDbConnectionKey));

        return string.IsNullOrWhiteSpace(conn)
            ? Error.Validation("MissingConnectionString", $"Provide --connection, --config, or {InstallConfigLoader.InstallDbConnectionKey}.")
            : new MigrationTarget(provider.Value, conn);
    }

    private static Result<IReadOnlyDictionary<string, string>> LoadOptionalConfigFile(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return Result.Success<IReadOnlyDictionary<string, string>>(new Dictionary<string, string>());

        var fullPath = Path.GetFullPath(path.Trim());
        if (!File.Exists(fullPath))
            return Error.NotFound("ConfigNotFound", $"Configuration file not found: '{fullPath}'.");

        return Result.Success<IReadOnlyDictionary<string, string>>(DotEnvLoader.Parse(File.ReadLines(fullPath)));
    }

    private static async Task<int> ApplyMigrationsAsync(
        string provider,
        string connectionString,
        IConsoleOutput output,
        CancellationToken ct)
    {
        if (provider == "Sqlite" && !EnsureSqliteDirectory(connectionString, output))
            return 1;

        var ctxResult = OnboardingDatabaseValidator.CreateContext(provider, connectionString);
        if (ctxResult.IsFailure)
        {
            output.Error(ctxResult.Error.Message);
            return 1;
        }

        await using var db = ctxResult.Value;
        return await MigrateContextAsync(db, provider, output, ct);
    }

    private static async Task<int> MigrateContextAsync(
        DotVaultDbContext db,
        string provider,
        IConsoleOutput output,
        CancellationToken ct)
    {
        try
        {
            await db.Database.OpenConnectionAsync(ct);
            await db.Database.CloseConnectionAsync();

            var pending = (await db.Database.GetPendingMigrationsAsync(ct)).ToList();
            if (pending.Count == 0)
            {
                var applied = (await db.Database.GetAppliedMigrationsAsync(ct)).Count();
                output.Success("{0} database schema is already up to date ({1} migration(s) applied).", provider, applied);
                return 0;
            }

            output.Info("Applying {0} pending {1} migration(s): {2}", pending.Count, provider, string.Join(", ", pending));
            await db.Database.MigrateAsync(ct);
            var total = (await db.Database.GetAppliedMigrationsAsync(ct)).Count();
            output.Success("Successfully applied {0} migration(s) ({1} total applied).", pending.Count, total);
            return 0;
        }
        catch (Exception ex) when (ex is DbException or OperationCanceledException or InvalidOperationException)
        {
            var diag = OnboardingDatabaseValidator.ClassifyDatabaseException(ex, provider);
            output.Error("{0}: {1} {2}", diag.Title, diag.Detail, diag.Remediation ?? string.Empty);
            return 1;
        }
    }

    private static bool EnsureSqliteDirectory(string connectionString, IConsoleOutput output)
    {
        var pathResult = OnboardingDatabaseValidator.ResolvePersistentSqlitePath(connectionString);
        if (pathResult.IsFailure)
        {
            output.Error(pathResult.Error.Message);
            return false;
        }

        var parent = Path.GetDirectoryName(pathResult.Value.FullPath);
        if (!string.IsNullOrWhiteSpace(parent))
            Directory.CreateDirectory(parent);

        return true;
    }

    private static void DeleteConfigFile(string fullPath, IConsoleOutput output)
    {
        RestrictedFileWriter.TryDeleteFile(fullPath);
        if (File.Exists(fullPath))
            output.Warn("Could not delete configuration file '{0}'. Remove it manually.", fullPath);
        else
            output.Success("Deleted configuration file '{0}'.", fullPath);
    }

    private static string? FirstNonEmpty(params string?[] candidates) =>
        candidates.FirstOrDefault(v => !string.IsNullOrWhiteSpace(v))?.Trim();

    private static string? Lookup(IReadOnlyDictionary<string, string> map, string key) =>
        map.TryGetValue(key, out var val) && !string.IsNullOrWhiteSpace(val) ? val.Trim() : null;

    private sealed record MigrationTarget(string Provider, string ConnectionString);

    private sealed class MigrateOptions
    {
        public string? Provider { get; set; }
        public string? Connection { get; set; }
        public string? Config { get; set; }
        public bool DeleteConfig { get; set; }
    }
}
