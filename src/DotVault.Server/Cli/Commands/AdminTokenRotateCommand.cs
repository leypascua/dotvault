using System.Globalization;
using DotVault.Cli.Core;
using DotVault.Server.Auth;
using DotVault.Server.Common;
using DotVault.Server.Configuration;
using DotVault.Server.Data.Persistence;
using DotVault.Server.Features.Onboarding;

namespace DotVault.Server.Cli.Commands;

public sealed class AdminTokenRotateCommand(TimeProvider clock) : IConsoleCommand
{
    public void Configure(IConsoleCommandBuilder command) => command
        .SetName("admin-token", "rotate", "Emergency CLI recovery: rotate an AdminClient bearer token directly in the database (writes token to a restricted file)")
        .AddOption("--client", "Registered AdminClient ID to rotate",
            (value, opts) => opts.ClientId = value, isRequired: true)
        .AddOption("--output|-o", "Output file path for the rotated bearer token (narrow OS permissions)",
            (value, opts) => opts.Output = value, isRequired: true)
        .AddOption("--provider|-p", "Database provider ('SqlServer' or 'Sqlite')",
            (value, opts) => opts.Provider = value)
        .AddOption("--connection|-c", "Database connection string",
            (value, opts) => opts.Connection = value)
        .AddOption("--config|-f", "Optional .env file supplying DB provider and connection string",
            (value, opts) => opts.Config = value)
        .AddOption("--ttl-days", "Token lifetime in days (default: 90, max: 3650)",
            (value, opts) => opts.TtlDays = value)
        .AddOption("--grace-minutes", "Previous token grace window in minutes (default: 0 for recovery)",
            (value, opts) => opts.GraceMinutes = value)
        .AddFlag("--force", "Overwrite --output if it already exists",
            (value, opts) => opts.Force = value);

    public async Task<int> ExecuteAsync(IConsoleInput input, IConsoleOutput output, CancellationToken cancellationToken = default)
    {
        var options = input.OptionsAs<RotateOptions>();
        var resolved = ResolveInputs(options);
        if (resolved.IsFailure)
        {
            output.Error(resolved.Error.Message);
            return 1;
        }

        var outcome = await ExecuteRotationAsync(resolved.Value, cancellationToken);
        if (outcome.IsFailure)
        {
            output.Error(outcome.Error.Message);
            return 1;
        }

        output.Success("Rotated bearer token for admin client '{0}' (expires {1:O}).", outcome.Value.ClientId, outcome.Value.ExpiresAtUtc);
        output.Info("Saved token to restricted file '{0}'. Never commit or share this file.", outcome.Value.OutputPath);
        return 0;
    }

    private Result<ResolvedInputs> ResolveInputs(RotateOptions options)
    {
        var clientId = options.ClientId?.Trim();
        if (string.IsNullOrEmpty(clientId))
            return Error.Validation("InvalidClientId", "Option --client is required.");

        var outputPath = Path.GetFullPath(options.Output!.Trim());
        if (!options.Force && File.Exists(outputPath))
            return Error.Conflict("FileAlreadyExists", $"Output file already exists: '{outputPath}'. Pass --force to overwrite.");

        var ttl = ParseRange(options.TtlDays, 90, 1, 3650, "--ttl-days");
        if (ttl.IsFailure) return ttl.Error;

        var grace = ParseRange(options.GraceMinutes, 0, 0, 43200, "--grace-minutes");
        if (grace.IsFailure) return grace.Error;

        var dbTarget = ResolveDbTarget(options);
        return dbTarget.IsFailure
            ? dbTarget.Error
            : new ResolvedInputs(clientId, outputPath, options.Force, ttl.Value, grace.Value, dbTarget.Value.Provider, dbTarget.Value.ConnectionString);
    }

    private async Task<Result<(string ClientId, DateTimeOffset ExpiresAtUtc, string OutputPath)>> ExecuteRotationAsync(
        ResolvedInputs inputs,
        CancellationToken ct)
    {
        var ctxResult = OnboardingDatabaseValidator.CreateContext(inputs.Provider, inputs.ConnectionString);
        if (ctxResult.IsFailure)
            return ctxResult.Error;

        await using var db = ctxResult.Value;
        var admin = await db.FindAdminClientForUpdateAsync(inputs.ClientId, ct);
        if (admin is null)
            return Error.NotFound("AdminClientNotFound", $"Admin client '{inputs.ClientId}' was not found.");

        var now = clock.GetUtcNow().ToUniversalTime();
        var issued = BearerTokenService.RotateToken(admin, BearerTokenKind.Admin, inputs.TtlDays, inputs.GraceMinutes, now);
        admin.UpdatedAtUtc = now;
        await db.SaveChangesAsync(ct);

        RestrictedFileWriter.WriteAllText(inputs.OutputPath, issued.Token + Environment.NewLine, overwrite: inputs.Force);
        return (admin.OAuthClientId, issued.ExpiresAtUtc, inputs.OutputPath);
    }

    private static Result<(string Provider, string ConnectionString)> ResolveDbTarget(RotateOptions options)
    {
        var fileValues = LoadOptionalConfigFile(options.Config);
        if (fileValues.IsFailure) return fileValues.Error;

        var env = DotEnvLoader.ReadProcessEnvironment();
        var rawProvider = FirstNonEmpty(options.Provider, Lookup(fileValues.Value, ServerEnvVars.DbProvider), Lookup(env, ServerEnvVars.DbProvider));
        var provider = OnboardingDatabaseValidator.NormalizeProvider(rawProvider);
        if (provider.IsFailure) return provider.Error;

        var conn = FirstNonEmpty(options.Connection, Lookup(fileValues.Value, ServerEnvVars.DbConnectionString), Lookup(env, ServerEnvVars.DbConnectionString));
        return string.IsNullOrWhiteSpace(conn)
            ? Error.Validation("MissingConnectionString", $"Provide --connection, --config, or {ServerEnvVars.DbConnectionString}.")
            : (provider.Value, conn);
    }

    private static Result<IReadOnlyDictionary<string, string>> LoadOptionalConfigFile(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return Result.Success<IReadOnlyDictionary<string, string>>(new Dictionary<string, string>());

        var fullPath = Path.GetFullPath(path.Trim());
        return File.Exists(fullPath)
            ? Result.Success<IReadOnlyDictionary<string, string>>(DotEnvLoader.Parse(File.ReadLines(fullPath)))
            : Error.NotFound("ConfigNotFound", $"Configuration file not found: '{fullPath}'.");
    }

    private static Result<int> ParseRange(string? raw, int fallback, int min, int max, string optionName)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return fallback;

        if (!int.TryParse(raw.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var value) || value < min || value > max)
            return Error.Validation("InvalidOption", $"{optionName} must be an integer between {min} and {max}.");

        return value;
    }

    private static string? Lookup(IReadOnlyDictionary<string, string> dict, string key) =>
        dict.TryGetValue(key, out var val) && !string.IsNullOrWhiteSpace(val) ? val.Trim() : null;

    private static string? FirstNonEmpty(params string?[] candidates) =>
        candidates.FirstOrDefault(c => !string.IsNullOrWhiteSpace(c))?.Trim();

    private sealed record ResolvedInputs(string ClientId, string OutputPath, bool Force, int TtlDays, int GraceMinutes, string Provider, string ConnectionString);

    private sealed class RotateOptions
    {
        public string? ClientId { get; set; }
        public string? Output { get; set; }
        public string? Provider { get; set; }
        public string? Connection { get; set; }
        public string? Config { get; set; }
        public string? TtlDays { get; set; }
        public string? GraceMinutes { get; set; }
        public bool Force { get; set; }
    }
}
