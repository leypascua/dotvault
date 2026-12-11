using System.Text;
using DotVault.Cli.Common;
using DotVault.Cli.Configuration;
using DotVault.Cli.Core;
using DotVault.Cli.Crypto;
using DotVault.Cli.Http;
using DotVault.Cli.Parsing;

namespace DotVault.Cli.Commands;

public sealed class EnvRotateTokenCommand(ConnectionConfigResolver configResolver, DotVaultApiClient apiClient) : IConsoleCommand
{
    public void Configure(IConsoleCommandBuilder command) => command
        .SetName("env", "rotate-token", "Self-rotate a context client's bearer token inside a DV_{CTX}_{ENV}_CONF (.env or .envx) file with zero admin credentials")
        .AddOption("--context|-c", "DotVault context name (e.g. Acme.OrdersApi)",
            (value, opts) => opts.Context = value, isRequired: true)
        .AddOption("--env|-e", "Target application environment (e.g. Staging, Production)",
            (value, opts) => opts.Environment = value, isRequired: true)
        .AddOption("--source|-s", "Explicit path to .env or .envx file (defaults to DV_{CTX}_{ENV}_CONF env var)",
            (value, opts) => opts.Source = value)
        .AddOption("--ttl-days", "Requested new bearer token lifetime in days (capped by server)",
            (value, opts) => opts.TtlDays = value)
        .AddOption("--grace-minutes", "Previous token grace window in minutes (default: server setting)",
            (value, opts) => opts.GraceMinutes = value)
        .AddOption("--master-key-file", "Master key file path for masterkey-encrypted .envx (defaults to CLI/DV_*_MASTER_KEY_FILE env vars)",
            (value, opts) => opts.MasterKeyFile = value)
        .AddFlag("--dry-run", "Validate and read the conf file without calling the server or modifying disk",
            (value, opts) => opts.DryRun = value);

    public async Task<int> ExecuteAsync(IConsoleInput input, IConsoleOutput output, CancellationToken cancellationToken = default)
    {
        var options = input.OptionsAs<RotateEnvOptions>();
        var result = await ExecuteCoreAsync(options, output, cancellationToken);
        return result.IsSuccess ? 0 : ConnectionOptionExtensions.Fail(output, result.Error);
    }

    private async Task<Result> ExecuteCoreAsync(RotateEnvOptions options, IConsoleOutput output, CancellationToken ct)
    {
        var ctx = ValidateAndLoadTarget(options);
        if (ctx.IsFailure) return ctx.Error;

        if (options.DryRun)
        {
            output.Info("Dry run: validated '{0}' ({1}) for {2}/{3} -> {4}. No rotation performed.",
                ctx.Value.ConfPath, ctx.Value.KmsProvider ?? "plaintext", ctx.Value.Context, ctx.Value.Environment, ctx.Value.EndpointUrl);
            return Result.Success();
        }

        var rotated = await apiClient.SelfRotateTokenAsync(
            ctx.Value.EndpointUrl, ctx.Value.CurrentToken, ctx.Value.AuthHeader,
            new RotateClientTokenRequestDto(ctx.Value.TtlDays, ctx.Value.GraceMinutes), ct);
        if (rotated.IsFailure) return rotated.Error;

        var written = RewriteConfFile(ctx.Value, options.MasterKeyFile, rotated.Value.BearerToken);
        if (written.IsFailure) return written.Error;

        output.Success("Rotated bearer token in '{0}' for '{1}' (expires {2:O}).",
            ctx.Value.ConfPath, rotated.Value.ClientId, rotated.Value.TokenExpiresAtUtc.ToUniversalTime());
        if (rotated.Value.PreviousTokenExpiresAtUtc is { } prev)
            output.Info("Previous token remains valid until {0:O}.", prev.ToUniversalTime());
        return Result.Success();
    }

    private Result<LoadedConfTarget> ValidateAndLoadTarget(RotateEnvOptions options)
    {
        var context = CliInputNormalizer.NormalizeContextName(options.Context);
        if (context.IsFailure) return context.Error;

        var environment = CliInputNormalizer.NormalizeEnvironment(options.Environment);
        if (environment.IsFailure) return environment.Error;

        var ttl = TokenOutputWriter.ParseOptionalInt(options.TtlDays, 1, 3650, "--ttl-days");
        if (ttl.IsFailure) return ttl.Error;

        var grace = TokenOutputWriter.ParseOptionalInt(options.GraceMinutes, 0, 43200, "--grace-minutes");
        if (grace.IsFailure) return grace.Error;

        var confPath = ResolveConfPath(options.Source, context.Value, environment.Value);
        if (confPath.IsFailure) return confPath.Error;

        return LoadConfTarget(confPath.Value, context.Value, environment.Value, options.MasterKeyFile, ttl.Value, grace.Value);
    }

    private Result<string> ResolveConfPath(string? explicitSource, string context, string environment)
    {
        var raw = !string.IsNullOrWhiteSpace(explicitSource)
            ? explicitSource.Trim()
            : configResolver.GetEnvironmentVariable(EnvVariableMapper.BuildConfVariableName(context, environment));

        if (string.IsNullOrWhiteSpace(raw))
            return CliError.Configuration("MissingConfPath",
                $"Specify --source or set {EnvVariableMapper.BuildConfVariableName(context, environment)}.");

        var fullPath = Path.GetFullPath(raw.Trim());
        return File.Exists(fullPath)
            ? fullPath
            : CliError.Io("ConfFileNotFound", $"Configuration file not found: '{fullPath}'.");
    }

    private Result<LoadedConfTarget> LoadConfTarget(
        string confPath,
        string context,
        string environment,
        string? masterKeyFile,
        int? ttlDays,
        int? graceMinutes)
    {
        var read = ReadConfContent(confPath, context, environment, masterKeyFile);
        if (read.IsFailure) return read.Error;

        var parsed = DotEnvParser.ParseText(read.Value.Plaintext);
        if (parsed.IsFailure) return parsed.Error;

        var entries = parsed.Value;
        if (!entries.TryGetValue("ENDPOINT_URL", out var endpoint) || string.IsNullOrWhiteSpace(endpoint))
            return CliError.Validation("MissingEndpointUrl", $"Configuration file '{confPath}' does not contain ENDPOINT_URL.");

        if (!entries.TryGetValue("AUTH_BEARER_TOKEN", out var token) || string.IsNullOrWhiteSpace(token))
            return CliError.Validation("MissingBearerToken", $"Configuration file '{confPath}' does not contain AUTH_BEARER_TOKEN.");

        var normalizedUrl = CliInputNormalizer.NormalizeHttpUrl(endpoint, "ENDPOINT_URL");
        if (normalizedUrl.IsFailure) return normalizedUrl.Error;

        entries.TryGetValue("AUTH_HEADER", out var authHeader);
        return new LoadedConfTarget(confPath, context, environment, read.Value.Plaintext, read.Value.KmsProvider,
            normalizedUrl.Value, token.Trim(), authHeader?.Trim(), ttlDays, graceMinutes);
    }

    private Result<(string Plaintext, string? KmsProvider)> ReadConfContent(
        string confPath,
        string context,
        string environment,
        string? masterKeyFile)
    {
        string rawContent;
        try
        {
            rawContent = File.ReadAllText(confPath, Encoding.UTF8);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return CliError.Io("ConfReadFailed", $"Failed to read configuration file '{confPath}': {ex.Message}");
        }

        if (!confPath.EndsWith(".envx", StringComparison.OrdinalIgnoreCase))
            return (rawContent, (string?)null);

        var decrypted = EnvFileProtector.DecryptEnvelopeJson(
            rawContent, context, environment, masterKeyFile, configResolver.GetEnvironmentVariable);
        return decrypted.IsFailure ? decrypted.Error : (decrypted.Value.Plaintext, (string?)decrypted.Value.KmsProvider);
    }

    private Result RewriteConfFile(LoadedConfTarget target, string? masterKeyFile, string newToken)
    {
        var updatedPlaintext = ReplaceBearerTokenLine(target.Plaintext, newToken);
        if (target.KmsProvider is null)
        {
            try
            {
                RestrictedFileStore.WriteAllText(target.ConfPath, updatedPlaintext, overwrite: true);
                return Result.Success();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return CliError.Io("ConfWriteFailed", $"Failed to write updated configuration file '{target.ConfPath}': {ex.Message}");
            }
        }

        var reEncrypted = EnvFileProtector.ReEncryptRotatedEnvelopeJson(
            updatedPlaintext, target.Context, target.Environment, target.KmsProvider,
            masterKeyFile, configResolver.GetEnvironmentVariable);
        if (reEncrypted.IsFailure) return reEncrypted.Error;

        var saved = EnvFileProtector.WriteEncryptedFileToPath(target.ConfPath, reEncrypted.Value);
        return saved.IsFailure ? saved.Error : Result.Success();
    }

    internal static string ReplaceBearerTokenLine(string originalText, string newToken)
    {
        var lines = originalText.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        var replaced = false;
        for (var i = 0; i < lines.Length; i++)
        {
            var trimmed = lines[i].TrimStart();
            if (trimmed.StartsWith("AUTH_BEARER_TOKEN=", StringComparison.OrdinalIgnoreCase) ||
                trimmed.StartsWith("export AUTH_BEARER_TOKEN=", StringComparison.OrdinalIgnoreCase))
            {
                lines[i] = $"AUTH_BEARER_TOKEN={newToken}";
                replaced = true;
            }
        }

        var joined = string.Join(Environment.NewLine, lines);
        return replaced ? joined : joined.TrimEnd() + Environment.NewLine + $"AUTH_BEARER_TOKEN={newToken}" + Environment.NewLine;
    }

    private sealed record LoadedConfTarget(
        string ConfPath,
        string Context,
        string Environment,
        string Plaintext,
        string? KmsProvider,
        string EndpointUrl,
        string CurrentToken,
        string? AuthHeader,
        int? TtlDays,
        int? GraceMinutes);

    private sealed class RotateEnvOptions
    {
        public string? Context { get; set; }
        public string? Environment { get; set; }
        public string? Source { get; set; }
        public string? TtlDays { get; set; }
        public string? GraceMinutes { get; set; }
        public string? MasterKeyFile { get; set; }
        public bool DryRun { get; set; }
    }
}
