using DotVault.Cli.Common;
using DotVault.Cli.Configuration;
using DotVault.Cli.Core;
using DotVault.Cli.Http;

namespace DotVault.Cli.Commands;

public sealed class ClientsRotateTokenCommand(ConnectionConfigResolver resolver, DotVaultApiClient apiClient) : IConsoleCommand
{
    public void Configure(IConsoleCommandBuilder command) => command
        .SetName("clients", "rotate-token", "Admin-initiated rotation of a context client's bearer token (file-only .env output by default)")
        .AddOption("--context|-c", "Target context name",
            (value, opts) => opts.Context = value, isRequired: true)
        .AddOption("--client", "Registered client ID",
            (value, opts) => opts.ClientId = value, isRequired: true)
        .AddOption("--ttl-days", "New bearer token lifetime in days (server default: 90)",
            (value, opts) => opts.TtlDays = value)
        .AddOption("--grace-minutes", "Previous token grace window in minutes (0 = immediate revocation)",
            (value, opts) => opts.GraceMinutes = value)
        .AddOption("--output-env|-o", "Output path for generated .env file (default: ./<client>.env)",
            (value, opts) => opts.OutputEnv = value)
        .AddFlag("--force", "Overwrite --output-env if it already exists",
            (value, opts) => opts.Force = value)
        .AddFlag("--print-token", "Print rotated bearer token to stdout instead of writing a .env file",
            (value, opts) => opts.PrintToken = value)
        .AddConnectionOptions();

    public async Task<int> ExecuteAsync(IConsoleInput input, IConsoleOutput output, CancellationToken cancellationToken = default)
    {
        var options = input.OptionsAs<RotateOptions>();
        var validated = ValidateInput(options);
        if (validated.IsFailure)
            return ConnectionOptionExtensions.Fail(output, validated.Error);

        var config = resolver.Resolve(options.ToOverrides());
        if (config.IsFailure)
            return ConnectionOptionExtensions.Fail(output, config.Error);

        var rotated = await apiClient.RotateClientTokenAsync(
            config.Value,
            validated.Value.Context,
            validated.Value.ClientId,
            new RotateClientTokenRequestDto(validated.Value.TtlDays, validated.Value.GraceMinutes),
            cancellationToken);
        if (rotated.IsFailure)
            return ConnectionOptionExtensions.Fail(output, rotated.Error);

        var rendered = RenderOutcome(output, config.Value, validated.Value.Context, rotated.Value, options);
        return rendered.IsSuccess ? 0 : ConnectionOptionExtensions.Fail(output, rendered.Error);
    }

    private static Result<(string Context, string ClientId, int? TtlDays, int? GraceMinutes)> ValidateInput(RotateOptions options)
    {
        var context = CliInputNormalizer.NormalizeContextName(options.Context);
        if (context.IsFailure) return context.Error;

        var clientId = options.ClientId?.Trim();
        if (string.IsNullOrEmpty(clientId))
            return CliError.Validation("InvalidClientId", "Option --client must not be empty.");

        var ttl = TokenOutputWriter.ParseOptionalInt(options.TtlDays, 1, 3650, "--ttl-days");
        if (ttl.IsFailure) return ttl.Error;

        var grace = TokenOutputWriter.ParseOptionalInt(options.GraceMinutes, 0, 43200, "--grace-minutes");
        if (grace.IsFailure) return grace.Error;

        var outputCheck = TokenOutputWriter.ValidateExplicitOutputPath(options.OutputEnv, options.Force);
        if (outputCheck.IsFailure) return outputCheck.Error;

        return (context.Value, clientId, ttl.Value, grace.Value);
    }

    private static Result RenderOutcome(
        IConsoleOutput output,
        ResolvedConnectionConfig config,
        string contextName,
        RotatedBearerTokenResponseDto rotated,
        RotateOptions options)
    {
        if (options.Json)
        {
            OutputFormatter.WriteJson(output, rotated);
            return Result.Success();
        }

        output.Info("Target: {0}", config.DescribeTarget());
        if (options.PrintToken && string.IsNullOrWhiteSpace(options.OutputEnv))
        {
            output.Warn("One-time rotated bearer token for '{0}' (expires {1:O}):", rotated.ClientId, rotated.TokenExpiresAtUtc.ToUniversalTime());
            output.WriteLine(rotated.BearerToken);
            return Result.Success();
        }

        var written = TokenOutputWriter.WriteClientTokenEnvFile(
            options.OutputEnv, options.Force, contextName, rotated.ClientId, config, rotated.BearerToken, rotated.TokenExpiresAtUtc);
        if (written.IsFailure) return written.Error;

        TokenOutputWriter.RenderSavedClientEnvGuidance(output, written.Value, contextName, rotated.TokenExpiresAtUtc);
        if (rotated.PreviousTokenExpiresAtUtc is { } prev)
            output.Info("Previous token remains valid until {0:O}.", prev.ToUniversalTime());
        return Result.Success();
    }

    private sealed class RotateOptions : ConnectionOptionsBase
    {
        public string? Context { get; set; }
        public string? ClientId { get; set; }
        public string? TtlDays { get; set; }
        public string? GraceMinutes { get; set; }
        public string? OutputEnv { get; set; }
        public bool Force { get; set; }
        public bool PrintToken { get; set; }
    }
}
