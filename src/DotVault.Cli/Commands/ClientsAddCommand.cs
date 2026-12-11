using DotVault.Cli.Common;
using DotVault.Cli.Configuration;
using DotVault.Cli.Core;
using DotVault.Cli.Http;

namespace DotVault.Cli.Commands;

public sealed class ClientsAddCommand(ConnectionConfigResolver resolver, DotVaultApiClient apiClient) : IConsoleCommand
{
    public void Configure(IConsoleCommandBuilder command) => command
        .SetName("clients", "add", "Register or update a runtime client and IP/CIDR allowlist for a context (mints a bearer-token .env file in Bearer mode)")
        .AddOption("--context|-c", "Target context name",
            (value, opts) => opts.Context = value, isRequired: true)
        .AddOption("--client", "Client ID (OAuth azp/client_id or Bearer client identifier)",
            (value, opts) => opts.ClientId = value, isRequired: true)
        .AddOption("--ip", "Comma-separated allowed IPv4/IPv6 addresses or CIDR ranges",
            (value, opts) => opts.AllowedIpRanges = value, isRequired: true)
        .AddOption("--ttl-days", "Bearer token lifetime in days (Bearer mode only; server default: 90)",
            (value, opts) => opts.TtlDays = value)
        .AddOption("--output-env|-o", "Output path for generated .env file when a bearer token is minted (default: ./<client>.env)",
            (value, opts) => opts.OutputEnv = value)
        .AddFlag("--force", "Overwrite --output-env if it already exists",
            (value, opts) => opts.Force = value)
        .AddFlag("--print-token", "Print newly minted bearer token to stdout instead of writing a .env file",
            (value, opts) => opts.PrintToken = value)
        .AddConnectionOptions();

    public async Task<int> ExecuteAsync(IConsoleInput input, IConsoleOutput output, CancellationToken cancellationToken = default)
    {
        var options = input.OptionsAs<ClientsAddOptions>();
        var validated = ValidateInput(options);
        if (validated.IsFailure)
            return ConnectionOptionExtensions.Fail(output, validated.Error);

        var config = resolver.Resolve(options.ToOverrides());
        if (config.IsFailure)
            return ConnectionOptionExtensions.Fail(output, config.Error);

        var upserted = await apiClient.UpsertClientAsync(
            config.Value,
            validated.Value.Context,
            new UpsertClientRequestDto(validated.Value.ClientId, validated.Value.AllowedIpRanges, validated.Value.TtlDays),
            cancellationToken);
        if (upserted.IsFailure)
            return ConnectionOptionExtensions.Fail(output, upserted.Error);

        var rendered = RenderOutcome(output, config.Value, validated.Value.Context, upserted.Value, options);
        return rendered.IsSuccess ? 0 : ConnectionOptionExtensions.Fail(output, rendered.Error);
    }

    private static Result<(string Context, string ClientId, string AllowedIpRanges, int? TtlDays)> ValidateInput(ClientsAddOptions options)
    {
        var context = CliInputNormalizer.NormalizeContextName(options.Context);
        if (context.IsFailure) return context.Error;

        var clientId = options.ClientId?.Trim();
        if (string.IsNullOrEmpty(clientId))
            return CliError.Validation("InvalidClientId", "Option --client must not be empty.");

        var ips = options.AllowedIpRanges?.Trim();
        if (string.IsNullOrEmpty(ips))
            return CliError.Validation("InvalidIpRanges", "Option --ip must contain at least one IP address or CIDR range.");

        var ttl = TokenOutputWriter.ParseOptionalInt(options.TtlDays, 1, 3650, "--ttl-days");
        if (ttl.IsFailure) return ttl.Error;

        var outputCheck = TokenOutputWriter.ValidateExplicitOutputPath(options.OutputEnv, options.Force);
        if (outputCheck.IsFailure) return outputCheck.Error;

        return (context.Value, clientId, ips, ttl.Value);
    }

    private static Result RenderOutcome(
        IConsoleOutput output,
        ResolvedConnectionConfig config,
        string contextName,
        UpsertClientResultDto outcome,
        ClientsAddOptions options)
    {
        string? savedFile = null;
        if (!string.IsNullOrWhiteSpace(outcome.Client.BearerToken) && (!options.PrintToken || !string.IsNullOrWhiteSpace(options.OutputEnv)) && !options.Json)
        {
            var written = TokenOutputWriter.WriteClientTokenEnvFile(
                options.OutputEnv, options.Force, contextName, outcome.Client.ClientId,
                config, outcome.Client.BearerToken, outcome.Client.TokenExpiresAtUtc ?? DateTimeOffset.UtcNow);
            if (written.IsFailure) return written.Error;
            savedFile = written.Value;
        }

        if (options.Json)
            return WriteJsonOutcome(output, outcome, savedFile);

        WriteHumanOutcome(output, config, contextName, outcome, savedFile, options.PrintToken);
        return Result.Success();
    }

    private static Result WriteJsonOutcome(IConsoleOutput output, UpsertClientResultDto outcome, string? savedFile)
    {
        OutputFormatter.WriteJson(output, new { created = outcome.Created, client = outcome.Client, tokenEnvFile = savedFile });
        return Result.Success();
    }

    private static void WriteHumanOutcome(
        IConsoleOutput output,
        ResolvedConnectionConfig config,
        string contextName,
        UpsertClientResultDto outcome,
        string? savedFile,
        bool printToken)
    {
        var verb = outcome.Created ? "Registered" : "Updated";
        output.Info("Target: {0}", config.DescribeTarget());
        output.Success("{0} client '{1}' on context '{2}' (Allowed IPs: {3}).",
            verb, outcome.Client.ClientId, contextName, outcome.Client.AllowedIpRanges);

        if (savedFile is not null)
        {
            TokenOutputWriter.RenderSavedClientEnvGuidance(output, savedFile, contextName, outcome.Client.TokenExpiresAtUtc ?? DateTimeOffset.UtcNow);
        }
        else if (printToken && !string.IsNullOrWhiteSpace(outcome.Client.BearerToken))
        {
            output.Warn("One-time bearer token (will not be shown again; expires {0:O}):", (outcome.Client.TokenExpiresAtUtc ?? DateTimeOffset.UtcNow).ToUniversalTime());
            output.WriteLine(outcome.Client.BearerToken);
        }
    }

    private sealed class ClientsAddOptions : ConnectionOptionsBase
    {
        public string? Context { get; set; }
        public string? ClientId { get; set; }
        public string? AllowedIpRanges { get; set; }
        public string? TtlDays { get; set; }
        public string? OutputEnv { get; set; }
        public bool Force { get; set; }
        public bool PrintToken { get; set; }
    }
}
