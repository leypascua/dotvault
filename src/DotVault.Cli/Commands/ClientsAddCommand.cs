using DotVault.Cli.Common;
using DotVault.Cli.Configuration;
using DotVault.Cli.Core;
using DotVault.Cli.Http;

namespace DotVault.Cli.Commands;

public sealed class ClientsAddCommand(ConnectionConfigResolver resolver, DotVaultApiClient apiClient) : IConsoleCommand
{
    public void Configure(IConsoleCommandBuilder command) => command
        .SetName("clients", "add", "Register or update a runtime OAuth client and IP/CIDR allowlist for a context")
        .AddOption("--context|-c", "Target context name",
            (value, opts) => opts.Context = value, isRequired: true)
        .AddOption("--client", "OAuth client ID (azp / client_id claim)",
            (value, opts) => opts.ClientId = value, isRequired: true)
        .AddOption("--ip", "Comma-separated allowed IPv4/IPv6 addresses or CIDR ranges",
            (value, opts) => opts.AllowedIpRanges = value, isRequired: true)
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
            new UpsertClientRequestDto(validated.Value.ClientId, validated.Value.AllowedIpRanges),
            cancellationToken);
        if (upserted.IsFailure)
            return ConnectionOptionExtensions.Fail(output, upserted.Error);

        RenderOutcome(output, config.Value, validated.Value.Context, upserted.Value, options.Json);
        return 0;
    }

    private static Result<(string Context, string ClientId, string AllowedIpRanges)> ValidateInput(ClientsAddOptions options)
    {
        var context = CliInputNormalizer.NormalizeContextName(options.Context);
        if (context.IsFailure) return context.Error;

        var clientId = options.ClientId?.Trim();
        if (string.IsNullOrEmpty(clientId))
            return CliError.Validation("InvalidClientId", "Option --client must not be empty.");

        var ips = options.AllowedIpRanges?.Trim();
        if (string.IsNullOrEmpty(ips))
            return CliError.Validation("InvalidIpRanges", "Option --ip must contain at least one IP address or CIDR range.");

        return (context.Value, clientId, ips);
    }

    private static void RenderOutcome(
        IConsoleOutput output,
        ResolvedConnectionConfig config,
        string contextName,
        UpsertClientResultDto outcome,
        bool asJson)
    {
        if (asJson)
        {
            OutputFormatter.WriteJson(output, new { created = outcome.Created, client = outcome.Client });
            return;
        }

        var verb = outcome.Created ? "Registered" : "Updated";
        output.Info("Target: {0}", config.DescribeTarget());
        output.Success("{0} client '{1}' on context '{2}' (Allowed IPs: {3}).",
            verb, outcome.Client.ClientId, contextName, outcome.Client.AllowedIpRanges);
    }

    private sealed class ClientsAddOptions : ConnectionOptionsBase
    {
        public string? Context { get; set; }
        public string? ClientId { get; set; }
        public string? AllowedIpRanges { get; set; }
    }
}
