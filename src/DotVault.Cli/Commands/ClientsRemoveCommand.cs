using DotVault.Cli.Common;
using DotVault.Cli.Configuration;
using DotVault.Cli.Core;
using DotVault.Cli.Http;

namespace DotVault.Cli.Commands;

public sealed class ClientsRemoveCommand(ConnectionConfigResolver resolver, DotVaultApiClient apiClient) : IConsoleCommand
{
    public void Configure(IConsoleCommandBuilder command) => command
        .SetName("clients", "remove", "Remove a registered runtime OAuth client from a context")
        .AddOption("--context|-c", "Target context name",
            (value, opts) => opts.Context = value, isRequired: true)
        .AddOption("--client", "OAuth client ID to remove",
            (value, opts) => opts.ClientId = value, isRequired: true)
        .AddConnectionOptions();

    public async Task<int> ExecuteAsync(IConsoleInput input, IConsoleOutput output, CancellationToken cancellationToken = default)
    {
        var options = input.OptionsAs<ClientsRemoveOptions>();
        var context = CliInputNormalizer.NormalizeContextName(options.Context);
        if (context.IsFailure)
            return ConnectionOptionExtensions.Fail(output, context.Error);

        var clientId = options.ClientId?.Trim();
        if (string.IsNullOrEmpty(clientId))
            return ConnectionOptionExtensions.Fail(output, CliError.Validation("InvalidClientId", "Option --client must not be empty."));

        var config = resolver.Resolve(options.ToOverrides());
        if (config.IsFailure)
            return ConnectionOptionExtensions.Fail(output, config.Error);

        var removed = await apiClient.DeleteClientAsync(config.Value, context.Value, clientId, cancellationToken);
        if (removed.IsFailure)
            return ConnectionOptionExtensions.Fail(output, removed.Error);

        RenderRemoved(output, config.Value, context.Value, clientId, options.Json);
        return 0;
    }

    private static void RenderRemoved(
        IConsoleOutput output,
        ResolvedConnectionConfig config,
        string contextName,
        string clientId,
        bool asJson)
    {
        if (asJson)
        {
            OutputFormatter.WriteJson(output, new { removed = true, context = contextName, clientId });
            return;
        }

        output.Info("Target: {0}", config.DescribeTarget());
        output.Success("Removed client '{0}' from context '{1}'.", clientId, contextName);
    }

    private sealed class ClientsRemoveOptions : ConnectionOptionsBase
    {
        public string? Context { get; set; }
        public string? ClientId { get; set; }
    }
}
