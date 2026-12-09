using DotVault.Cli.Common;
using DotVault.Cli.Configuration;
using DotVault.Cli.Core;
using DotVault.Cli.Http;

namespace DotVault.Cli.Commands;

public sealed class ClientsListCommand(ConnectionConfigResolver resolver, DotVaultApiClient apiClient) : IConsoleCommand
{
    public void Configure(IConsoleCommandBuilder command) => command
        .SetName("clients", "list", "List registered runtime OAuth clients for a context")
        .AddOption("--context|-c", "Target context name",
            (value, opts) => opts.Context = value, isRequired: true)
        .AddConnectionOptions();

    public async Task<int> ExecuteAsync(IConsoleInput input, IConsoleOutput output, CancellationToken cancellationToken = default)
    {
        var options = input.OptionsAs<ClientsListOptions>();
        var context = CliInputNormalizer.NormalizeContextName(options.Context);
        if (context.IsFailure)
            return ConnectionOptionExtensions.Fail(output, context.Error);

        var config = resolver.Resolve(options.ToOverrides());
        if (config.IsFailure)
            return ConnectionOptionExtensions.Fail(output, config.Error);

        var listed = await apiClient.ListClientsAsync(config.Value, context.Value, cancellationToken);
        if (listed.IsFailure)
            return ConnectionOptionExtensions.Fail(output, listed.Error);

        RenderList(output, config.Value, context.Value, listed.Value, options.Json);
        return 0;
    }

    private static void RenderList(
        IConsoleOutput output,
        ResolvedConnectionConfig config,
        string contextName,
        ContextClientListResponseDto response,
        bool asJson)
    {
        if (asJson)
        {
            OutputFormatter.WriteJson(output, response);
            return;
        }

        output.Info("Target: {0}", config.DescribeTarget());
        if (response.Items.Count == 0)
        {
            output.Info("No runtime clients registered on context '{0}'.", contextName);
            return;
        }

        var rows = response.Items.Select(c => new[]
        {
            c.ClientId,
            c.AllowedIpRanges,
            OutputFormatter.FormatTimestamp(c.CreatedAtUtc),
            OutputFormatter.FormatTimestamp(c.UpdatedAtUtc)
        }).ToList();

        OutputFormatter.WriteTable(output, ["CLIENT ID", "ALLOWED IP RANGES", "CREATED", "UPDATED"], rows);
    }

    private sealed class ClientsListOptions : ConnectionOptionsBase
    {
        public string? Context { get; set; }
    }
}
