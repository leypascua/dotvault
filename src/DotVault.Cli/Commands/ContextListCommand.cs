using DotVault.Cli.Common;
using DotVault.Cli.Configuration;
using DotVault.Cli.Core;
using DotVault.Cli.Http;

namespace DotVault.Cli.Commands;

public sealed class ContextListCommand(ConnectionConfigResolver resolver, DotVaultApiClient apiClient) : IConsoleCommand
{
    public void Configure(IConsoleCommandBuilder command) => command
        .SetName("context", "list", "List all contexts on the target DotVault server")
        .AddConnectionOptions();

    public async Task<int> ExecuteAsync(IConsoleInput input, IConsoleOutput output, CancellationToken cancellationToken = default)
    {
        var options = input.OptionsAs<ConnectionOptionsBase>();
        var config = resolver.Resolve(options.ToOverrides());
        if (config.IsFailure)
            return ConnectionOptionExtensions.Fail(output, config.Error);

        var listed = await apiClient.ListContextsAsync(config.Value, cancellationToken);
        if (listed.IsFailure)
            return ConnectionOptionExtensions.Fail(output, listed.Error);

        RenderList(output, config.Value, listed.Value, options.Json);
        return 0;
    }

    private static void RenderList(
        IConsoleOutput output,
        ResolvedConnectionConfig config,
        ContextListResponseDto response,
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
            output.Info("No contexts found.");
            return;
        }

        var rows = response.Items.Select(c => new[]
        {
            c.Name,
            c.Description ?? string.Empty,
            OutputFormatter.FormatTimestamp(c.CreatedAtUtc),
            OutputFormatter.FormatTimestamp(c.UpdatedAtUtc)
        }).ToList();

        OutputFormatter.WriteTable(output, ["NAME", "DESCRIPTION", "CREATED", "UPDATED"], rows);
    }
}
