using DotVault.Cli.Common;
using DotVault.Cli.Configuration;
using DotVault.Cli.Core;
using DotVault.Cli.Http;

namespace DotVault.Cli.Commands;

public sealed class ContextShowCommand(ConnectionConfigResolver resolver, DotVaultApiClient apiClient) : IConsoleCommand
{
    public void Configure(IConsoleCommandBuilder command) => command
        .SetName("context", "show", "Show details and registered runtime clients for a context")
        .AddArgument("name", "Context name",
            (value, opts) => opts.Name = value, isRequired: true)
        .AddConnectionOptions();

    public async Task<int> ExecuteAsync(IConsoleInput input, IConsoleOutput output, CancellationToken cancellationToken = default)
    {
        var options = input.OptionsAs<ContextShowOptions>();
        var name = CliInputNormalizer.NormalizeContextName(options.Name);
        if (name.IsFailure)
            return ConnectionOptionExtensions.Fail(output, name.Error);

        var config = resolver.Resolve(options.ToOverrides());
        if (config.IsFailure)
            return ConnectionOptionExtensions.Fail(output, config.Error);

        var detail = await apiClient.GetContextAsync(config.Value, name.Value, cancellationToken);
        if (detail.IsFailure)
            return ConnectionOptionExtensions.Fail(output, detail.Error);

        RenderDetail(output, config.Value, detail.Value, options.Json);
        return 0;
    }

    private static void RenderDetail(
        IConsoleOutput output,
        ResolvedConnectionConfig config,
        ContextDetailDto dto,
        bool asJson)
    {
        if (asJson)
        {
            OutputFormatter.WriteJson(output, dto);
            return;
        }

        output.Info("Target: {0}", config.DescribeTarget());
        output.WriteLine("Context:      {0}", dto.Name);
        output.WriteLine("Id:           {0}", dto.Id);
        output.WriteLine("Description:  {0}", dto.Description ?? "(none)");
        output.WriteLine("Created:      {0}", OutputFormatter.FormatTimestamp(dto.CreatedAtUtc));
        output.WriteLine("Updated:      {0}", OutputFormatter.FormatTimestamp(dto.UpdatedAtUtc));
        RenderClients(output, dto.Clients);
    }

    private static void RenderClients(IConsoleOutput output, IReadOnlyList<ContextClientDto> clients)
    {
        output.WriteLine(string.Empty);
        if (clients.Count == 0)
        {
            output.Info("Registered runtime clients: (none)");
            return;
        }

        var rows = clients.Select(c => new[]
        {
            c.ClientId,
            c.AllowedIpRanges,
            OutputFormatter.FormatTimestamp(c.UpdatedAtUtc)
        }).ToList();

        OutputFormatter.WriteTable(output, ["CLIENT ID", "ALLOWED IP RANGES", "UPDATED"], rows);
    }

    private sealed class ContextShowOptions : ConnectionOptionsBase
    {
        public string? Name { get; set; }
    }
}
