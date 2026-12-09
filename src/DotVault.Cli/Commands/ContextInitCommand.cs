using DotVault.Cli.Common;
using DotVault.Cli.Configuration;
using DotVault.Cli.Core;
using DotVault.Cli.Http;

namespace DotVault.Cli.Commands;

public sealed class ContextInitCommand(ConnectionConfigResolver resolver, DotVaultApiClient apiClient) : IConsoleCommand
{
    public void Configure(IConsoleCommandBuilder command) => command
        .SetName("context", "init", "Initialize a new DotVault context on the target server")
        .AddArgument("name", "Context name (e.g. GreeNova.OpsBackend)",
            (value, opts) => opts.Name = value, isRequired: true)
        .AddOption("--description|-d", "Optional context description",
            (value, opts) => opts.Description = value)
        .AddConnectionOptions();

    public async Task<int> ExecuteAsync(IConsoleInput input, IConsoleOutput output, CancellationToken cancellationToken = default)
    {
        var options = input.OptionsAs<ContextInitOptions>();
        var name = CliInputNormalizer.NormalizeContextName(options.Name);
        if (name.IsFailure)
            return ConnectionOptionExtensions.Fail(output, name.Error);

        var config = resolver.Resolve(options.ToOverrides());
        if (config.IsFailure)
            return ConnectionOptionExtensions.Fail(output, config.Error);

        var created = await apiClient.CreateContextAsync(
            config.Value, new CreateContextRequestDto(name.Value, options.Description?.Trim()), cancellationToken);
        if (created.IsFailure)
            return ConnectionOptionExtensions.Fail(output, created.Error);

        RenderCreated(output, config.Value, created.Value, options.Json);
        return 0;
    }

    private static void RenderCreated(
        IConsoleOutput output,
        ResolvedConnectionConfig config,
        ContextSummaryDto dto,
        bool asJson)
    {
        if (asJson)
        {
            OutputFormatter.WriteJson(output, dto);
            return;
        }

        output.Info("Target: {0}", config.DescribeTarget());
        output.Success("Initialized context '{0}' (Id: {1}).", dto.Name, dto.Id);
    }

    private sealed class ContextInitOptions : ConnectionOptionsBase
    {
        public string? Name { get; set; }
        public string? Description { get; set; }
    }
}
