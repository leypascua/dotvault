using DotVault.Cli.Common;
using DotVault.Cli.Configuration;
using DotVault.Cli.Core;
using DotVault.Cli.Http;

namespace DotVault.Cli.Commands;

public sealed class ContextDeleteCommand(
    ConnectionConfigResolver resolver,
    DotVaultApiClient apiClient,
    IConsolePrompt prompt) : IConsoleCommand
{
    public void Configure(IConsoleCommandBuilder command) => command
        .SetName("context", "delete", "Permanently delete a context, its clients, and all secrets from the target server")
        .AddArgument("name", "Context name to delete",
            (value, opts) => opts.Name = value, isRequired: true)
        .AddFlag("--force|-y", "Skip interactive confirmation prompt",
            (value, opts) => opts.Force = value)
        .AddConnectionOptions();

    public async Task<int> ExecuteAsync(IConsoleInput input, IConsoleOutput output, CancellationToken cancellationToken = default)
    {
        var options = input.OptionsAs<ContextDeleteOptions>();
        var name = CliInputNormalizer.NormalizeContextName(options.Name);
        if (name.IsFailure)
            return ConnectionOptionExtensions.Fail(output, name.Error);

        var config = resolver.Resolve(options.ToOverrides());
        if (config.IsFailure)
            return ConnectionOptionExtensions.Fail(output, config.Error);

        var confirmed = EnsureConfirmed(name.Value, config.Value, options.Force);
        if (confirmed.IsFailure)
            return ConnectionOptionExtensions.Fail(output, confirmed.Error);

        var deleted = await apiClient.DeleteContextAsync(config.Value, name.Value, cancellationToken);
        if (deleted.IsFailure)
            return ConnectionOptionExtensions.Fail(output, deleted.Error);

        RenderDeleted(output, config.Value, name.Value, options.Json);
        return 0;
    }

    private Result EnsureConfirmed(string contextName, ResolvedConnectionConfig config, bool force)
    {
        if (force)
            return Result.Success();

        if (!prompt.IsInteractive)
            return CliError.Validation("ConfirmationRequired",
                $"Refusing to delete context '{contextName}' on {config.DescribeTarget()} without --force in non-interactive mode.");

        var accepted = prompt.Confirm(
            $"Delete context '{contextName}' and all its secrets/clients on {config.DescribeTarget()}? [y/N]: ");
        return accepted
            ? Result.Success()
            : CliError.Validation("Aborted", "Context deletion cancelled.");
    }

    private static void RenderDeleted(
        IConsoleOutput output,
        ResolvedConnectionConfig config,
        string contextName,
        bool asJson)
    {
        if (asJson)
        {
            OutputFormatter.WriteJson(output, new { deleted = true, context = contextName, target = config.EndpointUrl });
            return;
        }

        output.Info("Target: {0}", config.DescribeTarget());
        output.Success("Deleted context '{0}'.", contextName);
    }

    private sealed class ContextDeleteOptions : ConnectionOptionsBase
    {
        public string? Name { get; set; }
        public bool Force { get; set; }
    }
}
