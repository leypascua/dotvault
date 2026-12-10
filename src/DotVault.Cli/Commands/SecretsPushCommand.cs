using DotVault.Cli.Common;
using DotVault.Cli.Configuration;
using DotVault.Cli.Core;
using DotVault.Cli.Http;
using DotVault.Cli.Parsing;

namespace DotVault.Cli.Commands;

public sealed class SecretsPushCommand(ConnectionConfigResolver resolver, DotVaultApiClient apiClient) : IConsoleCommand
{
    public void Configure(IConsoleCommandBuilder command) => command
        .SetName("secrets", "push", "Atomically push secrets from a secrets.json or .env file to DotVault")
        .AddArgument("file", "Path to secrets.json or .env file",
            (value, opts) => opts.FilePath = value, isRequired: true)
        .AddOption("--context|-c", "Target context name (optional when specified inside secrets.json)",
            (value, opts) => opts.Context = value)
        .AddOption("--env|-e", "Target environment name (e.g. Development, Staging, Production)",
            (value, opts) => opts.Environment = value)
        .AddOption("--format", "Input file format: auto, json, or env (default: auto)",
            (value, opts) => opts.Format = value)
        .AddOption("--path", "Target secret path when pushing a .env file (default: /)",
            (value, opts) => opts.Path = value)
        .AddFlag("--dry-run", "Validate file and list target paths/keys without sending values to the server",
            (value, opts) => opts.DryRun = value)
        .AddConnectionOptions();

    public async Task<int> ExecuteAsync(IConsoleInput input, IConsoleOutput output, CancellationToken cancellationToken = default)
    {
        var options = input.OptionsAs<SecretsPushOptions>();
        var parsed = SecretsFileParser.Parse(
            options.FilePath ?? string.Empty, options.Context, options.Environment, options.Format, options.Path);
        if (parsed.IsFailure)
            return ConnectionOptionExtensions.Fail(output, parsed.Error);

        if (options.DryRun)
            return RenderDryRun(output, parsed.Value, options.Json);

        return await PushToServerAsync(options, parsed.Value, output, cancellationToken);
    }

    private async Task<int> PushToServerAsync(
        SecretsPushOptions options,
        ParsedSecretsPush parsed,
        IConsoleOutput output,
        CancellationToken ct)
    {
        var config = resolver.Resolve(options.ToOverrides());
        if (config.IsFailure)
            return ConnectionOptionExtensions.Fail(output, config.Error);

        var pushed = await apiClient.BulkPushSecretsAsync(
            config.Value, parsed.Context, parsed.Environment,
            new BulkPushSecretsRequestDto(parsed.SecretsByPath), ct);
        if (pushed.IsFailure)
            return ConnectionOptionExtensions.Fail(output, pushed.Error);

        RenderPushResult(output, config.Value, parsed, pushed.Value, options.Json);
        return 0;
    }

    private static int RenderDryRun(IConsoleOutput output, ParsedSecretsPush parsed, bool asJson)
    {
        var targets = parsed.SecretsByPath
            .OrderBy(p => p.Key, StringComparer.Ordinal)
            .SelectMany(p => p.Value.Keys.OrderBy(k => k, StringComparer.Ordinal).Select(k => new { path = p.Key, key = k }))
            .ToList();

        if (asJson)
        {
            OutputFormatter.WriteJson(output, new
            {
                dryRun = true,
                context = parsed.Context,
                environment = parsed.Environment,
                count = parsed.TotalEntries,
                items = targets
            });
            return 0;
        }

        output.Info("Dry run: {0} secret(s) validated for context '{1}' ({2}). Values are not displayed.",
            parsed.TotalEntries, parsed.Context, parsed.Environment);
        var rows = targets.Select(t => new[] { t.path, t.key }).ToList();
        OutputFormatter.WriteTable(output, ["PATH", "KEY"], rows);
        return 0;
    }

    private static void RenderPushResult(
        IConsoleOutput output,
        ResolvedConnectionConfig config,
        ParsedSecretsPush parsed,
        BulkPushSecretsResponseDto response,
        bool asJson)
    {
        if (asJson)
        {
            OutputFormatter.WriteJson(output, response);
            return;
        }

        output.Info("Target: {0}", config.DescribeTarget());
        WritePushSummary(output, parsed, response);
        var rows = response.Items
            .Select(i => new[] { i.Path, i.Key, $"v{i.Version}", i.Status ?? "Updated" })
            .ToList();
        OutputFormatter.WriteTable(output, ["PATH", "KEY", "VERSION", "STATUS"], rows);
    }

    private static void WritePushSummary(
        IConsoleOutput output,
        ParsedSecretsPush parsed,
        BulkPushSecretsResponseDto response)
    {
        if (response.UpdatedCount == 0)
        {
            output.Info("No changes detected; {0} secret(s) already up to date in context '{1}' ({2}).",
                response.UnchangedCount, parsed.Context, parsed.Environment);
            return;
        }

        if (response.UnchangedCount > 0)
        {
            output.Success("Pushed {0} secret(s) ({1} unchanged) to context '{2}' ({3}).",
                response.UpdatedCount, response.UnchangedCount, parsed.Context, parsed.Environment);
            return;
        }

        output.Success("Pushed {0} secret(s) to context '{1}' ({2}).",
            response.UpdatedCount, parsed.Context, parsed.Environment);
    }

    private sealed class SecretsPushOptions : ConnectionOptionsBase
    {
        public string? FilePath { get; set; }
        public string? Context { get; set; }
        public string? Environment { get; set; }
        public string? Format { get; set; }
        public string? Path { get; set; }
        public bool DryRun { get; set; }
    }
}
