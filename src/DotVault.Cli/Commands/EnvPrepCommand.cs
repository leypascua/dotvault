using DotVault.Cli.Common;
using DotVault.Cli.Configuration;
using DotVault.Cli.Core;
using DotVault.Cli.Parsing;

namespace DotVault.Cli.Commands;

public sealed class EnvPrepCommand(ConnectionConfigResolver configResolver) : IConsoleCommand
{
    public void Configure(IConsoleCommandBuilder command) => command
        .SetName("env", "prep", "Generate a .env configuration template for a DotVault context and environment")
        .AddOption("--context|-c", "DotVault context name (e.g. Acme.OrdersApi)",
            (value, opts) => opts.Context = value, isRequired: true)
        .AddOption("--env|-e", "Target application environment (e.g. Development, Staging, Production)",
            (value, opts) => opts.Environment = value, isRequired: true)
        .AddOption("--output|-o", "Output path for the generated .env file (default: ./<context>-<env>.env)",
            (value, opts) => opts.Output = value)
        .AddOption("--profile|-p", "Optional CLI profile to pre-fill ENDPOINT_URL and OAUTH_TOKEN_URL",
            (value, opts) => opts.Profile = value)
        .AddFlag("--force", "Overwrite the output file if it already exists",
            (value, opts) => opts.Force = value);

    public Task<int> ExecuteAsync(IConsoleInput input, IConsoleOutput output, CancellationToken cancellationToken = default)
    {
        var options = input.OptionsAs<EnvPrepOptions>();
        var result = ExecuteCore(options, output);
        return Task.FromResult(result.IsSuccess ? 0 : ConnectionOptionExtensions.Fail(output, result.Error));
    }

    private Result ExecuteCore(EnvPrepOptions options, IConsoleOutput output)
    {
        var context = CliInputNormalizer.NormalizeContextName(options.Context);
        if (context.IsFailure) return context.Error;

        var environment = CliInputNormalizer.NormalizeEnvironment(options.Environment);
        if (environment.IsFailure) return environment.Error;

        var profilePrefill = ResolveProfilePrefill(options.Profile);
        if (profilePrefill.IsFailure) return profilePrefill.Error;

        var outputPath = ResolveOutputPath(options.Output, context.Value, environment.Value);
        var template = EnvVariableMapper.BuildPrepTemplate(
            context.Value, environment.Value, profilePrefill.Value.EndpointUrl, profilePrefill.Value.TokenUrl, profilePrefill.Value.AuthHeader);

        return WriteTemplate(outputPath, template, options.Force, context.Value, environment.Value, output);
    }

    private Result<(string? EndpointUrl, string? TokenUrl, string? AuthHeader)> ResolveProfilePrefill(string? explicitProfile)
    {
        var selected = configResolver.ResolveSelectedProfile(explicitProfile);
        if (selected.IsFailure)
            return selected.Error;

        var entry = selected.Value.Entry;
        return (entry?.EndpointUrl, entry?.TokenUrl, entry?.AuthHeader);
    }

    private static string ResolveOutputPath(string? explicitOutput, string context, string environment)
    {
        var raw = string.IsNullOrWhiteSpace(explicitOutput)
            ? EnvVariableMapper.BuildDefaultTemplateFileName(context, environment)
            : explicitOutput.Trim();
        return Path.GetFullPath(raw);
    }

    private static Result WriteTemplate(
        string outputPath,
        string template,
        bool force,
        string context,
        string environment,
        IConsoleOutput output)
    {
        if (!force && File.Exists(outputPath))
            return CliError.Io("FileAlreadyExists", $"Output file already exists: '{outputPath}'. Pass --force to overwrite.");

        try
        {
            RestrictedFileStore.WriteAllText(outputPath, template, overwrite: force);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return CliError.Io("TemplateWriteFailed", $"Failed to write template '{outputPath}': {ex.Message}");
        }

        var confVar = EnvVariableMapper.BuildConfVariableName(context, environment);
        output.Success("Created DotVault.Client .env template at '{0}'.", outputPath);
        output.Info("Target variable: {0}", confVar);
        output.Info("Fill in OAUTH_CLIENT_ID / OAUTH_CLIENT_SECRET, then run:");
        output.Info("  dotvault env apply --context {0} --env {1} --source \"{2}\" --encrypt-output <dest-dir> --scope Machine --delete-source",
            context, environment, outputPath);
        return Result.Success();
    }

    private sealed class EnvPrepOptions
    {
        public string? Context { get; set; }
        public string? Environment { get; set; }
        public string? Output { get; set; }
        public string? Profile { get; set; }
        public bool Force { get; set; }
    }
}
