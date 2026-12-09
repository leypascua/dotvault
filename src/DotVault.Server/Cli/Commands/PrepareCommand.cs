using DotVault.Cli.Core;
using DotVault.Server.Configuration;

namespace DotVault.Server.Cli.Commands;

public sealed class PrepareCommand : IConsoleCommand
{
    public const string DefaultOutputFileName = "dotvault.install.env";

    public void Configure(IConsoleCommandBuilder command) => command
        .SetName("prepare", "Generate a temporary installation .env configuration template")
        .AddOption("--output|-o", $"Output file path (default: ./{DefaultOutputFileName})",
            (value, opts) => opts.Output = value)
        .AddOption("--env|-e", "Target ASP.NET Core environment name (default: Production)",
            (value, opts) => opts.Environment = value)
        .AddFlag("--force", "Overwrite the output file if it already exists",
            (value, opts) => opts.Force = value);

    public Task<int> ExecuteAsync(IConsoleInput input, IConsoleOutput output, CancellationToken cancellationToken = default)
    {
        var options = input.OptionsAs<PrepareOptions>();
        var envName = string.IsNullOrWhiteSpace(options.Environment)
            ? ConfigurationBootstrap.ResolveEnvironmentName()
            : options.Environment.Trim();
        var targetPath = Path.GetFullPath(
            string.IsNullOrWhiteSpace(options.Output) ? DefaultOutputFileName : options.Output.Trim());

        return Task.FromResult(WriteTemplate(targetPath, envName, options.Force, output));
    }

    private static int WriteTemplate(string targetPath, string envName, bool force, IConsoleOutput output)
    {
        if (!force && File.Exists(targetPath))
        {
            output.Error("File already exists: '{0}'. Use --force to overwrite.", targetPath);
            return 1;
        }

        try
        {
            var content = InstallConfigLoader.BuildTemplate(envName) + Environment.NewLine;
            RestrictedFileWriter.WriteAllText(targetPath, content, overwrite: force);
            output.Success("Generated temporary installation config: '{0}' (restricted permissions).", targetPath);
            output.Info("Edit the file with paths, DDL connection string, and OIDC metadata, then run:");
            output.WriteLine("  DotVault.Server install --config \"{0}\"", targetPath);
            return 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            output.Error("Failed to write temporary installation config: {0}", ex.Message);
            return 1;
        }
    }

    private sealed class PrepareOptions
    {
        public string? Output { get; set; }
        public string? Environment { get; set; }
        public bool Force { get; set; }
    }
}
