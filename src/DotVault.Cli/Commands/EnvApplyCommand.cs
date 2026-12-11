using System.Security;
using DotVault.Cli.Common;
using DotVault.Cli.Core;
using DotVault.Cli.Parsing;

namespace DotVault.Cli.Commands;

public interface IEnvironmentVariableWriter
{
    void Set(string name, string value, EnvironmentVariableTarget target);
}

public sealed class SystemEnvironmentVariableWriter : IEnvironmentVariableWriter
{
    public void Set(string name, string value, EnvironmentVariableTarget target) =>
        Environment.SetEnvironmentVariable(name, value, target);
}

public sealed class EnvApplyCommand(IEnvironmentVariableWriter envWriter) : IConsoleCommand
{
    public void Configure(IConsoleCommandBuilder command) => command
        .SetName("env", "apply", "Provision DV_* environment variables for DotVault.Client apps from a .env file")
        .AddOption("--env|-e", "Optional target application environment (omit with --context for DV_{CTX}_* defaults)",
            (value, opts) => opts.Environment = value)
        .AddOption("--source|-s", "Path to source .env file",
            (value, opts) => opts.Source = value, isRequired: true)
        .AddOption("--context|-c", "Optional DotVault context name (omit with --env for environment-wide DV_{ENV}_* defaults)",
            (value, opts) => opts.Context = value)
        .AddOption("--scope", "Target environment scope on Windows: User or Machine (default: User)",
            (value, opts) => opts.Scope = value)
        .AddOption("--export", "Print shell commands instead of modifying the machine: powershell, cmd, or sh",
            (value, opts) => opts.Export = value)
        .AddFlag("--dry-run", "Preview mapped DV_* variable names (with masked secrets) without applying",
            (value, opts) => opts.DryRun = value)
        .AddFlag("--allow-unknown", "Allow unprefixed keys outside the canonical DotVault.Client DV_* set",
            (value, opts) => opts.AllowUnknown = value)
        .AddFlag("--delete-source", "Delete the source .env file after variables are applied successfully",
            (value, opts) => opts.DeleteSource = value);

    public Task<int> ExecuteAsync(IConsoleInput input, IConsoleOutput output, CancellationToken cancellationToken = default)
    {
        var options = input.OptionsAs<EnvApplyOptions>();
        var result = ExecuteCore(options, output);
        return Task.FromResult(result.IsSuccess ? 0 : ConnectionOptionExtensions.Fail(output, result.Error));
    }

    private Result ExecuteCore(EnvApplyOptions options, IConsoleOutput output)
    {
        var scope = ParseScope(options.Scope);
        if (scope.IsFailure) return scope.Error;

        var parsedFile = DotEnvParser.ParseFile(options.Source ?? string.Empty);
        if (parsedFile.IsFailure) return parsedFile.Error;

        var plan = EnvVariableMapper.Map(options.Context, options.Environment, parsedFile.Value, options.AllowUnknown);
        if (plan.IsFailure) return plan.Error;

        EmitWarnings(output, plan.Value.Warnings);
        if (!string.IsNullOrWhiteSpace(options.Export))
            return RenderExport(output, options.Export, plan.Value, scope.Value);

        if (options.DryRun)
            return RenderDryRun(output, plan.Value, scope.Value);

        return ApplyToHost(options, plan.Value, scope.Value, output);
    }

    private Result ApplyToHost(
        EnvApplyOptions options,
        EnvApplyPlan plan,
        EnvironmentVariableTarget scope,
        IConsoleOutput output)
    {
        if (!OperatingSystem.IsWindows())
            return CliError.Configuration("UnsupportedPlatform",
                "Persistent User/Machine environment variable mutation is Windows-only. Re-run with '--export sh' or '--export powershell'.");

        var written = WriteVariables(plan.Variables, scope);
        if (written.IsFailure)
            return written.Error;

        output.Success("Applied {0} DV_* environment variable(s) to {1} scope.", plan.Variables.Count, scope);
        RenderMaskedTable(output, plan.Variables);
        TryDeleteSourceFile(options, output);
        return Result.Success();
    }

    private Result WriteVariables(IReadOnlyList<MappedEnvVariable> variables, EnvironmentVariableTarget scope)
    {
        try
        {
            foreach (var variable in variables)
                envWriter.Set(variable.TargetName, variable.Value, scope);

            return Result.Success();
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException)
        {
            return CliError.Io("InsufficientPrivileges",
                $"Permission denied writing {scope} environment variables. Run from an elevated prompt or use '--export powershell'. ({ex.Message})");
        }
    }

    private static Result RenderExport(
        IConsoleOutput output,
        string format,
        EnvApplyPlan plan,
        EnvironmentVariableTarget scope)
    {
        var script = EnvVariableMapper.RenderExportScript(format, plan.Variables, scope.ToString());
        if (script.IsFailure)
            return script.Error;

        output.WriteLine(script.Value);
        return Result.Success();
    }

    private static Result RenderDryRun(IConsoleOutput output, EnvApplyPlan plan, EnvironmentVariableTarget scope)
    {
        output.Info("Dry run: {0} DV_* variable(s) would be written to {1} scope:", plan.Variables.Count, scope);
        RenderMaskedTable(output, plan.Variables);
        return Result.Success();
    }

    private static void RenderMaskedTable(IConsoleOutput output, IReadOnlyList<MappedEnvVariable> variables)
    {
        var rows = variables
            .Select(v => new[] { v.TargetName, v.IsSensitive ? "********" : v.Value })
            .ToList();
        OutputFormatter.WriteTable(output, ["VARIABLE", "VALUE"], rows);
    }

    private static void TryDeleteSourceFile(EnvApplyOptions options, IConsoleOutput output)
    {
        if (!options.DeleteSource || string.IsNullOrWhiteSpace(options.Source))
            return;

        var fullPath = Path.GetFullPath(options.Source);
        RestrictedFileStore.TryDeleteFile(fullPath);
        if (File.Exists(fullPath))
            output.Warn("Could not delete source file '{0}'. Remove it manually.", fullPath);
        else
            output.Info("Deleted source file '{0}'.", fullPath);
    }

    private static void EmitWarnings(IConsoleOutput output, IReadOnlyList<string> warnings)
    {
        foreach (var warning in warnings)
            output.Warn("{0}", warning);
    }

    private static Result<EnvironmentVariableTarget> ParseScope(string? rawScope)
    {
        if (string.IsNullOrWhiteSpace(rawScope))
            return EnvironmentVariableTarget.User;

        return rawScope.Trim().ToLowerInvariant() switch
        {
            "user" => EnvironmentVariableTarget.User,
            "machine" => EnvironmentVariableTarget.Machine,
            _ => CliError.Validation("InvalidScope", $"Invalid --scope '{rawScope}'. Use 'User' or 'Machine'.")
        };
    }

    private sealed class EnvApplyOptions
    {
        public string? Environment { get; set; }
        public string? Source { get; set; }
        public string? Context { get; set; }
        public string? Scope { get; set; }
        public string? Export { get; set; }
        public bool DryRun { get; set; }
        public bool AllowUnknown { get; set; }
        public bool DeleteSource { get; set; }
    }
}
