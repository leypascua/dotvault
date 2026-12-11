using System.Security;
using System.Text;
using DotVault.Cli.Common;
using DotVault.Cli.Configuration;
using DotVault.Cli.Core;
using DotVault.Cli.Crypto;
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

public sealed class EnvApplyCommand(
    IEnvironmentVariableWriter envWriter,
    ConnectionConfigResolver configResolver) : IConsoleCommand
{
    public void Configure(IConsoleCommandBuilder command) => command
        .SetName("env", "apply", "Export DV_{CTX}_{ENV}_CONF pointing to a plaintext .env or encrypted .envx file")
        .AddOption("--context|-c", "DotVault context name (e.g. Acme.OrdersApi)",
            (value, opts) => opts.Context = value, isRequired: true)
        .AddOption("--env|-e", "Target application environment (e.g. Development, Staging, Production)",
            (value, opts) => opts.Environment = value, isRequired: true)
        .AddOption("--source|-s", "Path to source .env file",
            (value, opts) => opts.Source = value, isRequired: true)
        .AddOption("--encrypt-output", "Destination directory for encrypted {source}.envx output (inherits directory ACLs)",
            (value, opts) => opts.EncryptOutput = value)
        .AddOption("--kms", "Encryption provider for --encrypt-output: dpapi (Windows default) or masterkey",
            (value, opts) => opts.Kms = value)
        .AddOption("--master-key-file", "Path to base64 256-bit master key file (for --kms masterkey)",
            (value, opts) => opts.MasterKeyFile = value)
        .AddOption("--scope", "Target environment scope on Windows: User or Machine (default: User)",
            (value, opts) => opts.Scope = value)
        .AddOption("--export", "Print shell command instead of modifying the machine: powershell, cmd, or sh",
            (value, opts) => opts.Export = value)
        .AddFlag("--dry-run", "Validate source .env and preview DV_{CTX}_{ENV}_CONF without writing files or env vars",
            (value, opts) => opts.DryRun = value)
        .AddFlag("--allow-unknown", "Allow keys outside the canonical DotVault.Client set in source .env",
            (value, opts) => opts.AllowUnknown = value)
        .AddFlag("--delete-source", "Delete plaintext source .env after encrypted output is applied (requires --encrypt-output)",
            (value, opts) => opts.DeleteSource = value);

    public Task<int> ExecuteAsync(IConsoleInput input, IConsoleOutput output, CancellationToken cancellationToken = default)
    {
        var options = input.OptionsAs<EnvApplyOptions>();
        var result = ExecuteCore(options, output);
        return Task.FromResult(result.IsSuccess ? 0 : ConnectionOptionExtensions.Fail(output, result.Error));
    }

    private Result ExecuteCore(EnvApplyOptions options, IConsoleOutput output)
    {
        var validatedOptions = ValidateOptionCombinations(options);
        if (validatedOptions.IsFailure) return validatedOptions.Error;

        var scope = ParseScope(options.Scope);
        if (scope.IsFailure) return scope.Error;

        var parsedFile = DotEnvParser.ParseFile(options.Source ?? string.Empty);
        if (parsedFile.IsFailure) return parsedFile.Error;

        var source = EnvVariableMapper.ValidateSource(options.Context, options.Environment, parsedFile.Value, options.AllowUnknown);
        if (source.IsFailure) return source.Error;

        var plan = BuildExecutionPlan(options, source.Value, scope.Value);
        if (plan.IsFailure) return plan.Error;

        return ExecutePlan(options, plan.Value, scope.Value, output);
    }

    private Result<ApplyPlan> BuildExecutionPlan(
        EnvApplyOptions options,
        ValidatedEnvSource source,
        EnvironmentVariableTarget scope)
    {
        var sourceFullPath = Path.GetFullPath(options.Source!);
        var warnings = new List<string>(source.Warnings);

        if (string.IsNullOrWhiteSpace(options.EncryptOutput))
        {
            CheckPlaintextMachinePathWarning(sourceFullPath, scope, warnings);
            return new ApplyPlan(source, sourceFullPath, sourceFullPath, EncryptKms: null, warnings);
        }

        var kms = ResolveAndValidateKms(options);
        if (kms.IsFailure) return kms.Error;

        var destPath = Path.Combine(Path.GetFullPath(options.EncryptOutput!), EnvFileProtector.BuildEncryptedFileName(sourceFullPath));
        return new ApplyPlan(source, sourceFullPath, destPath, kms.Value, warnings);
    }

    private Result<string> ResolveAndValidateKms(EnvApplyOptions options)
    {
        var kms = EnvFileProtector.ResolveKmsProvider(options.Kms);
        if (kms.IsFailure) return kms.Error;

        if (kms.Value == EnvFileProtector.DpapiKms && !string.IsNullOrWhiteSpace(options.MasterKeyFile))
            return CliError.Validation("MasterKeyFileRequiresMasterKeyKms",
                "'--master-key-file' can only be used with '--kms masterkey'.");

        if (kms.Value == EnvFileProtector.MasterKeyKms)
        {
            var check = EnvFileProtector.ValidateMasterKeySource(options.MasterKeyFile, configResolver.GetEnvironmentVariable);
            if (check.IsFailure) return check.Error;
        }

        return kms.Value;
    }

    private Result ExecutePlan(EnvApplyOptions options, ApplyPlan plan, EnvironmentVariableTarget scope, IConsoleOutput output)
    {
        EmitWarnings(output, plan.Warnings);
        if (options.DryRun)
            return RenderDryRun(output, plan, scope);

        if (plan.EncryptKms is not null)
        {
            var encrypted = EncryptAndWrite(options, plan);
            if (encrypted.IsFailure) return encrypted.Error;
        }

        if (!string.IsNullOrWhiteSpace(options.Export))
            return RenderExport(options, plan, scope, output);

        return ApplyToHost(options, plan, scope, output);
    }

    private Result EncryptAndWrite(EnvApplyOptions options, ApplyPlan plan)
    {
        var rawText = ReadSourceText(plan.SourcePath);
        if (rawText.IsFailure) return rawText.Error;

        var envelope = EnvFileProtector.EncryptToEnvelopeJson(
            rawText.Value,
            plan.Source.Context,
            plan.Source.Environment,
            plan.EncryptKms!,
            options.MasterKeyFile,
            configResolver.GetEnvironmentVariable);
        if (envelope.IsFailure) return envelope.Error;

        var written = EnvFileProtector.WriteEncryptedFile(options.EncryptOutput!, plan.SourcePath, envelope.Value);
        return written.IsSuccess ? Result.Success() : written.Error;
    }

    private Result ApplyToHost(EnvApplyOptions options, ApplyPlan plan, EnvironmentVariableTarget scope, IConsoleOutput output)
    {
        if (!OperatingSystem.IsWindows())
            return CliError.Configuration("UnsupportedPlatform",
                "Persistent User/Machine environment variable mutation is Windows-only. Re-run with '--export sh' or '--export powershell'.");

        var written = WriteVariable(plan.Source.ConfVariableName, plan.TargetConfPath, scope);
        if (written.IsFailure) return written.Error;

        output.Success("Set {0} in {1} scope ({2}).", plan.Source.ConfVariableName, scope, FormatMode(plan.EncryptKms));
        RenderSummaryTable(output, plan);
        TryDeleteSourceFile(options, plan.SourcePath, output, quiet: false);
        return Result.Success();
    }

    private Result WriteVariable(string name, string value, EnvironmentVariableTarget scope)
    {
        try
        {
            envWriter.Set(name, value, scope);
            return Result.Success();
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException)
        {
            return CliError.Io("InsufficientPrivileges",
                $"Permission denied writing {scope} environment variables. Run from an elevated prompt or use '--export powershell'. ({ex.Message})");
        }
    }

    private static Result RenderExport(
        EnvApplyOptions options,
        ApplyPlan plan,
        EnvironmentVariableTarget scope,
        IConsoleOutput output)
    {
        var script = EnvVariableMapper.RenderExportScript(options.Export!, plan.Source.ConfVariableName, plan.TargetConfPath, scope.ToString());
        if (script.IsFailure) return script.Error;

        output.WriteLine(script.Value);
        TryDeleteSourceFile(options, plan.SourcePath, output, quiet: true);
        return Result.Success();
    }

    private static Result RenderDryRun(IConsoleOutput output, ApplyPlan plan, EnvironmentVariableTarget scope)
    {
        output.Info("Dry run: would set {0} in {1} scope ({2}):", plan.Source.ConfVariableName, scope, FormatMode(plan.EncryptKms));
        RenderSummaryTable(output, plan);
        return Result.Success();
    }

    private static void RenderSummaryTable(IConsoleOutput output, ApplyPlan plan) =>
        OutputFormatter.WriteTable(
            output,
            ["VARIABLE", "VALUE", "MODE"],
            [[plan.Source.ConfVariableName, plan.TargetConfPath, FormatMode(plan.EncryptKms)]]);

    private static Result ValidateOptionCombinations(EnvApplyOptions options)
    {
        var exportCheck = EnvVariableMapper.ValidateExportFormat(options.Export);
        if (exportCheck.IsFailure) return exportCheck.Error;

        var hasEncrypt = !string.IsNullOrWhiteSpace(options.EncryptOutput);
        if (!hasEncrypt && options.DeleteSource)
            return CliError.Validation("DeleteSourceRequiresEncryptOutput",
                "'--delete-source' requires '--encrypt-output <dir>' so DV_*_CONF does not point to a deleted file.");

        if (!hasEncrypt && (!string.IsNullOrWhiteSpace(options.Kms) || !string.IsNullOrWhiteSpace(options.MasterKeyFile)))
            return CliError.Validation("KmsRequiresEncryptOutput",
                "'--kms' and '--master-key-file' require '--encrypt-output <dir>'.");

        return Result.Success();
    }

    private static Result<string> ReadSourceText(string fullPath)
    {
        try
        {
            return File.ReadAllText(fullPath, Encoding.UTF8);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return CliError.Io("FileReadFailed", $"Failed to read '{fullPath}': {ex.Message}");
        }
    }

    private static void CheckPlaintextMachinePathWarning(string sourceFullPath, EnvironmentVariableTarget scope, List<string> warnings)
    {
        if (scope != EnvironmentVariableTarget.Machine)
            return;

        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var tempPath = Path.GetTempPath();
        if (IsUnderDirectory(sourceFullPath, userProfile) || IsUnderDirectory(sourceFullPath, tempPath))
            warnings.Add($"Plaintext source '{sourceFullPath}' is inside a user profile or temp folder; IIS AppPool/service accounts typically lack read permission there. Consider '--encrypt-output <shared-acl-dir>' or move the file.");
    }

    private static bool IsUnderDirectory(string candidatePath, string? rootDir)
    {
        if (string.IsNullOrWhiteSpace(rootDir))
            return false;

        var normalizedRoot = Path.GetFullPath(rootDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
            + Path.DirectorySeparatorChar;
        return candidatePath.StartsWith(normalizedRoot, StringComparison.OrdinalIgnoreCase);
    }

    private static void TryDeleteSourceFile(EnvApplyOptions options, string fullPath, IConsoleOutput output, bool quiet)
    {
        if (!options.DeleteSource)
            return;

        RestrictedFileStore.TryDeleteFile(fullPath);
        if (File.Exists(fullPath))
            output.Warn("Could not delete source file '{0}'. Remove it manually.", fullPath);
        else if (!quiet)
            output.Info("Deleted source file '{0}'.", fullPath);
    }

    private static string FormatMode(string? kms) =>
        kms is null ? "plaintext" : $"encrypted ({kms})";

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

    private sealed record ApplyPlan(
        ValidatedEnvSource Source,
        string SourcePath,
        string TargetConfPath,
        string? EncryptKms,
        IReadOnlyList<string> Warnings);

    private sealed class EnvApplyOptions
    {
        public string? Context { get; set; }
        public string? Environment { get; set; }
        public string? Source { get; set; }
        public string? EncryptOutput { get; set; }
        public string? Kms { get; set; }
        public string? MasterKeyFile { get; set; }
        public string? Scope { get; set; }
        public string? Export { get; set; }
        public bool DryRun { get; set; }
        public bool AllowUnknown { get; set; }
        public bool DeleteSource { get; set; }
    }
}
