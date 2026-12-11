using DotVault.Cli.Common;
using DotVault.Cli.Core;
using DotVault.Cli.Crypto;

namespace DotVault.Cli.Commands;

public sealed class EnvKeygenCommand : IConsoleCommand
{
    public void Configure(IConsoleCommandBuilder command) => command
        .SetName("env", "keygen", "Generate a 256-bit base64 master key file for .envx encryption")
        .AddOption("--output|-o", "Output path for the generated master key file",
            (value, opts) => opts.Output = value, isRequired: true)
        .AddFlag("--force", "Overwrite the output file if it already exists",
            (value, opts) => opts.Force = value);

    public Task<int> ExecuteAsync(IConsoleInput input, IConsoleOutput output, CancellationToken cancellationToken = default)
    {
        var options = input.OptionsAs<EnvKeygenOptions>();
        var result = ExecuteCore(options, output);
        return Task.FromResult(result.IsSuccess ? 0 : ConnectionOptionExtensions.Fail(output, result.Error));
    }

    private static Result ExecuteCore(EnvKeygenOptions options, IConsoleOutput output)
    {
        var created = EnvFileProtector.GenerateMasterKeyFile(options.Output ?? string.Empty, options.Force);
        if (created.IsFailure)
            return created.Error;

        output.Success("Generated 256-bit master key file at '{0}'.", created.Value);
        output.Info("Restrict directory/file permissions to the target application identity only.");
        output.Info("Encrypt config: dotvault env apply --context <ctx> --env <env> --source <.env> --encrypt-output <dir> --kms masterkey --master-key-file \"{0}\"",
            created.Value);
        output.Info("App host env:   DV_<CTX>_<ENV>_MASTER_KEY_FILE={0} (or DV_<ENV>_MASTER_KEY_FILE / DV_MASTER_KEY_FILE)",
            created.Value);
        return Result.Success();
    }

    private sealed class EnvKeygenOptions
    {
        public string? Output { get; set; }
        public bool Force { get; set; }
    }
}
