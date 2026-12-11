using System.Globalization;
using DotVault.Cli.Common;
using DotVault.Cli.Configuration;
using DotVault.Cli.Core;
using DotVault.Cli.Parsing;

namespace DotVault.Cli.Commands;

internal static class TokenOutputWriter
{
    public static Result<int?> ParseOptionalInt(string? raw, int min, int max, string optionName)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return (int?)null;

        if (!int.TryParse(raw.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed) || parsed < min || parsed > max)
            return CliError.Validation("InvalidOption", $"Option {optionName} must be an integer between {min} and {max}.");

        return parsed;
    }

    public static Result ValidateExplicitOutputPath(string? outputEnv, bool force)
    {
        if (string.IsNullOrWhiteSpace(outputEnv))
            return Result.Success();

        var fullPath = Path.GetFullPath(outputEnv.Trim());
        if (!force && File.Exists(fullPath))
            return CliError.Io("FileAlreadyExists", $"Output file already exists: '{fullPath}'. Pass --force to overwrite.");

        return Result.Success();
    }

    public static Result<string> WriteClientTokenEnvFile(
        string? explicitOutputPath,
        bool force,
        string contextName,
        string clientId,
        ResolvedConnectionConfig config,
        string bearerToken,
        DateTimeOffset expiresAtUtc)
    {
        var path = ResolveTargetPath(explicitOutputPath, EnvVariableMapper.BuildDefaultClientTokenFileName(clientId), force);
        var content = EnvVariableMapper.BuildBearerClientEnvContent(
            contextName, clientId, config.EndpointUrl, config.AuthHeader, bearerToken, expiresAtUtc);
        return WriteRestrictedText(path, content, force: true);
    }

    public static Result<string> WriteAdminTokenFile(
        string? explicitOutputPath,
        bool force,
        string clientId,
        string bearerToken)
    {
        var defaultName = $"{Path.GetFileNameWithoutExtension(EnvVariableMapper.BuildDefaultClientTokenFileName(clientId))}.token";
        var path = ResolveTargetPath(explicitOutputPath, defaultName, force);
        return WriteRestrictedText(path, bearerToken + Environment.NewLine, force: true);
    }

    public static void RenderSavedClientEnvGuidance(
        IConsoleOutput output,
        string savedPath,
        string contextName,
        DateTimeOffset expiresAtUtc)
    {
        output.Success("Saved bearer-token .env file to '{0}' (restricted permissions, expires {1:O}).", savedPath, expiresAtUtc.ToUniversalTime());
        output.Info("Provision to app host: dotvault env apply --context {0} --env <Environment> --source \"{1}\" --encrypt-output <dest-dir> --scope Machine --delete-source",
            contextName, savedPath);
    }

    private static string ResolveTargetPath(string? explicitOutputPath, string defaultFileName, bool force)
    {
        if (!string.IsNullOrWhiteSpace(explicitOutputPath))
            return Path.GetFullPath(explicitOutputPath.Trim());

        var candidate = Path.GetFullPath(defaultFileName);
        if (force || !File.Exists(candidate))
            return candidate;

        var dir = Path.GetDirectoryName(candidate) ?? Directory.GetCurrentDirectory();
        var stem = Path.GetFileNameWithoutExtension(candidate);
        var ext = Path.GetExtension(candidate);
        return Path.Combine(dir, $"{stem}-{DateTimeOffset.UtcNow:yyyyMMddHHmmss}{ext}");
    }

    private static Result<string> WriteRestrictedText(string path, string content, bool force)
    {
        try
        {
            RestrictedFileStore.WriteAllText(path, content, overwrite: force);
            return path;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return CliError.Io("TokenFileWriteFailed", $"Failed to write token file '{path}': {ex.Message}");
        }
    }
}
