using System.Text;
using DotVault.Cli.Common;

namespace DotVault.Cli.Parsing;

public sealed record ValidatedEnvSource(
    string Context,
    string Environment,
    string ConfVariableName,
    IReadOnlyList<string> Keys,
    IReadOnlyList<string> Warnings);

public static class EnvVariableMapper
{
    private static readonly HashSet<string> CanonicalKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "ENDPOINT_URL",
        "OAUTH_TOKEN_URL",
        "OAUTH_CLIENT_ID",
        "OAUTH_CLIENT_SECRET",
        "OAUTH_SCOPES",
        "LOCAL_SECRETS"
    };

    public static string BuildConfVariableName(string context, string environment) =>
        $"DV_{CliInputNormalizer.SanitizeEnvSegment(context)}_{CliInputNormalizer.SanitizeEnvSegment(environment)}_CONF";

    public static string BuildDefaultTemplateFileName(string context, string environment) =>
        $"{context.Trim().ToLowerInvariant()}-{environment.Trim().ToLowerInvariant()}.env";

    public static bool IsLocalSecretsEligible(string environment) =>
        string.Equals(environment, "Local", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(environment, "Development", StringComparison.OrdinalIgnoreCase);

    public static string BuildPrepTemplate(string context, string environment, string? endpointUrl, string? tokenUrl)
    {
        var confVar = BuildConfVariableName(context, environment);
        var sb = new StringBuilder();
        sb.AppendLine($"# DotVault.Client configuration template for {context} ({environment})");
        sb.AppendLine($"# Target host variable: {confVar}");
        sb.AppendLine($"# Apply (encrypted): dotvault env apply --context {context} --env {environment} --source <this-file> --encrypt-output <dest-dir> --scope Machine --delete-source");
        sb.AppendLine($"# Apply (plaintext): dotvault env apply --context {context} --env {environment} --source <this-file> --scope User");
        sb.AppendLine();
        sb.AppendLine($"ENDPOINT_URL={endpointUrl ?? "https://dotvault.dev.example"}");
        sb.AppendLine($"OAUTH_TOKEN_URL={tokenUrl ?? "https://dotvault.dev.example/auth/token"}");
        sb.AppendLine("OAUTH_CLIENT_ID=<context-oauth-client-id>");
        sb.AppendLine("OAUTH_CLIENT_SECRET=<context-oauth-client-secret>");
        sb.AppendLine("# OAUTH_SCOPES=");
        if (IsLocalSecretsEligible(environment))
            sb.AppendLine("# LOCAL_SECRETS=./secrets.json");
        return sb.ToString();
    }

    public static Result<ValidatedEnvSource> ValidateSource(
        string? rawContext,
        string? rawEnvironment,
        IReadOnlyDictionary<string, string> entries,
        bool allowUnknown)
    {
        var context = CliInputNormalizer.NormalizeContextName(rawContext);
        if (context.IsFailure) return context.Error;

        var environment = CliInputNormalizer.NormalizeEnvironment(rawEnvironment);
        if (environment.IsFailure) return environment.Error;

        if (entries.Count == 0)
            return CliError.Validation("EmptyEnvSource", "The .env source file contains no variables.");

        return ValidateKeys(context.Value, environment.Value, entries, allowUnknown);
    }

    public static Result<string> RenderExportScript(string format, string variableName, string value, string scope) =>
        format.Trim().ToLowerInvariant() switch
        {
            "powershell" or "ps1" => $"[System.Environment]::SetEnvironmentVariable('{EscapeSingleQuotes(variableName)}', '{EscapeSingleQuotes(value)}', '{scope}')",
            "cmd" => RenderCmd(variableName, value, scope),
            "sh" or "bash" => $"export {variableName}='{value.Replace("'", "'\"'\"'", StringComparison.Ordinal)}'",
            _ => CliError.Validation("InvalidExportFormat", $"Unsupported --export format '{format}'. Use 'powershell', 'cmd', or 'sh'.")
        };

    public static Result ValidateExportFormat(string? format)
    {
        if (string.IsNullOrWhiteSpace(format))
            return Result.Success();

        return RenderExportScript(format, "DV_CHECK_CONF", "/tmp/check.env", "User").IsSuccess
            ? Result.Success()
            : CliError.Validation("InvalidExportFormat", $"Unsupported --export format '{format}'. Use 'powershell', 'cmd', or 'sh'.");
    }

    private static Result<ValidatedEnvSource> ValidateKeys(
        string context,
        string environment,
        IReadOnlyDictionary<string, string> entries,
        bool allowUnknown)
    {
        var keys = new List<string>(entries.Count);
        var warnings = new List<string>();
        foreach (var rawKey in entries.Keys)
        {
            var checkedKey = ValidateKey(rawKey, allowUnknown);
            if (checkedKey.IsFailure) return checkedKey.Error;

            CheckLocalSecretsWarning(checkedKey.Value, environment, warnings);
            keys.Add(checkedKey.Value);
        }

        return new ValidatedEnvSource(context, environment, BuildConfVariableName(context, environment), keys, warnings);
    }

    private static Result<string> ValidateKey(string rawKey, bool allowUnknown)
    {
        var trimmed = rawKey.Trim();
        var upper = trimmed.ToUpperInvariant();
        if (CanonicalKeys.Contains(upper) || allowUnknown)
            return upper;

        if (upper.StartsWith("DV_", StringComparison.Ordinal))
            return CliError.Validation("PrefixedKeyNotAllowed",
                $"Key '{rawKey}' uses a 'DV_' prefix. Use unprefixed keys [{string.Join(", ", CanonicalKeys)}] inside a DV_*_CONF file, or pass --allow-unknown.");

        return CliError.Validation("UnknownEnvKey",
            $"Unrecognized key '{rawKey}'. Expected one of [{string.Join(", ", CanonicalKeys)}], or pass --allow-unknown.");
    }

    private static void CheckLocalSecretsWarning(string key, string environment, List<string> warnings)
    {
        if (string.Equals(key, "LOCAL_SECRETS", StringComparison.OrdinalIgnoreCase) && !IsLocalSecretsEligible(environment))
            warnings.Add($"'LOCAL_SECRETS' is ignored by DotVault.Client in '{environment}' (only activates in Local or Development environments).");
    }

    private static string RenderCmd(string variableName, string value, string scope)
    {
        var machineFlag = string.Equals(scope, "Machine", StringComparison.OrdinalIgnoreCase) ? " /M" : string.Empty;
        return $"setx {variableName} \"{value.Replace("\"", "\\\"", StringComparison.Ordinal)}\"{machineFlag}";
    }

    private static string EscapeSingleQuotes(string value) =>
        value.Replace("'", "''", StringComparison.Ordinal);
}
