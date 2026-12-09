using System.Text;
using DotVault.Cli.Common;

namespace DotVault.Cli.Parsing;

public sealed record MappedEnvVariable(string TargetName, string Value, bool IsSensitive);

public sealed record EnvApplyPlan(
    IReadOnlyList<MappedEnvVariable> Variables,
    IReadOnlyList<string> Warnings);

public static class EnvVariableMapper
{
    private static readonly HashSet<string> EnvironmentLevelKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "ENDPOINT_URL",
        "OAUTH_TOKEN_URL",
        "OAUTH_SCOPES"
    };

    private static readonly HashSet<string> ContextLevelKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "ENDPOINT_URL",
        "OAUTH_TOKEN_URL",
        "OAUTH_CLIENT_ID",
        "OAUTH_CLIENT_SECRET",
        "OAUTH_SCOPES",
        "LOCAL_SECRETS"
    };

    public static Result<EnvApplyPlan> Map(
        string? rawContext,
        string? rawEnvironment,
        IReadOnlyDictionary<string, string> entries,
        bool allowUnknown)
    {
        var env = CliInputNormalizer.NormalizeEnvironment(rawEnvironment);
        if (env.IsFailure)
            return env.Error;

        string? context = null;
        if (!string.IsNullOrWhiteSpace(rawContext))
        {
            var normCtx = CliInputNormalizer.NormalizeContextName(rawContext);
            if (normCtx.IsFailure)
                return normCtx.Error;
            context = normCtx.Value;
        }

        if (entries.Count == 0)
            return CliError.Validation("EmptyEnvSource", "The .env source file contains no variables.");

        return BuildPlan(context, env.Value, entries, allowUnknown);
    }

    public static Result<string> RenderExportScript(string format, IReadOnlyList<MappedEnvVariable> variables, string scope)
    {
        var normalized = format.Trim().ToLowerInvariant();
        return normalized switch
        {
            "powershell" or "ps1" => RenderPowerShell(variables, scope),
            "cmd" => RenderCmd(variables, scope),
            "sh" or "bash" => RenderBash(variables),
            _ => CliError.Validation("InvalidExportFormat", $"Unsupported --export format '{format}'. Use 'powershell', 'cmd', or 'sh'.")
        };
    }

    private static Result<EnvApplyPlan> BuildPlan(
        string? context,
        string environment,
        IReadOnlyDictionary<string, string> entries,
        bool allowUnknown)
    {
        var mapped = new List<MappedEnvVariable>(entries.Count);
        var warnings = new List<string>();
        var prefix = BuildPrefix(context, environment);

        foreach (var (rawKey, value) in entries)
        {
            var resolved = ResolveTargetKey(rawKey, prefix, context is not null, allowUnknown);
            if (resolved.IsFailure)
                return resolved.Error;

            CheckLocalSecretsWarning(resolved.Value, environment, warnings);
            mapped.Add(new MappedEnvVariable(resolved.Value, value, OutputFormatter.IsSensitiveKey(resolved.Value)));
        }

        return new EnvApplyPlan(mapped, warnings);
    }

    private static string BuildPrefix(string? context, string environment)
    {
        var envSeg = CliInputNormalizer.SanitizeEnvSegment(environment);
        return context is null
            ? $"DV_{envSeg}_"
            : $"DV_{CliInputNormalizer.SanitizeEnvSegment(context)}_{envSeg}_";
    }

    private static Result<string> ResolveTargetKey(string rawKey, string prefix, bool hasContext, bool allowUnknown)
    {
        var trimmed = rawKey.Trim();
        if (trimmed.StartsWith("DV_", StringComparison.OrdinalIgnoreCase))
            return ValidatePrefixedKey(trimmed);

        var upper = trimmed.ToUpperInvariant();
        var allowedSet = hasContext ? ContextLevelKeys : EnvironmentLevelKeys;
        if (allowedSet.Contains(upper) || allowUnknown)
            return $"{prefix}{upper}";

        return CliError.Validation("UnknownEnvKey",
            $"Unrecognized key '{rawKey}'. Expected one of [{string.Join(", ", allowedSet)}], a 'DV_*' key, or pass --allow-unknown.");
    }

    private static Result<string> ValidatePrefixedKey(string key) =>
        key.Length > 3
            ? key.ToUpperInvariant()
            : CliError.Validation("InvalidEnvKey", $"Invalid DV_* variable name '{key}'.");

    private static void CheckLocalSecretsWarning(string targetName, string environment, List<string> warnings)
    {
        if (!targetName.EndsWith("_LOCAL_SECRETS", StringComparison.OrdinalIgnoreCase))
            return;

        if (!string.Equals(environment, "Local", StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(environment, "Development", StringComparison.OrdinalIgnoreCase))
            warnings.Add($"'{targetName}' is ignored by DotVault.Client in '{environment}' (LOCAL_SECRETS only activates in empty, Local, or Development environments).");
    }

    private static string RenderPowerShell(IReadOnlyList<MappedEnvVariable> variables, string scope)
    {
        var sb = new StringBuilder();
        foreach (var v in variables)
            sb.AppendLine($"[System.Environment]::SetEnvironmentVariable('{EscapeSingleQuotes(v.TargetName)}', '{EscapeSingleQuotes(v.Value)}', '{scope}')");

        return sb.ToString().TrimEnd();
    }

    private static string RenderCmd(IReadOnlyList<MappedEnvVariable> variables, string scope)
    {
        var machineFlag = string.Equals(scope, "Machine", StringComparison.OrdinalIgnoreCase) ? " /M" : string.Empty;
        var sb = new StringBuilder();
        foreach (var v in variables)
            sb.AppendLine($"setx {v.TargetName} \"{v.Value.Replace("\"", "\\\"", StringComparison.Ordinal)}\"{machineFlag}");

        return sb.ToString().TrimEnd();
    }

    private static string RenderBash(IReadOnlyList<MappedEnvVariable> variables)
    {
        var sb = new StringBuilder();
        foreach (var v in variables)
            sb.AppendLine($"export {v.TargetName}='{v.Value.Replace("'", "'\"'\"'", StringComparison.Ordinal)}'");

        return sb.ToString().TrimEnd();
    }

    private static string EscapeSingleQuotes(string value) =>
        value.Replace("'", "''", StringComparison.Ordinal);
}
