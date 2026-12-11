using System.Text;
using DotVault.Cli.Common;

namespace DotVault.Cli.Parsing;

public sealed record MappedEnvVariable(string TargetName, string Value, bool IsSensitive);

public sealed record EnvApplyPlan(
    IReadOnlyList<MappedEnvVariable> Variables,
    IReadOnlyList<string> Warnings);

public static class EnvVariableMapper
{
    private static readonly HashSet<string> EnvironmentOnlyKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "ENDPOINT_URL",
        "OAUTH_TOKEN_URL",
        "OAUTH_CLIENT_ID",
        "OAUTH_CLIENT_SECRET",
        "OAUTH_SCOPES"
    };

    private static readonly HashSet<string> ContextOnlyKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "OAUTH_CLIENT_ID",
        "OAUTH_CLIENT_SECRET",
        "LOCAL_SECRETS"
    };

    private static readonly HashSet<string> ContextAndEnvKeys = new(StringComparer.OrdinalIgnoreCase)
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
        var context = NormalizeOptional(rawContext, CliInputNormalizer.NormalizeContextName);
        if (context.IsFailure) return context.Error;

        var env = NormalizeOptional(rawEnvironment, CliInputNormalizer.NormalizeEnvironment);
        if (env.IsFailure) return env.Error;

        if (context.Value is null && env.Value is null)
            return CliError.Validation("MissingScope", "Provide --context, --env, or both.");

        if (entries.Count == 0)
            return CliError.Validation("EmptyEnvSource", "The .env source file contains no variables.");

        return BuildPlan(context.Value, env.Value, entries, allowUnknown);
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
        string? environment,
        IReadOnlyDictionary<string, string> entries,
        bool allowUnknown)
    {
        var mapped = new List<MappedEnvVariable>(entries.Count);
        var warnings = new List<string>();
        var prefix = BuildPrefix(context, environment);
        var allowedSet = ResolveAllowedKeys(context is not null, environment is not null);

        foreach (var (rawKey, value) in entries)
        {
            var resolved = ResolveTargetKey(rawKey, prefix, allowedSet, allowUnknown);
            if (resolved.IsFailure)
                return resolved.Error;

            CheckLocalSecretsWarning(resolved.Value, environment, warnings);
            mapped.Add(new MappedEnvVariable(resolved.Value, value, OutputFormatter.IsSensitiveKey(resolved.Value)));
        }

        CheckSharedHostCredentialsWarning(mapped, context, environment, warnings);
        return new EnvApplyPlan(mapped, warnings);
    }

    private static Result<string?> NormalizeOptional(string? raw, Func<string?, Result<string>> normalizer)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return Result.Success<string?>(null);

        var normalized = normalizer(raw);
        return normalized.IsSuccess ? Result.Success<string?>(normalized.Value) : normalized.Error;
    }

    private static HashSet<string> ResolveAllowedKeys(bool hasContext, bool hasEnvironment) => (hasContext, hasEnvironment) switch
    {
        (true, true) => ContextAndEnvKeys,
        (true, false) => ContextOnlyKeys,
        _ => EnvironmentOnlyKeys
    };

    private static string BuildPrefix(string? context, string? environment) => (context, environment) switch
    {
        (not null, not null) => $"DV_{CliInputNormalizer.SanitizeEnvSegment(context)}_{CliInputNormalizer.SanitizeEnvSegment(environment)}_",
        (not null, null) => $"DV_{CliInputNormalizer.SanitizeEnvSegment(context)}_",
        (null, not null) => $"DV_{CliInputNormalizer.SanitizeEnvSegment(environment)}_",
        _ => "DV_"
    };

    private static Result<string> ResolveTargetKey(string rawKey, string prefix, HashSet<string> allowedSet, bool allowUnknown)
    {
        var trimmed = rawKey.Trim();
        if (trimmed.StartsWith("DV_", StringComparison.OrdinalIgnoreCase))
            return ValidatePrefixedKey(trimmed);

        var upper = trimmed.ToUpperInvariant();
        if (allowedSet.Contains(upper) || allowUnknown)
            return $"{prefix}{upper}";

        return CliError.Validation("UnknownEnvKey",
            $"Unrecognized key '{rawKey}'. Expected one of [{string.Join(", ", allowedSet)}], a 'DV_*' key, or pass --allow-unknown.");
    }

    private static Result<string> ValidatePrefixedKey(string key) =>
        key.Length > 3
            ? key.ToUpperInvariant()
            : CliError.Validation("InvalidEnvKey", $"Invalid DV_* variable name '{key}'.");

    private static void CheckLocalSecretsWarning(string targetName, string? environment, List<string> warnings)
    {
        if (environment is null || !targetName.EndsWith("_LOCAL_SECRETS", StringComparison.OrdinalIgnoreCase))
            return;

        if (!string.Equals(environment, "Local", StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(environment, "Development", StringComparison.OrdinalIgnoreCase))
            warnings.Add($"'{targetName}' is ignored by DotVault.Client in '{environment}' (LOCAL_SECRETS only activates in empty, Local, or Development environments).");
    }

    private static void CheckSharedHostCredentialsWarning(
        IReadOnlyList<MappedEnvVariable> mapped,
        string? context,
        string? environment,
        List<string> warnings)
    {
        if (context is not null || environment is null)
            return;

        var envPrefix = $"DV_{CliInputNormalizer.SanitizeEnvSegment(environment)}_OAUTH_CLIENT_";
        if (mapped.Any(v => v.TargetName.StartsWith(envPrefix, StringComparison.OrdinalIgnoreCase)))
            warnings.Add($"Environment-wide OAuth credentials ({envPrefix}*) are shared by all contexts on this host/scope; use only with a least-privilege ContextClient (never an AdminClient).");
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
