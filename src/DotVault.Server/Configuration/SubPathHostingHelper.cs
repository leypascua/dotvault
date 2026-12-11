using DotVault.Server.Auth;
using DotVault.Server.Common;

namespace DotVault.Server.Configuration;

public sealed record OnboardingHostingConfig(string? PathBase, ForwardedHeadersConfig ForwardedHeaders);

public static class SubPathHostingHelper
{
    public const string PathBaseEnvVarName = ServerEnvVars.PathBase;
    public const string AspNetCorePathBaseEnvVarName = "ASPNETCORE_PATHBASE";
    public const string ForwardedHeadersEnabledEnvVarName = ServerEnvVars.ForwardedHeadersEnabled;

    public static Result<string?> NormalizePathBase(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return Result.Success<string?>(null);

        var trimmed = raw.Trim();
        if (trimmed == "/")
            return Result.Success<string?>(null);

        if (ContainsInvalidCharacters(trimmed))
            return Error.Validation("InvalidPathBase", "PathBase cannot contain whitespace, backslashes, query strings, fragments, or control characters.");

        var normalized = (trimmed.StartsWith('/') ? trimmed : "/" + trimmed).TrimEnd('/');
        if (HasInvalidSegments(normalized))
            return Error.Validation("InvalidPathBase", $"PathBase '{raw}' contains empty or relative path segments.");

        return Result.Success<string?>(normalized);
    }

    public static string? ResolveNormalPathBase(DotVaultServerOptions options, IConfiguration configuration)
    {
        var raw = !string.IsNullOrWhiteSpace(options.PathBase)
            ? options.PathBase
            : configuration[AspNetCorePathBaseEnvVarName];

        var normalized = NormalizePathBase(raw);
        if (normalized.IsFailure)
            throw new InvalidOperationException(normalized.Error.Message);

        return normalized.Value;
    }

    public static OnboardingHostingConfig ResolveForOnboarding(IConfiguration configuration)
    {
        var rawPathBase = FirstConcreteValue(
            configuration[PathBaseEnvVarName],
            configuration[AspNetCorePathBaseEnvVarName],
            configuration["DotVault:Server:PathBase"]);

        var normalized = NormalizePathBase(rawPathBase);
        if (normalized.IsFailure)
            throw new InvalidOperationException(normalized.Error.Message);

        var forwarded = ResolveOnboardingForwardedHeaders(configuration);
        return new OnboardingHostingConfig(normalized.Value, forwarded);
    }

    public static void UseDotVaultProxyAndPathBase(
        this WebApplication app,
        ForwardedHeadersConfig forwardedConfig,
        string? pathBase)
    {
        if (forwardedConfig.Enabled)
            app.UseForwardedHeaders();

        if (!string.IsNullOrEmpty(pathBase))
            app.UsePathBase(pathBase);
    }

    private static ForwardedHeadersConfig ResolveOnboardingForwardedHeaders(IConfiguration configuration)
    {
        var enabledRaw = FirstConcreteValue(
            configuration[ForwardedHeadersEnabledEnvVarName],
            configuration["DotVault:Server:Auth:ForwardedHeaders:Enabled"]);

        if (!bool.TryParse(enabledRaw, out var enabled) || !enabled)
            return new ForwardedHeadersConfig();

        var section = configuration.GetSection("DotVault:Server:Auth:ForwardedHeaders");
        var proxies = section.GetSection("KnownProxies").Get<List<string>>() ?? [];
        var networks = section.GetSection("KnownNetworks").Get<List<string>>() ?? [];
        return new ForwardedHeadersConfig
        {
            Enabled = true,
            KnownProxies = proxies,
            KnownNetworks = networks
        };
    }

    private static string? FirstConcreteValue(params string?[] candidates)
    {
        foreach (var candidate in candidates)
        {
            if (string.IsNullOrWhiteSpace(candidate))
                continue;

            var trimmed = candidate.Trim();
            if (!trimmed.Contains("${", StringComparison.Ordinal))
                return trimmed;
        }

        return null;
    }

    private static bool ContainsInvalidCharacters(string value)
    {
        foreach (var ch in value)
        {
            if (char.IsWhiteSpace(ch) || char.IsControl(ch) || ch is '?' or '#' or '\\')
                return true;
        }

        return false;
    }

    private static bool HasInvalidSegments(string normalized)
    {
        var segments = normalized[1..].Split('/');
        foreach (var segment in segments)
        {
            if (segment.Length == 0 || segment is "." or "..")
                return true;
        }

        return false;
    }
}
