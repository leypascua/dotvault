namespace DotVault.Client.Internal;

internal sealed record ResolvedEnvironmentConfig(
    string EffectiveEnvironment,
    string RemoteEnvironment,
    string? LocalSecretsFilePath,
    string? EndpointUrl,
    string? TokenUrl,
    string? ClientId,
    string? ClientSecret,
    string? Scope,
    string? AuthBearerToken = null,
    string? AuthBearerTokenConfPath = null,
    string? AuthHeaderName = null);

internal static class EnvironmentConfigResolver
{
    public const string DefaultRemoteEnvironment = "Production";

    public static string ResolveEffectiveEnvironment(string? explicitEnvironment, Func<string, string?>? getEnv = null)
    {
        var reader = getEnv ?? Environment.GetEnvironmentVariable;
        return FirstNonEmpty(
            explicitEnvironment,
            reader("ASPNETCORE_ENVIRONMENT"),
            reader("DOTNET_ENVIRONMENT")) ?? string.Empty;
    }

    public static bool IsLocalSecretsEligible(string? effectiveEnvironment)
    {
        var trimmed = effectiveEnvironment?.Trim();
        return string.IsNullOrEmpty(trimmed)
            || string.Equals(trimmed, "Local", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "Development", StringComparison.OrdinalIgnoreCase);
    }

    public static string SanitizeSegment(string value) =>
        value.Trim().ToUpperInvariant().Replace('.', '_').Replace('-', '_');

    public static string? ResolveLocalSecretsPath(
        string? context,
        string? effectiveEnvironment,
        Func<string, string?>? getEnv = null)
    {
        if (!IsLocalSecretsEligible(effectiveEnvironment) || string.IsNullOrWhiteSpace(context))
            return null;

        var reader = getEnv ?? Environment.GetEnvironmentVariable;
        var env = effectiveEnvironment?.Trim();
        return string.IsNullOrEmpty(env)
            ? LookupContextOnly(context!, "LOCAL_SECRETS", reader)
            : LookupContextAndEnv(context!, env!, "LOCAL_SECRETS", reader);
    }

    public static ResolvedEnvironmentConfig Resolve(
        string? context,
        string? explicitEnvironment,
        Func<string, string?>? getEnv = null)
    {
        var reader = getEnv ?? Environment.GetEnvironmentVariable;
        var effectiveEnv = ResolveEffectiveEnvironment(explicitEnvironment, reader);
        var remoteEnv = string.IsNullOrEmpty(effectiveEnv) ? DefaultRemoteEnvironment : effectiveEnv;
        var (confPath, confValues) = LoadConfValues(context, remoteEnv, reader);
        var localSecrets = ResolveLocalSecrets(context, effectiveEnv, remoteEnv, confValues, reader);

        var endpoint = ResolveSetting(context, remoteEnv, "ENDPOINT_URL", includeEnvDefault: true, confValues, reader);
        var tokenUrl = ResolveSetting(context, remoteEnv, "OAUTH_TOKEN_URL", includeEnvDefault: true, confValues, reader);
        var (clientId, clientSecret) = ResolveClientCredentials(context, remoteEnv, confValues, reader);
        var scope = ResolveSetting(context, remoteEnv, "OAUTH_SCOPES", includeEnvDefault: true, confValues, reader);
        var (bearerToken, fromConf) = ResolveBearerToken(context, remoteEnv, confValues, reader);
        var authHeader = ResolveSetting(context, remoteEnv, "AUTH_HEADER", includeEnvDefault: true, confValues, reader);

        return new ResolvedEnvironmentConfig(
            effectiveEnv, remoteEnv, localSecrets, endpoint, tokenUrl, clientId, clientSecret, scope,
            bearerToken, fromConf ? confPath : null, authHeader);
    }

    private static (string? ConfPath, IReadOnlyDictionary<string, string>? Values) LoadConfValues(
        string? context,
        string remoteEnv,
        Func<string, string?> reader)
    {
        if (string.IsNullOrWhiteSpace(context))
            return (null, null);

        var confPath = LookupContextAndEnv(context!, remoteEnv, "CONF", reader);
        return confPath is null
            ? (null, null)
            : (confPath, EnvConfFileLoader.Load(confPath, context!, remoteEnv, reader).GetValueOrThrow());
    }

    private static (string? Token, bool FromConf) ResolveBearerToken(
        string? context,
        string environment,
        IReadOnlyDictionary<string, string>? confValues,
        Func<string, string?> reader)
    {
        if (!string.IsNullOrWhiteSpace(context))
        {
            var directEnv = LookupContextAndEnv(context!, environment, "AUTH_BEARER_TOKEN", reader);
            if (directEnv is not null)
                return (directEnv, false);

            var fromConf = LookupConfValue(confValues, "AUTH_BEARER_TOKEN");
            if (fromConf is not null)
                return (fromConf, true);

            var contextWide = LookupContextOnly(context!, "AUTH_BEARER_TOKEN", reader);
            if (contextWide is not null)
                return (contextWide, false);
        }

        return (LookupEnvOnly(environment, "AUTH_BEARER_TOKEN", reader), false);
    }

    private static string? ResolveLocalSecrets(
        string? context,
        string effectiveEnv,
        string remoteEnv,
        IReadOnlyDictionary<string, string>? confValues,
        Func<string, string?> reader)
    {
        var fromEnv = ResolveLocalSecretsPath(context, effectiveEnv, reader);
        if (fromEnv is not null)
            return fromEnv;

        return IsLocalSecretsEligible(remoteEnv) ? LookupConfValue(confValues, "LOCAL_SECRETS") : null;
    }

    private static (string? ClientId, string? ClientSecret) ResolveClientCredentials(
        string? context,
        string environment,
        IReadOnlyDictionary<string, string>? confValues,
        Func<string, string?> reader)
    {
        if (!string.IsNullOrWhiteSpace(context))
        {
            var scoped = LookupPair(suffix => LookupTier1(context!, environment, suffix, confValues, reader));
            if (HasAny(scoped))
                return scoped;

            var contextWide = LookupPair(suffix => LookupContextOnly(context!, suffix, reader));
            if (HasAny(contextWide))
                return contextWide;
        }

        return LookupPair(suffix => LookupEnvOnly(environment, suffix, reader));
    }

    private static (string? ClientId, string? ClientSecret) LookupPair(Func<string, string?> lookup) =>
        (lookup("OAUTH_CLIENT_ID"), lookup("OAUTH_CLIENT_SECRET"));

    private static bool HasAny((string? ClientId, string? ClientSecret) pair) =>
        pair.ClientId is not null || pair.ClientSecret is not null;

    private static string? ResolveSetting(
        string? context,
        string environment,
        string suffix,
        bool includeEnvDefault,
        IReadOnlyDictionary<string, string>? confValues,
        Func<string, string?> reader)
    {
        if (!string.IsNullOrWhiteSpace(context))
        {
            var scoped = LookupTier1(context!, environment, suffix, confValues, reader);
            if (!string.IsNullOrEmpty(scoped))
                return scoped;
        }

        return includeEnvDefault ? LookupEnvOnly(environment, suffix, reader) : null;
    }

    private static string? LookupTier1(
        string context,
        string environment,
        string suffix,
        IReadOnlyDictionary<string, string>? confValues,
        Func<string, string?> reader) =>
        FirstNonEmpty(LookupContextAndEnv(context, environment, suffix, reader), LookupConfValue(confValues, suffix));

    private static string? LookupConfValue(IReadOnlyDictionary<string, string>? confValues, string key) =>
        confValues is not null && confValues.TryGetValue(key, out var raw) ? TrimOrNull(raw) : null;

    private static string? LookupContextOnly(string context, string suffix, Func<string, string?> reader)
    {
        var sanitized = SanitizeSegment(context);
        var rawUpper = context.Trim().ToUpperInvariant();
        return FirstNonEmpty(
            reader($"DV_{sanitized}_{suffix}"),
            rawUpper != sanitized ? reader($"DV_{rawUpper}_{suffix}") : null);
    }

    private static string? LookupContextAndEnv(
        string context,
        string environment,
        string suffix,
        Func<string, string?> reader)
    {
        var ctxSanitized = SanitizeSegment(context);
        var envSanitized = SanitizeSegment(environment);
        var ctxRaw = context.Trim().ToUpperInvariant();
        var envRaw = environment.Trim().ToUpperInvariant();

        var primary = reader($"DV_{ctxSanitized}_{envSanitized}_{suffix}");
        if (!string.IsNullOrWhiteSpace(primary))
            return primary!.Trim();

        if (ctxRaw != ctxSanitized || envRaw != envSanitized)
            return TrimOrNull(reader($"DV_{ctxRaw}_{envRaw}_{suffix}"));

        return null;
    }

    private static string? LookupEnvOnly(string environment, string suffix, Func<string, string?> reader)
    {
        var sanitized = SanitizeSegment(environment);
        var rawUpper = environment.Trim().ToUpperInvariant();
        return FirstNonEmpty(
            reader($"DV_{sanitized}_{suffix}"),
            rawUpper != sanitized ? reader($"DV_{rawUpper}_{suffix}") : null);
    }

    private static string? FirstNonEmpty(params string?[] candidates)
    {
        foreach (var candidate in candidates)
        {
            var trimmed = TrimOrNull(candidate);
            if (trimmed is not null)
                return trimmed;
        }

        return null;
    }

    private static string? TrimOrNull(string? value)
    {
        var trimmed = value?.Trim();
        return string.IsNullOrEmpty(trimmed) ? null : trimmed;
    }
}
