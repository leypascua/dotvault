using DotVault.Cli.Common;

namespace DotVault.Cli.Configuration;

public sealed class ConnectionConfigResolver
{
    public const string ProfileEnvVar = "DOTVAULT_CLI_PROFILE";
    public const string EndpointEnvVar = "DOTVAULT_CLI_ENDPOINT_URL";
    public const string AccessTokenEnvVar = "DOTVAULT_CLI_ACCESS_TOKEN";
    public const string AuthHeaderEnvVar = "DOTVAULT_CLI_AUTH_HEADER";
    public const string TokenUrlEnvVar = "DOTVAULT_CLI_OAUTH_TOKEN_URL";
    public const string ClientIdEnvVar = "DOTVAULT_CLI_OAUTH_CLIENT_ID";
    public const string ClientSecretEnvVar = "DOTVAULT_CLI_OAUTH_CLIENT_SECRET";
    public const string ScopesEnvVar = "DOTVAULT_CLI_OAUTH_SCOPES";

    private readonly CliProfileStore _store;
    private readonly Func<string, string?> _getEnv;

    public ConnectionConfigResolver(CliProfileStore store, Func<string, string?>? getEnv = null)
    {
        _store = store;
        _getEnv = getEnv ?? Environment.GetEnvironmentVariable;
    }

    public string? GetEnvironmentVariable(string name) => _getEnv(name);

    public Result<(string? Name, string Source, CliProfileEntry? Entry)> ResolveSelectedProfile(string? explicitProfileName)
    {
        var loaded = _store.Load();
        if (loaded.IsFailure)
            return loaded.Error;

        var (name, source, explicitSelection) = PickProfileName(explicitProfileName, loaded.Value.DefaultProfile);
        if (name is null)
            return ((string?)null, source, (CliProfileEntry?)null);

        if (loaded.Value.Profiles.TryGetValue(name, out var entry))
            return (name, source, entry);

        return explicitSelection
            ? CliError.Configuration("ProfileNotFound", $"Profile '{name}' (selected via {source}) was not found.")
            : ((string?)null, "none", (CliProfileEntry?)null);
    }

    public Result<ResolvedConnectionConfig> Resolve(ConnectionOverrides overrides)
    {
        var selected = ResolveSelectedProfile(overrides.ProfileName);
        if (selected.IsFailure)
            return selected.Error;

        var endpoint = ResolveEndpoint(overrides.EndpointUrl, selected.Value.Entry?.EndpointUrl);
        if (endpoint.IsFailure)
            return endpoint.Error;

        var authHeader = CliInputNormalizer.NormalizeAuthHeaderName(
            FirstNonEmpty(overrides.AuthHeader, _getEnv(AuthHeaderEnvVar), selected.Value.Entry?.AuthHeader));
        if (authHeader.IsFailure)
            return authHeader.Error;

        var accessToken = ResolveAccessToken(overrides.AccessToken, selected.Value.Entry);
        if (accessToken.IsFailure)
            return accessToken.Error;

        var oauth = ResolveOAuthFields(accessToken.Value, selected.Value.Entry);
        if (oauth.IsFailure)
            return oauth.Error;

        var source = DetermineSource(selected.Value.Source, overrides);
        return new ResolvedConnectionConfig(
            selected.Value.Name,
            source,
            endpoint.Value,
            accessToken.Value,
            oauth.Value.TokenUrl,
            oauth.Value.ClientId,
            oauth.Value.ClientSecret,
            oauth.Value.Scopes,
            authHeader.Value);
    }

    private Result<string?> ResolveAccessToken(string? overrideToken, CliProfileEntry? profile)
    {
        var direct = FirstNonEmpty(overrideToken, _getEnv(AccessTokenEnvVar));
        if (direct is not null)
            return direct;

        if (string.IsNullOrEmpty(profile?.ProtectedBearerToken))
            return (string?)null;

        var decrypted = RestrictedFileStore.UnprotectSecret(profile.ProtectedBearerToken);
        return decrypted.IsSuccess ? (string?)decrypted.Value : decrypted.Error;
    }

    private (string? Name, string Source, bool Explicit) PickProfileName(string? explicitFlag, string? defaultProfile)
    {
        if (!string.IsNullOrWhiteSpace(explicitFlag))
            return (explicitFlag.Trim(), "--profile", true);

        var envProfile = TrimOrNull(_getEnv(ProfileEnvVar));
        if (envProfile is not null)
            return (envProfile, ProfileEnvVar, true);

        var savedDefault = TrimOrNull(defaultProfile);
        return savedDefault is not null ? (savedDefault, "default", false) : (null, "none", false);
    }

    private Result<string> ResolveEndpoint(string? flagEndpoint, string? profileEndpoint)
    {
        var raw = FirstNonEmpty(flagEndpoint, _getEnv(EndpointEnvVar), profileEndpoint);
        if (raw is null)
            return CliError.Configuration("MissingEndpoint",
                $"No DotVault server endpoint is configured. Run 'dotvault profile set <name> --endpoint <url> --default', pass '--endpoint', or set {EndpointEnvVar}.");

        return CliInputNormalizer.NormalizeHttpUrl(raw, "Endpoint URL");
    }

    private Result<OAuthFields> ResolveOAuthFields(string? accessToken, CliProfileEntry? profile)
    {
        var tokenUrl = FirstNonEmpty(_getEnv(TokenUrlEnvVar), profile?.TokenUrl);
        var clientId = FirstNonEmpty(_getEnv(ClientIdEnvVar), profile?.ClientId);
        var scopes = FirstNonEmpty(_getEnv(ScopesEnvVar), profile?.Scopes);

        if (accessToken is not null)
            return new OAuthFields(tokenUrl, clientId, null, scopes);

        var envSecret = TrimOrNull(_getEnv(ClientSecretEnvVar));
        if (envSecret is not null)
            return new OAuthFields(tokenUrl, clientId, envSecret, scopes);

        if (string.IsNullOrEmpty(profile?.ProtectedClientSecret))
            return new OAuthFields(tokenUrl, clientId, null, scopes);

        var decrypted = RestrictedFileStore.UnprotectSecret(profile.ProtectedClientSecret);
        return decrypted.IsSuccess
            ? new OAuthFields(tokenUrl, clientId, decrypted.Value, scopes)
            : decrypted.Error;
    }

    private static string DetermineSource(string profileSource, ConnectionOverrides overrides)
    {
        if (profileSource != "none")
            return profileSource;

        return !string.IsNullOrWhiteSpace(overrides.EndpointUrl) ? "--endpoint" : "env";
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

    private sealed record OAuthFields(string? TokenUrl, string? ClientId, string? ClientSecret, string? Scopes);
}
