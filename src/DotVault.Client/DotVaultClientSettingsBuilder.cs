using System.Net.Http;
using DotVault.Client.Auth;
using DotVault.Client.Internal;

namespace DotVault.Client;

public sealed class DotVaultClientSettingsBuilder
{
    private string? _hostUri;
    private string? _defaultContext;
    private string? _defaultEnvironment;
    private bool _fromEnvironmentRequested;
    private TimeSpan _timeout = TimeSpan.FromSeconds(30);
    private int _maxRetries = 3;
    private TimeSpan _retryInitialDelay = TimeSpan.FromMilliseconds(500);
    private TimeSpan? _cacheTtl;
    private OAuthClientCredentialsOptions? _oauthOptions;
    private string? _staticAccessToken;
    private Func<CancellationToken, Task<string>>? _tokenProvider;
    private HttpClient? _httpClient;
    private bool _disposeHttpClient;
    private HttpMessageHandler? _httpMessageHandler;
    private bool _disposeHttpMessageHandler;
    private Func<string, string?> _environmentReader = Environment.GetEnvironmentVariable;
    private Func<DateTimeOffset> _utcNow = () => DateTimeOffset.UtcNow;
    private Func<TimeSpan, CancellationToken, Task> _delay = Task.Delay;
    private bool _requireWireEncryption = true;
    private string? _authHeaderName;

    public DotVaultClientSettingsBuilder WithHostUri(string hostUri)
    {
        _hostUri = hostUri;
        return this;
    }

    public DotVaultClientSettingsBuilder WithContext(string context)
    {
        _defaultContext = context;
        return this;
    }

    public DotVaultClientSettingsBuilder WithEnvironment(string environment)
    {
        _defaultEnvironment = environment;
        return this;
    }

    public DotVaultClientSettingsBuilder WithTimeout(TimeSpan timeout)
    {
        if (timeout <= TimeSpan.Zero)
            throw new DotVaultException("Timeout must be greater than zero.", "InvalidSettings");

        _timeout = timeout;
        return this;
    }

    public DotVaultClientSettingsBuilder WithRetryPolicy(int maxRetries, TimeSpan initialDelay)
    {
        if (maxRetries < 0)
            throw new DotVaultException("MaxRetries must be >= 0.", "InvalidSettings");
        if (initialDelay < TimeSpan.Zero)
            throw new DotVaultException("InitialDelay must be >= 0.", "InvalidSettings");

        _maxRetries = maxRetries;
        _retryInitialDelay = initialDelay;
        return this;
    }

    public DotVaultClientSettingsBuilder WithCache(TimeSpan ttl)
    {
        if (ttl <= TimeSpan.Zero)
            throw new DotVaultException("Cache TTL must be greater than zero.", "InvalidSettings");

        _cacheTtl = ttl;
        return this;
    }

    public DotVaultClientSettingsBuilder WithOAuthClientCredentials(OAuthClientCredentialsOptions options)
    {
        _oauthOptions = options ?? throw new DotVaultException("OAuth options are required.", "InvalidOAuthOptions");
        _staticAccessToken = null;
        _tokenProvider = null;
        return this;
    }

    public DotVaultClientSettingsBuilder WithAccessToken(string accessToken)
    {
        if (string.IsNullOrWhiteSpace(accessToken))
            throw new DotVaultException("Access token must not be empty.", "InvalidAccessToken");

        _staticAccessToken = accessToken.Trim();
        _oauthOptions = null;
        _tokenProvider = null;
        return this;
    }

    public DotVaultClientSettingsBuilder WithTokenProvider(Func<CancellationToken, Task<string>> tokenProvider)
    {
        _tokenProvider = tokenProvider ?? throw new DotVaultException("Token provider delegate is required.", "InvalidTokenProvider");
        _oauthOptions = null;
        _staticAccessToken = null;
        return this;
    }

    public DotVaultClientSettingsBuilder WithHttpClient(HttpClient httpClient, bool disposeClient = false)
    {
        _httpClient = httpClient ?? throw new DotVaultException("HttpClient is required.", "InvalidSettings");
        _disposeHttpClient = disposeClient;
        return this;
    }

    public DotVaultClientSettingsBuilder WithHttpMessageHandler(HttpMessageHandler handler, bool disposeHandler = false)
    {
        _httpMessageHandler = handler ?? throw new DotVaultException("HttpMessageHandler is required.", "InvalidSettings");
        _disposeHttpMessageHandler = disposeHandler;
        return this;
    }

    public DotVaultClientSettingsBuilder AllowPlaintextTransport(bool allow = true)
    {
        _requireWireEncryption = !allow;
        return this;
    }

    public DotVaultClientSettingsBuilder WithAuthHeader(string headerName)
    {
        _authHeaderName = ValidateAuthHeaderName(headerName);
        return this;
    }

    public DotVaultClientSettingsBuilder FromEnvironment(string context, string? environment = null)
    {
        _defaultContext = context;
        if (!string.IsNullOrWhiteSpace(environment))
            _defaultEnvironment = environment;

        _fromEnvironmentRequested = true;
        return this;
    }

    internal DotVaultClientSettingsBuilder WithEnvironmentReader(Func<string, string?> reader)
    {
        _environmentReader = reader;
        return this;
    }

    internal DotVaultClientSettingsBuilder WithClock(Func<DateTimeOffset> utcNow, Func<TimeSpan, CancellationToken, Task>? delay = null)
    {
        _utcNow = utcNow;
        if (delay is not null)
            _delay = delay;
        return this;
    }

    public DotVaultClientSettings Build()
    {
        var context = ValidateOptionalContext(_defaultContext);
        var resolvedEnv = EnvironmentConfigResolver.Resolve(context, _defaultEnvironment, _environmentReader);
        var localPath = resolvedEnv.LocalSecretsFilePath;
        var hostUri = ResolveHostUri(resolvedEnv, localPath);
        var (oauth, staticToken, reloader) = ResolveAuthentication(context, resolvedEnv, localPath);
        var authHeader = ResolveAuthHeader(resolvedEnv);
        var defaultEnv = ResolveDefaultEnvironment(resolvedEnv, localPath);

        return new DotVaultClientSettings(
            hostUri, context, defaultEnv, resolvedEnv.EffectiveEnvironment, localPath,
            _timeout, new RetryPolicyOptions(_maxRetries, _retryInitialDelay), _cacheTtl,
            oauth, staticToken, _tokenProvider,
            _httpClient, _disposeHttpClient, _httpMessageHandler, _disposeHttpMessageHandler,
            _environmentReader, _utcNow, _delay, _requireWireEncryption, authHeader, reloader);
    }

    private static string? ValidateOptionalContext(string? rawContext)
    {
        if (string.IsNullOrWhiteSpace(rawContext))
            return null;

        return ClientInputNormalizer.NormalizeContextName(rawContext).GetValueOrThrow().Value;
    }

    private Uri? ResolveHostUri(ResolvedEnvironmentConfig resolvedEnv, string? localPath)
    {
        var raw = !string.IsNullOrWhiteSpace(_hostUri)
            ? _hostUri
            : (_fromEnvironmentRequested ? resolvedEnv.EndpointUrl : null);

        if (string.IsNullOrWhiteSpace(raw))
        {
            if (!string.IsNullOrWhiteSpace(localPath))
                return null;

            throw new DotVaultException(
                "DotVault HostUri is required. Configure WithHostUri(...), DV_*_ENDPOINT_URL, or DV_*_CONF.",
                "MissingHostUri");
        }

        return ParseHostUri(raw!);
    }

    private static Uri ParseHostUri(string raw)
    {
        var trimmed = raw.Trim();
        if (!trimmed.Contains("://"))
            trimmed = "https://" + trimmed;

        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp))
            throw new DotVaultException($"Invalid DotVault HostUri '{raw}'.", "InvalidHostUri");

        var normalized = uri.AbsoluteUri.TrimEnd('/');
        return new Uri(normalized, UriKind.Absolute);
    }

    private (OAuthClientCredentialsOptions? OAuth, string? StaticToken, ConfBearerTokenReloader? Reloader) ResolveAuthentication(
        string? context,
        ResolvedEnvironmentConfig resolvedEnv,
        string? localPath)
    {
        if (_oauthOptions is not null)
        {
            if (string.IsNullOrWhiteSpace(localPath))
                _oauthOptions.Validate().GetValueOrThrow();
            return (_oauthOptions.CloneNormalized(), null, null);
        }

        if (_staticAccessToken is not null || _tokenProvider is not null)
            return (null, _staticAccessToken, null);

        if (!_fromEnvironmentRequested || !string.IsNullOrWhiteSpace(localPath))
            return (null, null, null);

        return ResolveEnvAuthentication(context, resolvedEnv);
    }

    private (OAuthClientCredentialsOptions? OAuth, string? StaticToken, ConfBearerTokenReloader? Reloader) ResolveEnvAuthentication(
        string? context,
        ResolvedEnvironmentConfig env)
    {
        var hasBearer = !string.IsNullOrWhiteSpace(env.AuthBearerToken);
        var hasOAuth = HasAnyOAuthSetting(env);
        if (hasBearer && hasOAuth)
            throw new DotVaultException(
                "Both AUTH_BEARER_TOKEN and OAUTH_* credentials are configured in the environment. Configure only one authentication mode.",
                "AmbiguousAuthOptions");

        if (hasBearer)
        {
            var reloader = !string.IsNullOrWhiteSpace(env.AuthBearerTokenConfPath) && !string.IsNullOrWhiteSpace(context)
                ? new ConfBearerTokenReloader(env.AuthBearerTokenConfPath!, context!, env.RemoteEnvironment, env.AuthBearerToken!, _environmentReader)
                : null;
            return (null, env.AuthBearerToken, reloader);
        }

        return (BuildEnvOAuthOrNull(env), null, null);
    }

    private string ResolveAuthHeader(ResolvedEnvironmentConfig env)
    {
        if (!string.IsNullOrWhiteSpace(_authHeaderName))
            return _authHeaderName!;

        if (_fromEnvironmentRequested && !string.IsNullOrWhiteSpace(env.AuthHeaderName))
            return ValidateAuthHeaderName(env.AuthHeaderName!);

        return "Authorization";
    }

    private static string ValidateAuthHeaderName(string headerName)
    {
        var trimmed = headerName?.Trim();
        if (string.IsNullOrEmpty(trimmed) || trimmed!.Length > 128 || trimmed[0] == '-' || trimmed[trimmed.Length - 1] == '-')
            throw new DotVaultException($"Invalid DotVault auth header name '{headerName}'.", "InvalidAuthHeader");

        foreach (var ch in trimmed)
        {
            var valid = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-';
            if (!valid)
                throw new DotVaultException($"Invalid DotVault auth header name '{headerName}'.", "InvalidAuthHeader");
        }

        return trimmed;
    }

    private static bool HasAnyOAuthSetting(ResolvedEnvironmentConfig env) =>
        !string.IsNullOrWhiteSpace(env.TokenUrl)
        || !string.IsNullOrWhiteSpace(env.ClientId)
        || !string.IsNullOrWhiteSpace(env.ClientSecret);

    private static OAuthClientCredentialsOptions? BuildEnvOAuthOrNull(ResolvedEnvironmentConfig env)
    {
        if (!HasAnyOAuthSetting(env))
            return null;

        var options = new OAuthClientCredentialsOptions
        {
            TokenUrl = env.TokenUrl ?? string.Empty,
            ClientId = env.ClientId ?? string.Empty,
            ClientSecret = env.ClientSecret ?? string.Empty,
            Scope = env.Scope
        };
        options.Validate().GetValueOrThrow();
        return options.CloneNormalized();
    }

    private string? ResolveDefaultEnvironment(ResolvedEnvironmentConfig resolvedEnv, string? localPath)
    {
        if (!string.IsNullOrWhiteSpace(_defaultEnvironment))
            return ClientInputNormalizer.NormalizeEnvironment(_defaultEnvironment).GetValueOrThrow().Value;

        if (!string.IsNullOrWhiteSpace(localPath))
            return string.IsNullOrWhiteSpace(resolvedEnv.EffectiveEnvironment) ? "Local" : resolvedEnv.EffectiveEnvironment;

        return _fromEnvironmentRequested ? resolvedEnv.RemoteEnvironment : null;
    }
}
