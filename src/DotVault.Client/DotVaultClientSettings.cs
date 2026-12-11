using System.Net.Http;
using DotVault.Client.Auth;
using DotVault.Client.Internal;

namespace DotVault.Client;

public sealed class DotVaultClientSettings
{
    internal DotVaultClientSettings(
        Uri? hostUri,
        string? defaultContext,
        string? defaultEnvironment,
        string effectiveEnvironment,
        string? localSecretsFilePath,
        TimeSpan timeout,
        RetryPolicyOptions retryPolicy,
        TimeSpan? cacheTtl,
        OAuthClientCredentialsOptions? oauthOptions,
        string? staticAccessToken,
        Func<CancellationToken, Task<string>>? tokenProvider,
        HttpClient? httpClient,
        bool disposeHttpClient,
        HttpMessageHandler? httpMessageHandler,
        bool disposeHttpMessageHandler,
        Func<string, string?> environmentReader,
        Func<DateTimeOffset> utcNow,
        Func<TimeSpan, CancellationToken, Task> delay,
        bool requireWireEncryption = true,
        string authHeaderName = "Authorization",
        ConfBearerTokenReloader? confBearerReloader = null)
    {
        HostUri = hostUri;
        DefaultContext = defaultContext;
        DefaultEnvironment = defaultEnvironment;
        EffectiveEnvironment = effectiveEnvironment;
        LocalSecretsFilePath = localSecretsFilePath;
        Timeout = timeout;
        RetryPolicy = retryPolicy;
        CacheTtl = cacheTtl;
        OAuthOptions = oauthOptions;
        StaticAccessToken = staticAccessToken;
        TokenProvider = tokenProvider;
        HttpClient = httpClient;
        DisposeHttpClient = disposeHttpClient;
        HttpMessageHandler = httpMessageHandler;
        DisposeHttpMessageHandler = disposeHttpMessageHandler;
        EnvironmentReader = environmentReader;
        UtcNow = utcNow;
        Delay = delay;
        RequireWireEncryption = requireWireEncryption;
        AuthHeaderName = authHeaderName;
        ConfBearerReloader = confBearerReloader;
    }

    public Uri? HostUri { get; }

    public string? DefaultContext { get; }

    public string? DefaultEnvironment { get; }

    public string? LocalSecretsFilePath { get; }

    public bool IsLocalSecretsMode => !string.IsNullOrWhiteSpace(LocalSecretsFilePath);

    public TimeSpan Timeout { get; }

    public int MaxRetries => RetryPolicy.MaxRetries;

    public TimeSpan RetryInitialDelay => RetryPolicy.InitialDelay;

    public TimeSpan? CacheTtl { get; }

    public bool RequireWireEncryption { get; }

    public string AuthHeaderName { get; }

    internal string EffectiveEnvironment { get; }

    internal RetryPolicyOptions RetryPolicy { get; }

    internal OAuthClientCredentialsOptions? OAuthOptions { get; }

    internal string? StaticAccessToken { get; }

    internal Func<CancellationToken, Task<string>>? TokenProvider { get; }

    internal ConfBearerTokenReloader? ConfBearerReloader { get; }

    internal HttpClient? HttpClient { get; }

    internal bool DisposeHttpClient { get; }

    internal HttpMessageHandler? HttpMessageHandler { get; }

    internal bool DisposeHttpMessageHandler { get; }

    internal Func<string, string?> EnvironmentReader { get; }

    internal Func<DateTimeOffset> UtcNow { get; }

    internal Func<TimeSpan, CancellationToken, Task> Delay { get; }
}
