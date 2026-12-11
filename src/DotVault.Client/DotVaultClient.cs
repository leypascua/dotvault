using System.Net.Http;
using DotVault.Client.Auth;
using DotVault.Client.Internal;
using DotVault.Client.Secrets;

namespace DotVault.Client;

public sealed class DotVaultClient : IDisposable
{
    private readonly HttpClient _httpClient;
    private readonly bool _disposeHttpClient;
    private readonly TokenManager _tokenManager;
    private readonly AuthClient _authClient;
    private readonly SecretsClient _secretsClient;
    private readonly SecretCache? _cache;

    public DotVaultClient(DotVaultClientSettings settings)
    {
        if (settings is null)
            throw new DotVaultException("DotVaultClientSettings is required.", "InvalidSettings");

        (_httpClient, _disposeHttpClient) = CreateHttpClient(settings);
        var transport = new DotVaultHttpTransport(_httpClient, settings.RetryPolicy, settings.UtcNow, settings.Delay, settings.AuthHeaderName);
        _tokenManager = new TokenManager(
            transport,
            settings.IsLocalSecretsMode,
            settings.OAuthOptions,
            settings.StaticAccessToken,
            settings.TokenProvider,
            settings.UtcNow,
            settings.ConfBearerReloader);
        _cache = settings.CacheTtl.HasValue ? new SecretCache(settings.CacheTtl.Value, settings.UtcNow) : null;
        _authClient = new AuthClient(_tokenManager);
        _secretsClient = new SecretsClient(settings, transport, _tokenManager, _cache);
    }

    public AuthClient Auth() => _authClient;

    public SecretsClient Secrets() => _secretsClient;

    public void Dispose()
    {
        _cache?.InvalidateAll();
        _tokenManager.Dispose();
        if (_disposeHttpClient)
            _httpClient.Dispose();
    }

    private static (HttpClient Client, bool DisposeClient) CreateHttpClient(DotVaultClientSettings settings)
    {
        if (settings.HttpClient is not null)
            return (settings.HttpClient, settings.DisposeHttpClient);

        var client = settings.HttpMessageHandler is not null
            ? new HttpClient(settings.HttpMessageHandler, settings.DisposeHttpMessageHandler)
            : new HttpClient();
        client.Timeout = settings.Timeout;
        return (client, true);
    }
}
