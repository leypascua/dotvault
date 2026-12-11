using System.Text.Json;
using DotVault.Client.Internal;

namespace DotVault.Client.Auth;

internal sealed class TokenManager : IDisposable
{
    private const int DefaultExpiresInSeconds = 300;

    private readonly DotVaultHttpTransport _transport;
    private readonly Func<DateTimeOffset> _utcNow;
    private readonly bool _isLocalMode;
    private readonly SemaphoreSlim _refreshLock = new(1, 1);

    private OAuthClientCredentialsOptions? _oauthOptions;
    private (OAuthAccessToken Token, DateTimeOffset RefreshAtUtc)? _cachedToken;
    private string? _staticToken;
    private Func<CancellationToken, Task<string>>? _tokenProvider;
    private ConfBearerTokenReloader? _confBearerReloader;

    public TokenManager(
        DotVaultHttpTransport transport,
        bool isLocalMode,
        OAuthClientCredentialsOptions? oauthOptions = null,
        string? staticToken = null,
        Func<CancellationToken, Task<string>>? tokenProvider = null,
        Func<DateTimeOffset>? utcNow = null,
        ConfBearerTokenReloader? confBearerReloader = null)
    {
        _transport = transport;
        _isLocalMode = isLocalMode;
        _oauthOptions = oauthOptions?.CloneNormalized();
        _staticToken = string.IsNullOrWhiteSpace(staticToken) ? null : staticToken!.Trim();
        _tokenProvider = tokenProvider;
        _utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);
        _confBearerReloader = confBearerReloader;
    }

    public bool CanRefresh => !_isLocalMode && (_oauthOptions is not null || _confBearerReloader is not null);

    public void UseAccessToken(string accessToken)
    {
        if (string.IsNullOrWhiteSpace(accessToken))
            throw new DotVaultException("Access token must not be empty.", "InvalidAccessToken");

        _staticToken = accessToken.Trim();
        _tokenProvider = null;
        _oauthOptions = null;
        _cachedToken = null;
        _confBearerReloader = null;
    }

    public void UseTokenProvider(Func<CancellationToken, Task<string>> tokenProvider)
    {
        _tokenProvider = tokenProvider ?? throw new DotVaultException("Token provider delegate is required.", "InvalidTokenProvider");
        _staticToken = null;
        _oauthOptions = null;
        _cachedToken = null;
        _confBearerReloader = null;
    }

    public async Task<OAuthAccessToken> LoginOAuthAsync(OAuthClientCredentialsOptions? options, CancellationToken ct)
    {
        if (_isLocalMode)
            return new OAuthAccessToken(string.Empty, DateTimeOffset.MaxValue, "Local");

        var effective = ResolveOAuthOptions(options);
        effective.Validate().GetValueOrThrow();

        await _refreshLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            _oauthOptions = effective.CloneNormalized();
            _staticToken = null;
            _tokenProvider = null;
            _confBearerReloader = null;
            return await AcquireAndCacheTokenAsync(_oauthOptions, ct).ConfigureAwait(false);
        }
        finally
        {
            _refreshLock.Release();
        }
    }

    public async Task<string> GetAccessTokenAsync(CancellationToken ct)
    {
        if (_isLocalMode)
            return string.Empty;

        if (_tokenProvider is not null)
            return await InvokeTokenProviderAsync(_tokenProvider, ct).ConfigureAwait(false);

        if (_confBearerReloader is not null)
            return _confBearerReloader.GetToken();

        if (_staticToken is not null)
            return _staticToken;

        if (_oauthOptions is null)
            throw new DotVaultException("Client is not authenticated. Call Auth().OAuth().LoginAsync(...), UseAccessToken(...), or UseTokenProvider(...).", "NotAuthenticated");

        return await GetOrRefreshOAuthTokenAsync(ct).ConfigureAwait(false);
    }

    public async Task<string> RefreshAfterUnauthorizedAsync(string rejectedToken, CancellationToken ct)
    {
        if (_confBearerReloader is not null)
            return _confBearerReloader.ForceReload(rejectedToken);

        if (_oauthOptions is null)
            throw new DotVaultException("Cannot refresh token because OAuth client credentials are not configured.", "NotAuthenticated");

        await _refreshLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_cachedToken is { } cached &&
                !string.Equals(cached.Token.AccessToken, rejectedToken, StringComparison.Ordinal) &&
                !NeedsRefresh(cached.RefreshAtUtc))
                return cached.Token.AccessToken;

            _cachedToken = null;
            var fresh = await AcquireAndCacheTokenAsync(_oauthOptions, ct).ConfigureAwait(false);
            return fresh.AccessToken;
        }
        finally
        {
            _refreshLock.Release();
        }
    }

    public void Dispose() => _refreshLock.Dispose();

    private OAuthClientCredentialsOptions ResolveOAuthOptions(OAuthClientCredentialsOptions? options) =>
        options ?? _oauthOptions
        ?? throw new DotVaultException("OAuth client credentials were not provided.", "InvalidOAuthOptions");

    private async Task<string> GetOrRefreshOAuthTokenAsync(CancellationToken ct)
    {
        if (_cachedToken is { } current && !NeedsRefresh(current.RefreshAtUtc))
            return current.Token.AccessToken;

        var options = _oauthOptions!;
        await _refreshLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_cachedToken is { } locked && !NeedsRefresh(locked.RefreshAtUtc))
                return locked.Token.AccessToken;

            var fresh = await AcquireAndCacheTokenAsync(options, ct).ConfigureAwait(false);
            return fresh.AccessToken;
        }
        finally
        {
            _refreshLock.Release();
        }
    }

    private async Task<OAuthAccessToken> AcquireAndCacheTokenAsync(OAuthClientCredentialsOptions options, CancellationToken ct)
    {
        var fields = new List<KeyValuePair<string, string>>(4)
        {
            new("grant_type", "client_credentials"),
            new("client_id", options.ClientId),
            new("client_secret", options.ClientSecret)
        };
        if (!string.IsNullOrWhiteSpace(options.Scope))
            fields.Add(new("scope", options.Scope!));

        var json = await _transport.PostFormForJsonAsync(options.TokenUrl, fields, "OAuth token request", ct).ConfigureAwait(false);
        var (token, refreshAt) = ParseTokenResponse(json, options.RefreshBuffer);
        _cachedToken = (token, refreshAt);
        return token;
    }

    private (OAuthAccessToken Token, DateTimeOffset RefreshAtUtc) ParseTokenResponse(string json, TimeSpan refreshBuffer)
    {
        OAuthTokenResponseDto? dto;
        try
        {
            dto = JsonSerializer.Deserialize<OAuthTokenResponseDto>(json, DotVaultJson.Options);
        }
        catch (JsonException ex)
        {
            throw new DotVaultException("OAuth token endpoint returned invalid JSON.", "InvalidOAuthResponse", innerException: ex);
        }

        if (dto is null || string.IsNullOrWhiteSpace(dto.AccessToken))
            throw new DotVaultException("OAuth token response did not include an access_token.", "InvalidOAuthResponse");

        var now = _utcNow();
        var expiresIn = dto.ExpiresIn is > 0 ? dto.ExpiresIn.Value : DefaultExpiresInSeconds;
        var lifetime = TimeSpan.FromSeconds(expiresIn);
        var cappedBuffer = refreshBuffer > TimeSpan.FromTicks(lifetime.Ticks / 2)
            ? TimeSpan.FromTicks(lifetime.Ticks / 2)
            : refreshBuffer;
        var tokenType = string.IsNullOrWhiteSpace(dto.TokenType) ? "Bearer" : dto.TokenType!.Trim();
        return (new OAuthAccessToken(dto.AccessToken!, now.Add(lifetime), tokenType), now.Add(lifetime - cappedBuffer));
    }

    private bool NeedsRefresh(DateTimeOffset refreshAtUtc) => _utcNow() >= refreshAtUtc;

    private static async Task<string> InvokeTokenProviderAsync(Func<CancellationToken, Task<string>> provider, CancellationToken ct)
    {
        var token = await provider(ct).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(token))
            throw new DotVaultException("Custom token provider returned an empty access token.", "InvalidAccessToken");

        return token.Trim();
    }
}
