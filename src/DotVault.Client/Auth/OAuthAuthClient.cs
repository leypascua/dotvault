namespace DotVault.Client.Auth;

public sealed class OAuthAuthClient
{
    private readonly TokenManager _tokenManager;

    internal OAuthAuthClient(TokenManager tokenManager)
    {
        _tokenManager = tokenManager;
    }

    public Task<OAuthAccessToken> LoginAsync(CancellationToken ct = default) =>
        _tokenManager.LoginOAuthAsync(null, ct);

    public Task<OAuthAccessToken> LoginAsync(OAuthClientCredentialsOptions options, CancellationToken ct = default)
    {
        if (options is null)
            throw new DotVaultException("OAuth client credentials options are required.", "InvalidOAuthOptions");

        return _tokenManager.LoginOAuthAsync(options, ct);
    }

    public Task<OAuthAccessToken> LoginAsync(
        string tokenUrl,
        string clientId,
        string clientSecret,
        string? scope = null,
        CancellationToken ct = default) =>
        _tokenManager.LoginOAuthAsync(new OAuthClientCredentialsOptions
        {
            TokenUrl = tokenUrl,
            ClientId = clientId,
            ClientSecret = clientSecret,
            Scope = scope
        }, ct);
}
