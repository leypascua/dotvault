namespace DotVault.Client.Auth;

public sealed class AuthClient
{
    private readonly TokenManager _tokenManager;
    private readonly OAuthAuthClient _oauth;

    internal AuthClient(TokenManager tokenManager)
    {
        _tokenManager = tokenManager;
        _oauth = new OAuthAuthClient(tokenManager);
    }

    public OAuthAuthClient OAuth() => _oauth;

    public void UseAccessToken(string accessToken) => _tokenManager.UseAccessToken(accessToken);

    public void UseTokenProvider(Func<CancellationToken, Task<string>> tokenProvider) =>
        _tokenManager.UseTokenProvider(tokenProvider);
}
