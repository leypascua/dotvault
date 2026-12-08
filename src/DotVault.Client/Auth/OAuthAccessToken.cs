namespace DotVault.Client.Auth;

public sealed record OAuthAccessToken(
    string AccessToken,
    DateTimeOffset ExpiresAtUtc,
    string TokenType = "Bearer");
