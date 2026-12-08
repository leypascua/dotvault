using DotVault.Client.Internal;

namespace DotVault.Client.Auth;

public sealed class OAuthClientCredentialsOptions
{
    public string TokenUrl { get; set; } = string.Empty;

    public string ClientId { get; set; } = string.Empty;

    public string ClientSecret { get; set; } = string.Empty;

    public string? Scope { get; set; }

    public TimeSpan RefreshBuffer { get; set; } = TimeSpan.FromSeconds(60);

    internal ClientResult<bool> Validate()
    {
        if (!Uri.TryCreate(TokenUrl?.Trim(), UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp))
            return new ClientError("InvalidOAuthOptions", "OAuth TokenUrl must be an absolute HTTP or HTTPS URI.");

        if (string.IsNullOrWhiteSpace(ClientId))
            return new ClientError("InvalidOAuthOptions", "OAuth ClientId is required.");

        if (string.IsNullOrWhiteSpace(ClientSecret))
            return new ClientError("InvalidOAuthOptions", "OAuth ClientSecret is required.");

        if (RefreshBuffer < TimeSpan.Zero)
            return new ClientError("InvalidOAuthOptions", "OAuth RefreshBuffer must be non-negative.");

        return true;
    }

    internal OAuthClientCredentialsOptions CloneNormalized() => new()
    {
        TokenUrl = TokenUrl.Trim(),
        ClientId = ClientId.Trim(),
        ClientSecret = ClientSecret,
        Scope = string.IsNullOrWhiteSpace(Scope) ? null : Scope!.Trim(),
        RefreshBuffer = RefreshBuffer
    };
}
