namespace DotVault.Server.Data.Persistence.Entities;

public sealed class AdminClient : IBearerTokenHolder
{
    public Guid Id { get; set; }
    public string OAuthClientId { get; set; } = string.Empty;
    public string AllowedIpRanges { get; set; } = string.Empty;
    public string? Description { get; set; }
    public string? TokenId { get; set; }
    public string? TokenHash { get; set; }
    public DateTimeOffset? TokenExpiresAtUtc { get; set; }
    public string? PreviousTokenId { get; set; }
    public string? PreviousTokenHash { get; set; }
    public DateTimeOffset? PreviousTokenExpiresAtUtc { get; set; }
    public DateTimeOffset CreatedAtUtc { get; set; }
    public DateTimeOffset UpdatedAtUtc { get; set; }
}
