namespace DotVault.Server.Data.Persistence.Entities;

public interface IBearerTokenHolder
{
    string? TokenId { get; set; }
    string? TokenHash { get; set; }
    DateTimeOffset? TokenExpiresAtUtc { get; set; }
    string? PreviousTokenId { get; set; }
    string? PreviousTokenHash { get; set; }
    DateTimeOffset? PreviousTokenExpiresAtUtc { get; set; }
}

public sealed class ContextClient : IBearerTokenHolder
{
    public Guid Id { get; set; }
    public Guid ContextId { get; set; }
    public string OAuthClientId { get; set; } = string.Empty;
    public string AllowedIpRanges { get; set; } = string.Empty;
    public string? TokenId { get; set; }
    public string? TokenHash { get; set; }
    public DateTimeOffset? TokenExpiresAtUtc { get; set; }
    public string? PreviousTokenId { get; set; }
    public string? PreviousTokenHash { get; set; }
    public DateTimeOffset? PreviousTokenExpiresAtUtc { get; set; }
    public DateTimeOffset CreatedAtUtc { get; set; }
    public DateTimeOffset UpdatedAtUtc { get; set; }

    public VaultContext Context { get; set; } = null!;
}
