namespace DotVault.Server.Data.Persistence.Entities;

public sealed class AdminClient
{
    public Guid Id { get; set; }
    public string OAuthClientId { get; set; } = string.Empty;
    public string AllowedIpRanges { get; set; } = string.Empty;
    public string? Description { get; set; }
    public DateTimeOffset CreatedAtUtc { get; set; }
    public DateTimeOffset UpdatedAtUtc { get; set; }
}
