namespace DotVault.Server.Data.Persistence.Entities;

public sealed class ContextClient
{
    public Guid Id { get; set; }
    public Guid ContextId { get; set; }
    public string OAuthClientId { get; set; } = string.Empty;
    public string AllowedIpRanges { get; set; } = string.Empty;
    public DateTimeOffset CreatedAtUtc { get; set; }
    public DateTimeOffset UpdatedAtUtc { get; set; }

    public VaultContext Context { get; set; } = null!;
}
