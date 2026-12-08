namespace DotVault.Server.Data.Persistence.Entities;

public sealed class VaultContext
{
    public Guid Id { get; set; }
    public string Name { get; set; } = string.Empty;
    public string NormalizedName { get; set; } = string.Empty;
    public string? Description { get; set; }
    public DateTimeOffset CreatedAtUtc { get; set; }
    public DateTimeOffset UpdatedAtUtc { get; set; }

    public ICollection<ContextClient> Clients { get; set; } = [];
    public ICollection<Secret> Secrets { get; set; } = [];
}
