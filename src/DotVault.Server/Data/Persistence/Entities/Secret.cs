namespace DotVault.Server.Data.Persistence.Entities;

public sealed class Secret
{
    public Guid Id { get; set; }
    public Guid ContextId { get; set; }
    public string Environment { get; set; } = string.Empty;
    public string NormalizedEnvironment { get; set; } = string.Empty;
    public string Path { get; set; } = "/";
    public string Key { get; set; } = string.Empty;
    public int CurrentVersion { get; set; }
    public DateTimeOffset CreatedAtUtc { get; set; }
    public DateTimeOffset UpdatedAtUtc { get; set; }
    public DateTimeOffset? DeletedAtUtc { get; set; }

    public VaultContext Context { get; set; } = null!;
    public ICollection<SecretVersion> Versions { get; set; } = [];
}
