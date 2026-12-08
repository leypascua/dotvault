namespace DotVault.Server.Data.Persistence.Entities;

public sealed class SecretVersion
{
    public Guid Id { get; set; }
    public Guid SecretId { get; set; }
    public int Version { get; set; }
    public string KekId { get; set; } = string.Empty;
    public byte[] WrappedDek { get; set; } = [];
    public byte[] Ciphertext { get; set; } = [];
    public DateTimeOffset CreatedAtUtc { get; set; }
    public DateTimeOffset? RewrappedAtUtc { get; set; }

    public Secret Secret { get; set; } = null!;
}
