namespace DotVault.Client.Secrets;

public sealed class DotVaultSecret
{
    public string Context { get; init; } = string.Empty;

    public string Environment { get; init; } = string.Empty;

    public string Path { get; init; } = "/";

    public string Key { get; init; } = string.Empty;

    public string Value { get; init; } = string.Empty;

    public int Version { get; init; }

    public DateTimeOffset UpdatedAtUtc { get; init; }
}
