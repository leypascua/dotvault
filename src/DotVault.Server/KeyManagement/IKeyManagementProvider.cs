using DotVault.Server.Common;

namespace DotVault.KeyManagement;

public sealed record KekMetadata(string KekId, DateTimeOffset CreatedAtUtc, DateTimeOffset ExpiresAtUtc);

public sealed record WrappedKeyResult(string KekId, byte[] WrappedKey, DateTimeOffset KekExpiresAtUtc);

public interface IKeyManagementProvider
{
    Task<Result<KekMetadata>> GetActiveKekMetadataAsync(CancellationToken ct = default);

    Task<Result<WrappedKeyResult>> WrapKeyAsync(ReadOnlyMemory<byte> plaintextDek, CancellationToken ct = default);

    Task<Result<byte[]>> UnwrapKeyAsync(string kekId, ReadOnlyMemory<byte> wrappedDek, CancellationToken ct = default);
}
