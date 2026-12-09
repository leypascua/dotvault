using System.Security.Cryptography;
using System.Text;
using DotVault.Server.Common;
using DotVault.Server.Configuration;
using DotVault.Server.Crypto;
using Microsoft.Extensions.Options;

namespace DotVault.KeyManagement;

public sealed class DPAPIEncodedKeyProvider : IKeyManagementProvider, IDisposable
{
    private static readonly byte[] EntropyBytes = Encoding.UTF8.GetBytes("DotVault.DPAPIEncodedKeyProvider.v1");

    private readonly SqliteKekStore _store;

    public DPAPIEncodedKeyProvider(
        IOptions<DotVaultServerOptions> serverOptions,
        DotVaultBootstrapContext bootstrapContext,
        TimeProvider timeProvider)
    {
        EnsureWindowsPlatform();
        _store = new SqliteKekStore(serverOptions.Value.KeyManagement, bootstrapContext, timeProvider);
    }

    internal string DatabasePath => _store.DatabasePath;

    public async Task<Result<KekMetadata>> GetActiveKekMetadataAsync(CancellationToken ct = default)
    {
        var active = await _store.GetOrCreateActiveAsync((_, rawKey) => ProtectKeyBytes(rawKey), ct);
        return Result.Success(new KekMetadata(active.Id, active.CreatedAtUtc, active.ExpiresAtUtc));
    }

    public async Task<Result<WrappedKeyResult>> WrapKeyAsync(ReadOnlyMemory<byte> plaintextDek, CancellationToken ct = default)
    {
        var active = await _store.GetOrCreateActiveAsync((_, rawKey) => ProtectKeyBytes(rawKey), ct);
        var rawKek = UnprotectKeyBytes(active.ProtectedKeyBytes);
        try
        {
            var aad = EnvelopeCipher.BuildKekAad(active.Id);
            var wrapped = EnvelopeCipher.EncryptBytes(rawKek, plaintextDek.Span, aad);
            return new WrappedKeyResult(active.Id, wrapped, active.ExpiresAtUtc);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rawKek);
        }
    }

    public async Task<Result<byte[]>> UnwrapKeyAsync(string kekId, ReadOnlyMemory<byte> wrappedDek, CancellationToken ct = default)
    {
        var kek = await _store.ReadByIdAsync(kekId, ct);
        if (kek is null)
            return Error.Crypto("KekNotFound", $"Key encryption key '{kekId}' was not found.");

        var rawKek = UnprotectKeyBytes(kek.ProtectedKeyBytes);
        try
        {
            var aad = EnvelopeCipher.BuildKekAad(kek.Id);
            return EnvelopeCipher.DecryptBytes(rawKek, wrappedDek.Span, aad);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rawKek);
        }
    }

    public void Dispose() => _store.Dispose();

    private static void EnsureWindowsPlatform()
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException(
                "DPAPIEncodedKeyProvider requires Windows DPAPI. Configure a compatible IKeyManagementProvider for this OS.");
    }

    private static byte[] ProtectKeyBytes(byte[] rawKey)
    {
        EnsureWindowsPlatform();
        return OperatingSystem.IsWindows()
            ? ProtectedData.Protect(rawKey, EntropyBytes, DataProtectionScope.LocalMachine)
            : throw new PlatformNotSupportedException();
    }

    private static byte[] UnprotectKeyBytes(byte[] protectedBytes)
    {
        EnsureWindowsPlatform();
        return OperatingSystem.IsWindows()
            ? ProtectedData.Unprotect(protectedBytes, EntropyBytes, DataProtectionScope.LocalMachine)
            : throw new PlatformNotSupportedException();
    }
}
