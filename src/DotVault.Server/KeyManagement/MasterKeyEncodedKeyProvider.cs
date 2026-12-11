using System.Security.Cryptography;
using System.Text;
using DotVault.Server.Common;
using DotVault.Server.Configuration;
using DotVault.Server.Crypto;
using Microsoft.Extensions.Options;

namespace DotVault.KeyManagement;

public sealed class MasterKeyEncodedKeyProvider : IKeyManagementProvider, IDisposable
{
    private const string MasterKeyOption = "MasterKey";
    private const string MasterKeyFileOption = "MasterKeyFile";
    private const string InvalidMasterKeyMessage = "Master key must be a valid base64-encoded 256-bit (32-byte) key.";

    private readonly byte[] _masterKey;
    private readonly SqliteKekStore _store;

    public MasterKeyEncodedKeyProvider(
        IOptions<DotVaultServerOptions> serverOptions,
        DotVaultBootstrapContext bootstrapContext,
        TimeProvider timeProvider)
    {
        _masterKey = ResolveMasterKey(serverOptions.Value.KeyManagement);
        _store = new SqliteKekStore(serverOptions.Value.KeyManagement, bootstrapContext, timeProvider);
    }

    internal string DatabasePath => _store.DatabasePath;

    public async Task<Result<KekMetadata>> GetActiveKekMetadataAsync(CancellationToken ct = default)
    {
        var active = await _store.GetOrCreateActiveAsync(ProtectKeyBytes, ct);
        return Result.Success(new KekMetadata(active.Id, active.CreatedAtUtc, active.ExpiresAtUtc));
    }

    public async Task<Result<WrappedKeyResult>> WrapKeyAsync(ReadOnlyMemory<byte> plaintextDek, CancellationToken ct = default)
    {
        var active = await _store.GetOrCreateActiveAsync(ProtectKeyBytes, ct);
        var rawKekResult = UnprotectKeyBytes(active);
        if (rawKekResult.IsFailure)
            return rawKekResult.Error;

        var rawKek = rawKekResult.Value;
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

        var rawKekResult = UnprotectKeyBytes(kek);
        if (rawKekResult.IsFailure)
            return rawKekResult.Error;

        var rawKek = rawKekResult.Value;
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

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(_masterKey);
        _store.Dispose();
    }

    private byte[] ProtectKeyBytes(string kekId, byte[] rawKek) =>
        EnvelopeCipher.EncryptBytes(_masterKey, rawKek, BuildMasterKekAad(kekId));

    private Result<byte[]> UnprotectKeyBytes(StoredKek stored) =>
        EnvelopeCipher.DecryptBytes(_masterKey, stored.ProtectedKeyBytes, BuildMasterKekAad(stored.Id));

    // Bind each stored KEK row to its primary key Id to prevent row substitution attacks in keks.db.
    private static byte[] BuildMasterKekAad(string kekId) =>
        Encoding.UTF8.GetBytes($"master-kek:{kekId}");

    private static byte[] ResolveMasterKey(KeyManagementOptions options)
    {
        var inlineKey = GetTrimmedOption(options, MasterKeyOption);
        var keyFilePath = GetTrimmedOption(options, MasterKeyFileOption);

        if (inlineKey is not null && keyFilePath is not null)
            throw new InvalidOperationException(
                $"Configure only one master key source: either {ServerEnvVars.KmsMasterKey} or {ServerEnvVars.KmsMasterKeyFile}, not both.");

        if (inlineKey is null && keyFilePath is null)
            throw new InvalidOperationException(
                $"MasterKeyEncodedKeyProvider requires {ServerEnvVars.KmsMasterKey} or {ServerEnvVars.KmsMasterKeyFile}.");

        var rawBase64 = keyFilePath is not null ? ReadMasterKeyFromFile(keyFilePath) : inlineKey!;
        return DecodeMasterKey(rawBase64);
    }

    private static string ReadMasterKeyFromFile(string keyFilePath)
    {
        var fullPath = Path.GetFullPath(keyFilePath);
        if (!File.Exists(fullPath))
            throw new FileNotFoundException($"Master key file was not found: '{fullPath}'.", fullPath);

        var content = File.ReadAllText(fullPath, Encoding.UTF8).Trim();
        if (string.IsNullOrEmpty(content))
            throw new InvalidOperationException($"Master key file '{fullPath}' is empty.");

        return content;
    }

    private static byte[] DecodeMasterKey(string base64Key)
    {
        byte[] decoded;
        try
        {
            decoded = Convert.FromBase64String(base64Key);
        }
        catch (FormatException)
        {
            throw new InvalidOperationException(InvalidMasterKeyMessage);
        }

        if (decoded.Length != EnvelopeCipher.KeySizeBytes)
        {
            CryptographicOperations.ZeroMemory(decoded);
            throw new InvalidOperationException(InvalidMasterKeyMessage);
        }

        return decoded;
    }

    private static string? GetTrimmedOption(KeyManagementOptions options, string key) =>
        options.Options.TryGetValue(key, out var raw) && !string.IsNullOrWhiteSpace(raw)
            ? raw.Trim()
            : null;
}
