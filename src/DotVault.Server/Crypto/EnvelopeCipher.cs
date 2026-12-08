using System.Security.Cryptography;
using System.Text;
using DotVault.KeyManagement;
using DotVault.Server.Common;

namespace DotVault.Server.Crypto;

public sealed record EncryptedSecretPayload(
    string KekId,
    byte[] WrappedDek,
    byte[] Ciphertext,
    DateTimeOffset KekExpiresAtUtc);

public static class EnvelopeCipher
{
    public const byte FormatVersion = 0x01;
    public const int KeySizeBytes = 32;
    public const int NonceSizeBytes = 12;
    public const int TagSizeBytes = 16;
    private const int HeaderSizeBytes = 1 + NonceSizeBytes + TagSizeBytes;

    public static byte[] GenerateDek() => RandomNumberGenerator.GetBytes(KeySizeBytes);

    public static byte[] BuildSecretAad(
        Guid contextId,
        string normalizedEnv,
        string path,
        string key,
        int version) =>
        Encoding.UTF8.GetBytes($"v1|{contextId:N}|{normalizedEnv}|{path}|{key}|{version}");

    public static byte[] BuildKekAad(string kekId) =>
        Encoding.UTF8.GetBytes($"kek:{kekId}");

    public static byte[] EncryptBytes(ReadOnlySpan<byte> key, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad)
    {
        var output = new byte[HeaderSizeBytes + plaintext.Length];
        output[0] = FormatVersion;
        var nonce = output.AsSpan(1, NonceSizeBytes);
        var tag = output.AsSpan(1 + NonceSizeBytes, TagSizeBytes);
        var ciphertext = output.AsSpan(HeaderSizeBytes);

        RandomNumberGenerator.Fill(nonce);
        using var aes = new AesGcm(key, TagSizeBytes);
        aes.Encrypt(nonce, plaintext, ciphertext, tag, aad);
        return output;
    }

    public static Result<byte[]> DecryptBytes(ReadOnlySpan<byte> key, ReadOnlySpan<byte> payload, ReadOnlySpan<byte> aad)
    {
        if (payload.Length < HeaderSizeBytes || payload[0] != FormatVersion)
            return Error.Crypto("InvalidCiphertextFormat", "Encrypted payload format is invalid or unsupported.");

        var nonce = payload.Slice(1, NonceSizeBytes);
        var tag = payload.Slice(1 + NonceSizeBytes, TagSizeBytes);
        var ciphertext = payload[HeaderSizeBytes..];
        var plaintext = new byte[ciphertext.Length];

        return TryAesDecrypt(key, nonce, ciphertext, tag, plaintext, aad);
    }

    public static async Task<Result<EncryptedSecretPayload>> EncryptSecretAsync(
        string plaintext,
        byte[] aad,
        IKeyManagementProvider kms,
        CancellationToken ct = default)
    {
        var dek = GenerateDek();
        try
        {
            var plaintextBytes = Encoding.UTF8.GetBytes(plaintext);
            var ciphertext = EncryptBytes(dek, plaintextBytes, aad);
            var wrapped = await kms.WrapKeyAsync(dek, ct);
            if (wrapped.IsFailure)
                return wrapped.Error;

            return new EncryptedSecretPayload(
                wrapped.Value.KekId,
                wrapped.Value.WrappedKey,
                ciphertext,
                wrapped.Value.KekExpiresAtUtc);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
        }
    }

    public static Result<string> DecryptSecret(
        ReadOnlySpan<byte> dek,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> aad)
    {
        var decrypted = DecryptBytes(dek, ciphertext, aad);
        return decrypted.IsSuccess
            ? Result.Success(Encoding.UTF8.GetString(decrypted.Value))
            : decrypted.Error;
    }

    private static Result<byte[]> TryAesDecrypt(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        byte[] plaintext,
        ReadOnlySpan<byte> aad)
    {
        try
        {
            using var aes = new AesGcm(key, TagSizeBytes);
            aes.Decrypt(nonce, ciphertext, tag, plaintext, aad);
            return Result.Success(plaintext);
        }
        catch (CryptographicException)
        {
            CryptographicOperations.ZeroMemory(plaintext);
            return Error.Crypto("DecryptionFailed", "Encrypted payload failed authentication or integrity verification.");
        }
    }
}
