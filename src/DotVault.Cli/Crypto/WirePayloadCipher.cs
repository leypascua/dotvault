using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using DotVault.Cli.Common;

namespace DotVault.Cli.Crypto;

public static class WirePayloadCipher
{
    private const int MasterSecretSizeBytes = 32;
    private const int AesIvSizeBytes = 16;
    private const int MinRsaModulusBytes = 256;
    private const int MaxRsaModulusBytes = 512;
    private static readonly byte[] DomainBytes = Encoding.UTF8.GetBytes("dotvault-wire-v1");
    private static readonly byte[] EncInfoBytes = Encoding.UTF8.GetBytes("dotvault-wire-v1:enc");
    private static readonly byte[] MacInfoBytes = Encoding.UTF8.GetBytes("dotvault-wire-v1:mac");
    private static readonly byte[] AlgorithmBytes = Encoding.UTF8.GetBytes(WireTransportConstants.Algorithm);

    public static byte[] BuildAad(string direction, string contextName, string environment) =>
        Encoding.UTF8.GetBytes($"v1|{direction}|{contextName.Trim().ToUpperInvariant()}|{environment.Trim().ToUpperInvariant()}");

    public static Result<RSA> ImportTransportKey(TransportKeyResponseDto? response)
    {
        if (response is null ||
            response.Version != WireTransportConstants.FormatVersion ||
            !string.Equals(response.Algorithm, WireTransportConstants.Algorithm, StringComparison.Ordinal) ||
            string.IsNullOrWhiteSpace(response.KeyId))
            return CliError.Server("InvalidTransportKey", "Server returned an unsupported transport key descriptor.");

        return ImportPublicJwk(response.Jwk);
    }

    public static Result<EncryptedWireEnvelopeDto> EncryptBytes(
        RSA recipientPublicKey,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> aad,
        string keyId)
    {
        var masterSecret = RandomNumberGenerator.GetBytes(MasterSecretSizeBytes);
        var encKey = HMACSHA256.HashData(masterSecret, EncInfoBytes);
        var macKey = HMACSHA256.HashData(masterSecret, MacInfoBytes);
        try
        {
            var encryptedKey = recipientPublicKey.Encrypt(masterSecret, RSAEncryptionPadding.OaepSHA256);
            var iv = RandomNumberGenerator.GetBytes(AesIvSizeBytes);
            var ciphertext = EncryptAesCbc(encKey, iv, plaintext);
            var tag = ComputeTag(macKey, keyId, aad, encryptedKey, iv, ciphertext);
            return BuildEnvelope(keyId, encryptedKey, iv, ciphertext, tag);
        }
        catch (CryptographicException)
        {
            return CliError.Server("WireEncryptionFailed", "Failed to encrypt request payload.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(masterSecret);
            CryptographicOperations.ZeroMemory(encKey);
            CryptographicOperations.ZeroMemory(macKey);
        }
    }

    public static string EncodeBase64Url(ReadOnlySpan<byte> bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static Result<RSA> ImportPublicJwk(RsaJwkDto? jwk)
    {
        if (jwk is null || !string.Equals(jwk.Kty, "RSA", StringComparison.Ordinal))
            return CliError.Server("InvalidTransportKey", "Server transport key must be an RSA JWK.");

        var modulus = TryDecodeBase64Url(jwk.Modulus);
        var exponent = TryDecodeBase64Url(jwk.Exponent);
        if (modulus.IsFailure || exponent.IsFailure || !IsValidRsaKeyMaterial(modulus.Value, exponent.Value))
            return CliError.Server("InvalidTransportKey", "Server transport RSA key material is invalid.");

        var rsa = RSA.Create();
        try
        {
            rsa.ImportParameters(new RSAParameters { Modulus = modulus.Value, Exponent = exponent.Value });
            return rsa;
        }
        catch (CryptographicException)
        {
            rsa.Dispose();
            return CliError.Server("InvalidTransportKey", "Server transport RSA key could not be imported.");
        }
    }

    private static bool IsValidRsaKeyMaterial(byte[] modulus, byte[] exponent)
    {
        if (modulus.Length is < MinRsaModulusBytes or > MaxRsaModulusBytes || modulus[0] == 0)
            return false;

        if (exponent.Length is 0 or > 4 || (exponent[^1] & 1) == 0)
            return false;

        return !(exponent.Length == 1 && exponent[0] < 3);
    }

    private static byte[] EncryptAesCbc(byte[] encKey, byte[] iv, ReadOnlySpan<byte> plaintext)
    {
        using var aes = Aes.Create();
        aes.Key = encKey;
        return aes.EncryptCbc(plaintext, iv, PaddingMode.PKCS7);
    }

    private static byte[] ComputeTag(
        byte[] macKey,
        string keyId,
        ReadOnlySpan<byte> aad,
        ReadOnlySpan<byte> encryptedKey,
        ReadOnlySpan<byte> iv,
        ReadOnlySpan<byte> ciphertext)
    {
        var kidBytes = Encoding.UTF8.GetBytes(keyId);
        var totalLength = (7 * 4) + DomainBytes.Length + AlgorithmBytes.Length + kidBytes.Length
            + aad.Length + encryptedKey.Length + iv.Length + ciphertext.Length;
        var buffer = new byte[totalLength];
        var offset = 0;
        WriteLengthPrefixed(buffer, ref offset, DomainBytes);
        WriteLengthPrefixed(buffer, ref offset, AlgorithmBytes);
        WriteLengthPrefixed(buffer, ref offset, kidBytes);
        WriteLengthPrefixed(buffer, ref offset, aad);
        WriteLengthPrefixed(buffer, ref offset, encryptedKey);
        WriteLengthPrefixed(buffer, ref offset, iv);
        WriteLengthPrefixed(buffer, ref offset, ciphertext);
        return HMACSHA256.HashData(macKey, buffer);
    }

    private static void WriteLengthPrefixed(byte[] destination, ref int offset, ReadOnlySpan<byte> segment)
    {
        BinaryPrimitives.WriteInt32BigEndian(destination.AsSpan(offset, 4), segment.Length);
        offset += 4;
        segment.CopyTo(destination.AsSpan(offset));
        offset += segment.Length;
    }

    private static EncryptedWireEnvelopeDto BuildEnvelope(
        string keyId,
        byte[] encryptedKey,
        byte[] iv,
        byte[] ciphertext,
        byte[] tag) =>
        new(
            WireTransportConstants.FormatVersion,
            WireTransportConstants.Algorithm,
            keyId,
            EncodeBase64Url(encryptedKey),
            EncodeBase64Url(iv),
            EncodeBase64Url(ciphertext),
            EncodeBase64Url(tag));

    private static Result<byte[]> TryDecodeBase64Url(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return CliError.Server("InvalidTransportKey", "Encoded RSA parameter is empty.");

        var normalized = value.Trim().Replace('-', '+').Replace('_', '/');
        normalized = (normalized.Length % 4) switch
        {
            0 => normalized,
            2 => normalized + "==",
            3 => normalized + "=",
            _ => string.Empty
        };
        if (normalized.Length == 0)
            return CliError.Server("InvalidTransportKey", "Encoded RSA parameter has invalid length.");

        try
        {
            return Convert.FromBase64String(normalized);
        }
        catch (FormatException)
        {
            return CliError.Server("InvalidTransportKey", "Encoded RSA parameter is not valid Base64Url.");
        }
    }
}
