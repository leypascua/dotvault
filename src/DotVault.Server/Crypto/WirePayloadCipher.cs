using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DotVault.Server.Common;

namespace DotVault.Server.Crypto;

public static class WirePayloadCipher
{
    private const int MasterSecretSizeBytes = 32;
    private const int AesIvSizeBytes = 16;
    private const int HmacTagSizeBytes = 32;
    private const int MinRsaModulusBytes = 256;
    private const int MaxRsaModulusBytes = 512;
    private static readonly byte[] DomainBytes = Encoding.UTF8.GetBytes("dotvault-wire-v1");
    private static readonly byte[] EncInfoBytes = Encoding.UTF8.GetBytes("dotvault-wire-v1:enc");
    private static readonly byte[] MacInfoBytes = Encoding.UTF8.GetBytes("dotvault-wire-v1:mac");
    private static readonly byte[] AlgorithmBytes = Encoding.UTF8.GetBytes(WireTransportConstants.Algorithm);
    private static readonly JsonSerializerOptions JwkJsonOptions = new() { PropertyNameCaseInsensitive = true };

    public static byte[] BuildAad(string direction, string normalizedContext, string normalizedEnvironment) =>
        Encoding.UTF8.GetBytes($"v1|{direction}|{normalizedContext}|{normalizedEnvironment}");

    public static RsaJwk ExportPublicJwk(RSA rsa)
    {
        var parameters = rsa.ExportParameters(includePrivateParameters: false);
        return new RsaJwk(
            "RSA",
            EncodeBase64Url(parameters.Modulus!),
            EncodeBase64Url(parameters.Exponent!));
    }

    public static string EncodePublicJwkHeader(RSA rsa)
    {
        var json = JsonSerializer.SerializeToUtf8Bytes(ExportPublicJwk(rsa));
        return EncodeBase64Url(json);
    }

    public static Result<RSA> ImportPublicJwkFromHeader(string? headerValue)
    {
        if (string.IsNullOrWhiteSpace(headerValue))
            return Error.Validation("MissingTransportKey", $"Header '{WireTransportConstants.ClientTransportKeyHeader}' is required.");

        var trimmed = headerValue.Trim();
        if (trimmed.Length > WireTransportConstants.MaxTransportKeyHeaderLength)
            return Error.Validation("InvalidTransportKey", "Client transport key header exceeds maximum allowed size.");

        var jsonBytes = TryDecodeBase64Url(trimmed);
        if (jsonBytes.IsFailure)
            return jsonBytes.Error;

        return DeserializeAndImportJwk(jsonBytes.Value);
    }

    public static Result<RSA> ImportPublicJwk(RsaJwk? jwk)
    {
        var validated = ValidateJwkParameters(jwk);
        if (validated.IsFailure)
            return validated.Error;

        var rsa = RSA.Create();
        try
        {
            rsa.ImportParameters(validated.Value);
            return rsa;
        }
        catch (CryptographicException)
        {
            rsa.Dispose();
            return Error.Validation("InvalidTransportKey", "Transport public key parameters are invalid.");
        }
    }

    public static Result<EncryptedWireEnvelope> EncryptBytes(
        RSA recipientPublicKey,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> aad,
        string? keyId = null)
    {
        var masterSecret = RandomNumberGenerator.GetBytes(MasterSecretSizeBytes);
        var encKey = DeriveSubkey(masterSecret, EncInfoBytes);
        var macKey = DeriveSubkey(masterSecret, MacInfoBytes);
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
            return Error.Crypto("WireEncryptionFailed", "Failed to encrypt wire payload.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(masterSecret);
            CryptographicOperations.ZeroMemory(encKey);
            CryptographicOperations.ZeroMemory(macKey);
        }
    }

    public static Result<byte[]> DecryptBytes(
        RSA recipientPrivateKey,
        EncryptedWireEnvelope? envelope,
        ReadOnlySpan<byte> aad)
    {
        var decoded = DecodeAndValidateEnvelope(envelope);
        if (decoded.IsFailure)
            return decoded.Error;

        var unwrapped = TryUnwrapMasterSecret(recipientPrivateKey, decoded.Value.EncryptedKey);
        if (unwrapped.IsFailure)
            return unwrapped.Error;

        return DecryptWithMasterSecret(unwrapped.Value, decoded.Value, aad);
    }

    public static string EncodeBase64Url(ReadOnlySpan<byte> bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static Result<byte[]> TryDecodeBase64Url(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return Error.Validation("InvalidBase64Url", "Encoded binary field is empty.");

        var normalized = NormalizeBase64Url(value.Trim());
        if (normalized is null)
            return Error.Validation("InvalidBase64Url", "Encoded binary field has invalid length.");

        try
        {
            return Convert.FromBase64String(normalized);
        }
        catch (FormatException)
        {
            return Error.Validation("InvalidBase64Url", "Encoded binary field is not valid Base64Url.");
        }
    }

    private static Result<RSA> DeserializeAndImportJwk(byte[] jsonBytes)
    {
        try
        {
            var jwk = JsonSerializer.Deserialize<RsaJwk>(jsonBytes, JwkJsonOptions);
            return ImportPublicJwk(jwk);
        }
        catch (JsonException)
        {
            return Error.Validation("InvalidTransportKey", "Client transport key header is not valid JWK JSON.");
        }
    }

    private static Result<RSAParameters> ValidateJwkParameters(RsaJwk? jwk)
    {
        if (jwk is null || !string.Equals(jwk.Kty, "RSA", StringComparison.Ordinal))
            return Error.Validation("InvalidTransportKey", "Transport public key must be an RSA JWK.");

        var modulus = TryDecodeBase64Url(jwk.Modulus);
        if (modulus.IsFailure)
            return Error.Validation("InvalidTransportKey", "Transport RSA modulus is invalid.");

        var exponent = TryDecodeBase64Url(jwk.Exponent);
        if (exponent.IsFailure)
            return Error.Validation("InvalidTransportKey", "Transport RSA exponent is invalid.");

        if (!IsValidRsaKeyMaterial(modulus.Value, exponent.Value))
            return Error.Validation("InvalidTransportKey", "Transport RSA key must be 2048-4096 bits with a valid public exponent.");

        return new RSAParameters { Modulus = modulus.Value, Exponent = exponent.Value };
    }

    private static bool IsValidRsaKeyMaterial(byte[] modulus, byte[] exponent)
    {
        if (modulus.Length is < MinRsaModulusBytes or > MaxRsaModulusBytes || modulus[0] == 0)
            return false;

        if (exponent.Length is 0 or > 4 || (exponent[^1] & 1) == 0)
            return false;

        return !(exponent.Length == 1 && exponent[0] < 3);
    }

    private static Result<byte[]> DecryptWithMasterSecret(
        byte[] masterSecret,
        DecodedEnvelope envelope,
        ReadOnlySpan<byte> aad)
    {
        var encKey = DeriveSubkey(masterSecret, EncInfoBytes);
        var macKey = DeriveSubkey(masterSecret, MacInfoBytes);
        try
        {
            var expectedTag = ComputeTag(macKey, envelope.KeyId, aad, envelope.EncryptedKey, envelope.Iv, envelope.Ciphertext);
            if (!CryptographicOperations.FixedTimeEquals(expectedTag, envelope.Tag))
                return Error.Validation("InvalidWireEnvelope", "Encrypted wire payload failed authentication.");

            return TryDecryptAesCbc(encKey, envelope.Iv, envelope.Ciphertext);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(masterSecret);
            CryptographicOperations.ZeroMemory(encKey);
            CryptographicOperations.ZeroMemory(macKey);
        }
    }

    private static Result<byte[]> TryUnwrapMasterSecret(RSA privateKey, byte[] encryptedKey)
    {
        try
        {
            var secret = privateKey.Decrypt(encryptedKey, RSAEncryptionPadding.OaepSHA256);
            if (secret.Length == MasterSecretSizeBytes)
                return secret;

            CryptographicOperations.ZeroMemory(secret);
            return Error.Validation("InvalidWireEnvelope", "Encrypted wire key payload has an invalid size.");
        }
        catch (CryptographicException)
        {
            return Error.Validation("InvalidWireEnvelope", "Encrypted wire key could not be unwrapped.");
        }
    }

    private static byte[] EncryptAesCbc(byte[] encKey, byte[] iv, ReadOnlySpan<byte> plaintext)
    {
        using var aes = Aes.Create();
        aes.Key = encKey;
        return aes.EncryptCbc(plaintext, iv, PaddingMode.PKCS7);
    }

    private static Result<byte[]> TryDecryptAesCbc(byte[] encKey, byte[] iv, byte[] ciphertext)
    {
        try
        {
            using var aes = Aes.Create();
            aes.Key = encKey;
            return aes.DecryptCbc(ciphertext, iv, PaddingMode.PKCS7);
        }
        catch (CryptographicException)
        {
            return Error.Validation("InvalidWireEnvelope", "Encrypted wire payload could not be decrypted.");
        }
    }

    private static byte[] DeriveSubkey(byte[] masterSecret, byte[] info) =>
        HMACSHA256.HashData(masterSecret, info);

    private static byte[] ComputeTag(
        byte[] macKey,
        string? keyId,
        ReadOnlySpan<byte> aad,
        ReadOnlySpan<byte> encryptedKey,
        ReadOnlySpan<byte> iv,
        ReadOnlySpan<byte> ciphertext)
    {
        var kidBytes = Encoding.UTF8.GetBytes(keyId ?? string.Empty);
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

    private static EncryptedWireEnvelope BuildEnvelope(
        string? keyId,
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

    private static Result<DecodedEnvelope> DecodeAndValidateEnvelope(EncryptedWireEnvelope? envelope)
    {
        if (envelope is null ||
            envelope.Version != WireTransportConstants.FormatVersion ||
            !string.Equals(envelope.Algorithm, WireTransportConstants.Algorithm, StringComparison.Ordinal))
            return Error.Validation("InvalidWireEnvelope", "Unsupported or malformed encrypted wire envelope.");

        var ek = TryDecodeBase64Url(envelope.EncryptedKey);
        var iv = TryDecodeBase64Url(envelope.Iv);
        var ct = TryDecodeBase64Url(envelope.Ciphertext);
        var tag = TryDecodeBase64Url(envelope.Tag);
        if (ek.IsFailure || iv.IsFailure || ct.IsFailure || tag.IsFailure)
            return Error.Validation("InvalidWireEnvelope", "Encrypted wire envelope contains invalid encoded fields.");

        if (iv.Value.Length != AesIvSizeBytes || tag.Value.Length != HmacTagSizeBytes || ct.Value.Length == 0)
            return Error.Validation("InvalidWireEnvelope", "Encrypted wire envelope fields have invalid lengths.");

        return new DecodedEnvelope(envelope.KeyId, ek.Value, iv.Value, ct.Value, tag.Value);
    }

    private static string? NormalizeBase64Url(string value)
    {
        var sb = value.Replace('-', '+').Replace('_', '/');
        return (sb.Length % 4) switch
        {
            0 => sb,
            2 => sb + "==",
            3 => sb + "=",
            _ => null
        };
    }

    private sealed record DecodedEnvelope(
        string? KeyId,
        byte[] EncryptedKey,
        byte[] Iv,
        byte[] Ciphertext,
        byte[] Tag);
}
