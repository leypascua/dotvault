using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace DotVault.Client.Internal;

internal static class WirePayloadCipher
{
    private const int KeySizeBits = 2048;
    private const int MasterSecretSizeBytes = 32;
    private const int AesIvSizeBytes = 16;
    private const int HmacTagSizeBytes = 32;
    private const int MinRsaModulusBytes = 256;
    private const int MaxRsaModulusBytes = 512;
    private static readonly byte[] DomainBytes = Encoding.UTF8.GetBytes("dotvault-wire-v1");
    private static readonly byte[] EncInfoBytes = Encoding.UTF8.GetBytes("dotvault-wire-v1:enc");
    private static readonly byte[] MacInfoBytes = Encoding.UTF8.GetBytes("dotvault-wire-v1:mac");
    private static readonly byte[] AlgorithmBytes = Encoding.UTF8.GetBytes(WireTransportConstants.Algorithm);

    public static byte[] BuildAad(string direction, string normalizedContext, string normalizedEnvironment) =>
        Encoding.UTF8.GetBytes($"v1|{direction}|{normalizedContext}|{normalizedEnvironment}");

    public static RSA CreateEphemeralRsa() =>
#if NETFRAMEWORK
        new RSACng(KeySizeBits);
#else
        RSA.Create(KeySizeBits);
#endif

    public static string EncodePublicJwkHeader(RSA rsa)
    {
        var parameters = rsa.ExportParameters(includePrivateParameters: false);
        var jwk = new RsaJwkDto
        {
            Kty = "RSA",
            Modulus = EncodeBase64Url(parameters.Modulus!),
            Exponent = EncodeBase64Url(parameters.Exponent!)
        };
        var jsonBytes = JsonSerializer.SerializeToUtf8Bytes(jwk);
        return EncodeBase64Url(jsonBytes);
    }

    public static ClientResult<RSA> ImportPublicJwkFromHeader(string? headerValue)
    {
        var jsonBytes = TryDecodeBase64Url(headerValue);
        if (jsonBytes.IsFailure)
            return new ClientError("InvalidTransportKey", "Client transport key header is invalid.");

        return DeserializeAndImportJwk(jsonBytes.Value);
    }

    public static ClientResult<EncryptedWireEnvelopeDto> EncryptBytes(
        RSA recipientPublicKey,
        byte[] plaintext,
        byte[] aad,
        string? keyId = null)
    {
        var masterSecret = GenerateRandomBytes(MasterSecretSizeBytes);
        var encKey = ComputeHmac(masterSecret, EncInfoBytes);
        var macKey = ComputeHmac(masterSecret, MacInfoBytes);
        try
        {
            var encryptedKey = recipientPublicKey.Encrypt(masterSecret, RSAEncryptionPadding.OaepSHA256);
            var iv = GenerateRandomBytes(AesIvSizeBytes);
            var ciphertext = EncryptAesCbc(encKey, iv, plaintext);
            var tag = ComputeTag(macKey, keyId, aad, encryptedKey, iv, ciphertext);
            return BuildEnvelope(keyId, encryptedKey, iv, ciphertext, tag);
        }
        catch (CryptographicException)
        {
            return new ClientError("WireEncryptionFailed", "Failed to encrypt wire payload.");
        }
        finally
        {
            ZeroMemory(masterSecret);
            ZeroMemory(encKey);
            ZeroMemory(macKey);
        }
    }

    public static ClientResult<byte[]> DecryptBytes(
        RSA recipientPrivateKey,
        EncryptedWireEnvelopeDto? envelope,
        byte[] aad)
    {
        var decoded = DecodeEnvelope(envelope);
        if (decoded.IsFailure)
            return decoded.Error;

        var unwrapped = TryUnwrapMasterSecret(recipientPrivateKey, decoded.Value.EncryptedKey);
        if (unwrapped.IsFailure)
            return unwrapped.Error;

        return DecryptWithMasterSecret(unwrapped.Value, decoded.Value, aad);
    }

    public static void ZeroMemory(byte[]? buffer)
    {
        if (buffer is null || buffer.Length == 0)
            return;

#if NET8_0_OR_GREATER
        CryptographicOperations.ZeroMemory(buffer);
#else
        ZeroMemoryLegacy(buffer);
#endif
    }

    public static string EncodeBase64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static ClientResult<byte[]> TryDecodeBase64Url(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return new ClientError("InvalidBase64Url", "Encoded binary field is empty.");

        var normalized = NormalizeBase64Url(value!.Trim());
        if (normalized is null)
            return new ClientError("InvalidBase64Url", "Encoded binary field has invalid length.");

        try
        {
            return Convert.FromBase64String(normalized);
        }
        catch (FormatException)
        {
            return new ClientError("InvalidBase64Url", "Encoded binary field is not valid Base64Url.");
        }
    }

    private static ClientResult<RSA> DeserializeAndImportJwk(byte[] jsonBytes)
    {
        try
        {
            var jwk = JsonSerializer.Deserialize<RsaJwkDto>(jsonBytes, DotVaultJson.Options);
            return ImportPublicJwk(jwk);
        }
        catch (JsonException)
        {
            return new ClientError("InvalidTransportKey", "Transport key JWK is invalid JSON.");
        }
    }

    private static ClientResult<RSA> ImportPublicJwk(RsaJwkDto? jwk)
    {
        if (jwk is null || !string.Equals(jwk.Kty, "RSA", StringComparison.Ordinal))
            return new ClientError("InvalidTransportKey", "Transport public key must be an RSA JWK.");

        var modulus = TryDecodeBase64Url(jwk.Modulus);
        var exponent = TryDecodeBase64Url(jwk.Exponent);
        if (modulus.IsFailure || exponent.IsFailure || !IsValidRsaKeyMaterial(modulus.Value, exponent.Value))
            return new ClientError("InvalidTransportKey", "Transport RSA key material is invalid.");

        var rsa = CreateEphemeralRsa();
        try
        {
            rsa.ImportParameters(new RSAParameters { Modulus = modulus.Value, Exponent = exponent.Value });
            return rsa;
        }
        catch (CryptographicException)
        {
            rsa.Dispose();
            return new ClientError("InvalidTransportKey", "Transport RSA public key could not be imported.");
        }
    }

    private static bool IsValidRsaKeyMaterial(byte[] modulus, byte[] exponent)
    {
        if (modulus.Length < MinRsaModulusBytes || modulus.Length > MaxRsaModulusBytes || modulus[0] == 0)
            return false;

        if (exponent.Length == 0 || exponent.Length > 4 || (exponent[exponent.Length - 1] & 1) == 0)
            return false;

        return !(exponent.Length == 1 && exponent[0] < 3);
    }

    private static ClientResult<byte[]> DecryptWithMasterSecret(byte[] masterSecret, DecodedEnvelope envelope, byte[] aad)
    {
        var encKey = ComputeHmac(masterSecret, EncInfoBytes);
        var macKey = ComputeHmac(masterSecret, MacInfoBytes);
        try
        {
            var expectedTag = ComputeTag(macKey, envelope.KeyId, aad, envelope.EncryptedKey, envelope.Iv, envelope.Ciphertext);
            if (!FixedTimeEquals(expectedTag, envelope.Tag))
                return new ClientError("InvalidWireEnvelope", "Encrypted wire response failed authentication.");

            return TryDecryptAesCbc(encKey, envelope.Iv, envelope.Ciphertext);
        }
        finally
        {
            ZeroMemory(masterSecret);
            ZeroMemory(encKey);
            ZeroMemory(macKey);
        }
    }

    private static ClientResult<byte[]> TryUnwrapMasterSecret(RSA privateKey, byte[] encryptedKey)
    {
        try
        {
            var secret = privateKey.Decrypt(encryptedKey, RSAEncryptionPadding.OaepSHA256);
            if (secret.Length == MasterSecretSizeBytes)
                return secret;

            ZeroMemory(secret);
            return new ClientError("InvalidWireEnvelope", "Encrypted wire key has an invalid size.");
        }
        catch (CryptographicException)
        {
            return new ClientError("InvalidWireEnvelope", "Encrypted wire key could not be unwrapped.");
        }
    }

    private static byte[] EncryptAesCbc(byte[] encKey, byte[] iv, byte[] plaintext)
    {
        using var aes = CreateAesCbc(encKey, iv);
        using var encryptor = aes.CreateEncryptor();
        using var output = new MemoryStream();
        using (var crypto = new CryptoStream(output, encryptor, CryptoStreamMode.Write))
            crypto.Write(plaintext, 0, plaintext.Length);
        return output.ToArray();
    }

    private static ClientResult<byte[]> TryDecryptAesCbc(byte[] encKey, byte[] iv, byte[] ciphertext)
    {
        try
        {
            using var aes = CreateAesCbc(encKey, iv);
            using var decryptor = aes.CreateDecryptor();
            using var input = new MemoryStream(ciphertext);
            using var crypto = new CryptoStream(input, decryptor, CryptoStreamMode.Read);
            using var output = new MemoryStream();
            crypto.CopyTo(output);
            return output.ToArray();
        }
        catch (CryptographicException)
        {
            return new ClientError("InvalidWireEnvelope", "Encrypted wire response could not be decrypted.");
        }
    }

    private static Aes CreateAesCbc(byte[] encKey, byte[] iv)
    {
        var aes = Aes.Create();
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.PKCS7;
        aes.Key = encKey;
        aes.IV = iv;
        return aes;
    }

    private static byte[] ComputeHmac(byte[] key, byte[] data)
    {
        using var hmac = new HMACSHA256(key);
        return hmac.ComputeHash(data);
    }

    private static byte[] ComputeTag(
        byte[] macKey,
        string? keyId,
        byte[] aad,
        byte[] encryptedKey,
        byte[] iv,
        byte[] ciphertext)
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
        return ComputeHmac(macKey, buffer);
    }

    private static void WriteLengthPrefixed(byte[] destination, ref int offset, byte[] segment)
    {
        var len = segment.Length;
        destination[offset++] = (byte)(len >> 24);
        destination[offset++] = (byte)(len >> 16);
        destination[offset++] = (byte)(len >> 8);
        destination[offset++] = (byte)len;
        Buffer.BlockCopy(segment, 0, destination, offset, len);
        offset += len;
    }

    private static EncryptedWireEnvelopeDto BuildEnvelope(
        string? keyId,
        byte[] encryptedKey,
        byte[] iv,
        byte[] ciphertext,
        byte[] tag) =>
        new()
        {
            Version = WireTransportConstants.FormatVersion,
            Algorithm = WireTransportConstants.Algorithm,
            KeyId = keyId,
            EncryptedKey = EncodeBase64Url(encryptedKey),
            Iv = EncodeBase64Url(iv),
            Ciphertext = EncodeBase64Url(ciphertext),
            Tag = EncodeBase64Url(tag)
        };

    private static ClientResult<DecodedEnvelope> DecodeEnvelope(EncryptedWireEnvelopeDto? envelope)
    {
        if (envelope is null ||
            envelope.Version != WireTransportConstants.FormatVersion ||
            !string.Equals(envelope.Algorithm, WireTransportConstants.Algorithm, StringComparison.Ordinal))
            return new ClientError("InvalidWireEnvelope", "Unsupported or malformed encrypted wire response.");

        var ek = TryDecodeBase64Url(envelope.EncryptedKey);
        var iv = TryDecodeBase64Url(envelope.Iv);
        var ct = TryDecodeBase64Url(envelope.Ciphertext);
        var tag = TryDecodeBase64Url(envelope.Tag);
        if (ek.IsFailure || iv.IsFailure || ct.IsFailure || tag.IsFailure)
            return new ClientError("InvalidWireEnvelope", "Encrypted wire response contains invalid encoded fields.");

        if (iv.Value.Length != AesIvSizeBytes || tag.Value.Length != HmacTagSizeBytes || ct.Value.Length == 0)
            return new ClientError("InvalidWireEnvelope", "Encrypted wire response fields have invalid lengths.");

        return new DecodedEnvelope(envelope.KeyId, ek.Value, iv.Value, ct.Value, tag.Value);
    }

    private static byte[] GenerateRandomBytes(int length)
    {
#if NET8_0_OR_GREATER
        return RandomNumberGenerator.GetBytes(length);
#else
        var bytes = new byte[length];
        using var rng = RandomNumberGenerator.Create();
        rng.GetBytes(bytes);
        return bytes;
#endif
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

    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static bool FixedTimeEquals(byte[] left, byte[] right)
    {
#if NET8_0_OR_GREATER
        return CryptographicOperations.FixedTimeEquals(left, right);
#else
        if (left.Length != right.Length)
            return false;

        var diff = 0;
        for (var i = 0; i < left.Length; i++)
            diff |= left[i] ^ right[i];
        return diff == 0;
#endif
    }

#if !NET8_0_OR_GREATER
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.NoOptimization)]
    private static void ZeroMemoryLegacy(byte[] buffer) => Array.Clear(buffer, 0, buffer.Length);
#endif

    private sealed record DecodedEnvelope(
        string? KeyId,
        byte[] EncryptedKey,
        byte[] Iv,
        byte[] Ciphertext,
        byte[] Tag);
}
