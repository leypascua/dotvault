using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace DotVault.Client.Internal;

internal static class EnvConfFileLoader
{
    internal const int FormatVersion = 1;
    internal const string DpapiAlgorithm = "dpapi-local-machine";
    internal const string MasterKeyAlgorithm = "masterkey-a256cbc-hs256";
    private const int MasterKeySizeBytes = 32;
    private const int AesIvSizeBytes = 16;
    private const int HmacTagSizeBytes = 32;
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);
    private static readonly byte[] DomainBytes = Encoding.UTF8.GetBytes("dotvault-envx-v1");
    private static readonly byte[] EncInfoBytes = Encoding.UTF8.GetBytes("dotvault-envx-v1:enc");
    private static readonly byte[] MacInfoBytes = Encoding.UTF8.GetBytes("dotvault-envx-v1:mac");
    private static readonly byte[] MasterKeyAlgBytes = Encoding.UTF8.GetBytes(MasterKeyAlgorithm);

    public static string BuildScope(string context, string environment) =>
        $"{EnvironmentConfigResolver.SanitizeSegment(context)}|{EnvironmentConfigResolver.SanitizeSegment(environment)}";

    public static ClientResult<IReadOnlyDictionary<string, string>> Load(
        string filePath,
        string context,
        string environment,
        Func<string, string?> envReader)
    {
        var resolvedPath = ResolveFilePath(filePath);
        if (resolvedPath is null)
            return new ClientError("ConfFileNotFound", $"DotVault configuration file was not found at '{filePath}'.");

        var rawText = ReadFileText(resolvedPath);
        if (rawText.IsFailure)
            return rawText.Error;

        if (!IsEncryptedExtension(resolvedPath))
            return DotEnvFileParser.Parse(rawText.Value, resolvedPath);

        var decrypted = DecryptEnvelope(rawText.Value, resolvedPath, context, environment, envReader);
        return decrypted.IsSuccess
            ? DotEnvFileParser.Parse(decrypted.Value, resolvedPath)
            : decrypted.Error;
    }

    private static bool IsEncryptedExtension(string path) =>
        path.EndsWith(".envx", StringComparison.OrdinalIgnoreCase);

    private static string? ResolveFilePath(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
            return null;

        var trimmed = filePath.Trim();
        if (File.Exists(trimmed))
            return Path.GetFullPath(trimmed);

        if (!Path.IsPathRooted(trimmed))
        {
            var baseRelative = Path.Combine(AppContext.BaseDirectory, trimmed);
            if (File.Exists(baseRelative))
                return Path.GetFullPath(baseRelative);
        }

        return null;
    }

    private static ClientResult<string> ReadFileText(string fullPath)
    {
        try
        {
            return File.ReadAllText(fullPath, Encoding.UTF8);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new ClientError("ConfFileReadFailed", $"Failed to read DotVault configuration file '{fullPath}'.", Cause: ex);
        }
    }

    private static ClientResult<string> DecryptEnvelope(
        string rawJson,
        string fullPath,
        string context,
        string environment,
        Func<string, string?> envReader)
    {
        var envelope = DeserializeEnvelope(rawJson, fullPath);
        if (envelope.IsFailure)
            return envelope.Error;

        var expectedScope = BuildScope(context, environment);
        if (!string.Equals(envelope.Value.Scope, expectedScope, StringComparison.Ordinal))
            return new ClientError(
                "ConfScopeMismatch",
                $"Encrypted configuration file '{fullPath}' scope does not match '{context}/{environment}'.");

        return envelope.Value.Algorithm switch
        {
            DpapiAlgorithm => DecryptDpapi(envelope.Value, expectedScope, fullPath),
            MasterKeyAlgorithm => DecryptMasterKey(envelope.Value, expectedScope, context, environment, fullPath, envReader),
            _ => new ClientError("InvalidConfFile", $"Unsupported encrypted configuration algorithm '{envelope.Value.Algorithm}' in '{fullPath}'.")
        };
    }

    private static ClientResult<EnvxEnvelopeDto> DeserializeEnvelope(string rawJson, string fullPath)
    {
        try
        {
            var envelope = JsonSerializer.Deserialize<EnvxEnvelopeDto>(rawJson, DotVaultJson.Options);
            if (envelope is null || envelope.Version != FormatVersion || string.IsNullOrWhiteSpace(envelope.Algorithm))
                return new ClientError("InvalidConfFile", $"Encrypted configuration file '{fullPath}' has an unsupported or malformed header.");

            return envelope;
        }
        catch (JsonException ex)
        {
            return new ClientError("InvalidConfFile", $"Encrypted configuration file '{fullPath}' contains invalid JSON.", Cause: ex);
        }
    }

    private static ClientResult<string> DecryptDpapi(EnvxEnvelopeDto envelope, string expectedScope, string fullPath)
    {
#if NET8_0_OR_GREATER
        if (!OperatingSystem.IsWindows())
            return new ClientError("DpapiUnsupported", $"Configuration file '{fullPath}' is DPAPI-encrypted and can only be decrypted on Windows.");
#endif
        var cipher = WirePayloadCipher.TryDecodeBase64Url(envelope.Ciphertext);
        if (cipher.IsFailure || cipher.Value.Length == 0)
            return new ClientError("InvalidConfFile", $"Encrypted configuration file '{fullPath}' has invalid ciphertext.");

        return UnprotectDpapiBytes(cipher.Value, expectedScope, fullPath);
    }

#if NET8_0_OR_GREATER
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
#endif
    private static ClientResult<string> UnprotectDpapiBytes(byte[] cipherBytes, string expectedScope, string fullPath)
    {
        var entropy = Utf8NoBom.GetBytes($"dotvault-envx-v1|{DpapiAlgorithm}|{expectedScope}");
        try
        {
            var plaintext = ProtectedData.Unprotect(cipherBytes, entropy, DataProtectionScope.LocalMachine);
            try
            {
                return Utf8NoBom.GetString(plaintext);
            }
            finally
            {
                WirePayloadCipher.ZeroMemory(plaintext);
            }
        }
        catch (CryptographicException ex)
        {
            return new ClientError("ConfDecryptFailed", $"Failed to decrypt DPAPI configuration file '{fullPath}'.", Cause: ex);
        }
    }

    private static ClientResult<string> DecryptMasterKey(
        EnvxEnvelopeDto envelope,
        string expectedScope,
        string context,
        string environment,
        string fullPath,
        Func<string, string?> envReader)
    {
        var decoded = DecodeMasterKeyFields(envelope, fullPath);
        if (decoded.IsFailure)
            return decoded.Error;

        var masterKey = ResolveMasterKey(context, environment, envReader);
        if (masterKey.IsFailure)
            return masterKey.Error;

        return DecryptWithMasterKey(masterKey.Value, expectedScope, decoded.Value.Iv, decoded.Value.Ciphertext, decoded.Value.Tag, fullPath);
    }

    private static ClientResult<(byte[] Iv, byte[] Ciphertext, byte[] Tag)> DecodeMasterKeyFields(
        EnvxEnvelopeDto envelope,
        string fullPath)
    {
        var iv = WirePayloadCipher.TryDecodeBase64Url(envelope.Iv);
        var ct = WirePayloadCipher.TryDecodeBase64Url(envelope.Ciphertext);
        var tag = WirePayloadCipher.TryDecodeBase64Url(envelope.Tag);
        if (iv.IsFailure || ct.IsFailure || tag.IsFailure)
            return new ClientError("InvalidConfFile", $"Encrypted configuration file '{fullPath}' contains invalid encoded fields.");

        if (iv.Value.Length != AesIvSizeBytes || tag.Value.Length != HmacTagSizeBytes || ct.Value.Length == 0)
            return new ClientError("InvalidConfFile", $"Encrypted configuration file '{fullPath}' fields have invalid lengths.");

        return (iv.Value, ct.Value, tag.Value);
    }

    private static ClientResult<string> DecryptWithMasterKey(
        byte[] masterKey,
        string scope,
        byte[] iv,
        byte[] ciphertext,
        byte[] tag,
        string fullPath)
    {
        var encKey = ComputeHmac(masterKey, EncInfoBytes);
        var macKey = ComputeHmac(masterKey, MacInfoBytes);
        byte[]? plaintext = null;
        try
        {
            var expectedTag = ComputeTag(macKey, scope, iv, ciphertext);
            if (!FixedTimeEquals(expectedTag, tag))
                return new ClientError("ConfDecryptFailed", $"Encrypted configuration file '{fullPath}' failed authentication.");

            var decrypted = TryDecryptAesCbc(encKey, iv, ciphertext, fullPath);
            if (decrypted.IsFailure)
                return decrypted.Error;

            plaintext = decrypted.Value;
            return Utf8NoBom.GetString(plaintext);
        }
        finally
        {
            WirePayloadCipher.ZeroMemory(masterKey);
            WirePayloadCipher.ZeroMemory(encKey);
            WirePayloadCipher.ZeroMemory(macKey);
            WirePayloadCipher.ZeroMemory(plaintext);
        }
    }

    private static ClientResult<byte[]> ResolveMasterKey(string context, string environment, Func<string, string?> reader)
    {
        var ctx = EnvironmentConfigResolver.SanitizeSegment(context);
        var env = EnvironmentConfigResolver.SanitizeSegment(environment);
        var tiers = new[]
        {
            ($"DV_{ctx}_{env}_MASTER_KEY", $"DV_{ctx}_{env}_MASTER_KEY_FILE"),
            ($"DV_{env}_MASTER_KEY", $"DV_{env}_MASTER_KEY_FILE"),
            ("DV_MASTER_KEY", "DV_MASTER_KEY_FILE")
        };

        foreach (var (inlineVar, fileVar) in tiers)
        {
            var resolved = TryResolveTierMasterKey(inlineVar, fileVar, reader);
            if (resolved is not null)
                return resolved.Value;
        }

        return new ClientError(
            "MissingConfMasterKey",
            $"Master key is required to decrypt configuration file. Set DV_{ctx}_{env}_MASTER_KEY(_FILE), DV_{env}_MASTER_KEY(_FILE), or DV_MASTER_KEY(_FILE).");
    }

    private static ClientResult<byte[]>? TryResolveTierMasterKey(
        string inlineVar,
        string fileVar,
        Func<string, string?> reader)
    {
        var inline = TrimOrNull(reader(inlineVar));
        var filePath = TrimOrNull(reader(fileVar));
        if (inline is null && filePath is null)
            return null;

        if (inline is not null && filePath is not null)
            return new ClientError(
                "InvalidConfMasterKey",
                $"Configure only one master key source: either {inlineVar} or {fileVar}, not both.");

        var rawBase64 = filePath is not null ? ReadMasterKeyFile(filePath) : ClientResult<string>.Success(inline!);
        return rawBase64.IsSuccess ? DecodeMasterKey(rawBase64.Value) : rawBase64.Error;
    }

    private static ClientResult<string> ReadMasterKeyFile(string filePath)
    {
        var resolved = ResolveFilePath(filePath);
        if (resolved is null)
            return new ClientError("MissingConfMasterKey", $"Master key file was not found at '{filePath}'.");

        var content = ReadFileText(resolved);
        if (content.IsFailure)
            return new ClientError("InvalidConfMasterKey", $"Failed to read master key file '{resolved}'.", Cause: content.Error.Cause);

        var trimmed = content.Value.Trim();
        return trimmed.Length == 0
            ? new ClientError("InvalidConfMasterKey", $"Master key file '{resolved}' is empty.")
            : trimmed;
    }

    private static ClientResult<byte[]> DecodeMasterKey(string base64Key)
    {
        try
        {
            var decoded = Convert.FromBase64String(base64Key);
            if (decoded.Length == MasterKeySizeBytes)
                return decoded;

            WirePayloadCipher.ZeroMemory(decoded);
            return new ClientError("InvalidConfMasterKey", "Master key must be a valid base64-encoded 256-bit (32-byte) key.");
        }
        catch (FormatException)
        {
            return new ClientError("InvalidConfMasterKey", "Master key must be a valid base64-encoded 256-bit (32-byte) key.");
        }
    }

    private static ClientResult<byte[]> TryDecryptAesCbc(byte[] encKey, byte[] iv, byte[] ciphertext, string fullPath)
    {
        try
        {
            using var aes = Aes.Create();
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;
            aes.Key = encKey;
            aes.IV = iv;
            using var decryptor = aes.CreateDecryptor();
            using var input = new MemoryStream(ciphertext);
            using var crypto = new CryptoStream(input, decryptor, CryptoStreamMode.Read);
            using var output = new MemoryStream();
            crypto.CopyTo(output);
            return output.ToArray();
        }
        catch (CryptographicException ex)
        {
            return new ClientError("ConfDecryptFailed", $"Encrypted configuration file '{fullPath}' could not be decrypted.", Cause: ex);
        }
    }

    private static byte[] ComputeHmac(byte[] key, byte[] data)
    {
        using var hmac = new HMACSHA256(key);
        return hmac.ComputeHash(data);
    }

    private static byte[] ComputeTag(byte[] macKey, string scope, byte[] iv, byte[] ciphertext)
    {
        var scopeBytes = Utf8NoBom.GetBytes(scope);
        var total = (5 * 4) + DomainBytes.Length + MasterKeyAlgBytes.Length + scopeBytes.Length + iv.Length + ciphertext.Length;
        var buffer = new byte[total];
        var offset = 0;
        WriteLengthPrefixed(buffer, ref offset, DomainBytes);
        WriteLengthPrefixed(buffer, ref offset, MasterKeyAlgBytes);
        WriteLengthPrefixed(buffer, ref offset, scopeBytes);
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

    private static string? TrimOrNull(string? value)
    {
        var trimmed = value?.Trim();
        return string.IsNullOrEmpty(trimmed) ? null : trimmed;
    }

    private sealed class EnvxEnvelopeDto
    {
        [JsonPropertyName("v")]
        public int Version { get; set; }

        [JsonPropertyName("alg")]
        public string Algorithm { get; set; } = string.Empty;

        [JsonPropertyName("scope")]
        public string Scope { get; set; } = string.Empty;

        [JsonPropertyName("iv")]
        public string? Iv { get; set; }

        [JsonPropertyName("ct")]
        public string Ciphertext { get; set; } = string.Empty;

        [JsonPropertyName("tag")]
        public string? Tag { get; set; }
    }
}
