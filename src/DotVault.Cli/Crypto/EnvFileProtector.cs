using System.Buffers.Binary;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using DotVault.Cli.Common;

namespace DotVault.Cli.Crypto;

public static class EnvFileProtector
{
    public const string DpapiKms = "dpapi";
    public const string MasterKeyKms = "masterkey";
    public const string MasterKeyEnvVar = "DOTVAULT_CLI_CONF_MASTER_KEY";
    public const string MasterKeyFileEnvVar = "DOTVAULT_CLI_CONF_MASTER_KEY_FILE";
    public const string DpapiAlgorithm = "dpapi-local-machine";
    public const string MasterKeyAlgorithm = "masterkey-a256cbc-hs256";
    public const int FormatVersion = 1;

    private const int MasterKeySizeBytes = 32;
    private const int AesIvSizeBytes = 16;
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);
    private static readonly byte[] DomainBytes = "dotvault-envx-v1"u8.ToArray();
    private static readonly byte[] EncInfoBytes = "dotvault-envx-v1:enc"u8.ToArray();
    private static readonly byte[] MacInfoBytes = "dotvault-envx-v1:mac"u8.ToArray();
    private static readonly byte[] MasterKeyAlgBytes = Utf8NoBom.GetBytes(MasterKeyAlgorithm);
    private static readonly JsonSerializerOptions EnvelopeJsonOptions = new()
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = true
    };

    public static string BuildScope(string context, string environment) =>
        $"{CliInputNormalizer.SanitizeEnvSegment(context)}|{CliInputNormalizer.SanitizeEnvSegment(environment)}";

    public static string BuildEncryptedFileName(string sourcePath)
    {
        var fileName = Path.GetFileName(sourcePath);
        var stem = Path.GetFileNameWithoutExtension(fileName);
        return string.IsNullOrEmpty(stem) ? $"{fileName}.envx" : $"{stem}.envx";
    }

    public static Result<string> ResolveKmsProvider(string? rawKms)
    {
        if (string.IsNullOrWhiteSpace(rawKms))
            return OperatingSystem.IsWindows()
                ? DpapiKms
                : CliError.Configuration("DpapiUnsupported",
                    "Windows DPAPI is unavailable on this OS. Specify '--kms masterkey' with '--encrypt-output'.");

        return rawKms.Trim().ToLowerInvariant() switch
        {
            DpapiKms when OperatingSystem.IsWindows() => DpapiKms,
            DpapiKms => CliError.Configuration("DpapiUnsupported",
                "Windows DPAPI is only supported on Windows. Specify '--kms masterkey' instead."),
            MasterKeyKms => MasterKeyKms,
            _ => CliError.Validation("InvalidKmsProvider", $"Unsupported --kms '{rawKms}'. Use 'dpapi' or 'masterkey'.")
        };
    }

    public static Result ValidateMasterKeySource(string? masterKeyFileOption, Func<string, string?>? getEnv = null)
    {
        var resolved = ResolveMasterKeyBytes(masterKeyFileOption, getEnv ?? Environment.GetEnvironmentVariable);
        if (resolved.IsFailure)
            return resolved.Error;

        CryptographicOperations.ZeroMemory(resolved.Value);
        return Result.Success();
    }

    public static Result<string> EncryptToEnvelopeJson(
        string plaintextContent,
        string context,
        string environment,
        string kmsProvider,
        string? masterKeyFileOption = null,
        Func<string, string?>? getEnv = null)
    {
        var scope = BuildScope(context, environment);
        return kmsProvider switch
        {
            DpapiKms => EncryptWithDpapi(plaintextContent, scope),
            MasterKeyKms => EncryptWithMasterKey(plaintextContent, scope, masterKeyFileOption, getEnv ?? Environment.GetEnvironmentVariable),
            _ => CliError.Validation("InvalidKmsProvider", $"Unsupported KMS provider '{kmsProvider}'.")
        };
    }

    public static Result<string> WriteEncryptedFile(string destDirectory, string sourcePath, string envelopeJson)
    {
        try
        {
            var fullDir = Path.GetFullPath(destDirectory);
            Directory.CreateDirectory(fullDir);
            var targetPath = Path.Combine(fullDir, BuildEncryptedFileName(sourcePath));
            WritePreservingDirectoryAcls(fullDir, targetPath, envelopeJson);
            return targetPath;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return CliError.Io("EncryptedFileWriteFailed", $"Failed to write encrypted configuration file: {ex.Message}");
        }
    }

    public static Result<string> GenerateMasterKeyFile(string outputPath, bool force)
    {
        if (string.IsNullOrWhiteSpace(outputPath))
            return CliError.Validation("InvalidOutputPath", "Output path is required.");

        var fullPath = Path.GetFullPath(outputPath.Trim());
        if (!force && File.Exists(fullPath))
            return CliError.Io("FileAlreadyExists", $"Master key file already exists: '{fullPath}'. Pass --force to overwrite.");

        var rawKey = RandomNumberGenerator.GetBytes(MasterKeySizeBytes);
        byte[]? encodedBytes = null;
        try
        {
            encodedBytes = Utf8NoBom.GetBytes(Convert.ToBase64String(rawKey) + Environment.NewLine);
            WriteKeyFile(fullPath, encodedBytes);
            return fullPath;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return CliError.Io("MasterKeyWriteFailed", $"Failed to write master key file '{fullPath}': {ex.Message}");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(rawKey);
            if (encodedBytes is not null)
                CryptographicOperations.ZeroMemory(encodedBytes);
        }
    }

    private static void WriteKeyFile(string fullPath, byte[] bytes)
    {
        var fullDir = Path.GetDirectoryName(fullPath)
            ?? throw new InvalidOperationException($"Cannot determine directory for '{fullPath}'.");
        Directory.CreateDirectory(fullDir);
        var tempPath = Path.Combine(fullDir, $".{Path.GetFileName(fullPath)}.{Guid.NewGuid():N}.tmp");
        try
        {
            WriteKeyTempFile(tempPath, bytes);
            File.Move(tempPath, fullPath, overwrite: true);
        }
        catch
        {
            RestrictedFileStore.TryDeleteFile(tempPath);
            throw;
        }
    }

    private static void WriteKeyTempFile(string tempPath, byte[] bytes)
    {
        if (OperatingSystem.IsWindows())
        {
            // Preserve destination folder NTFS ACLs so IIS AppPool identities granted folder read access can read the key file.
            File.WriteAllBytes(tempPath, bytes);
            return;
        }

        WriteUnixOwnerOnlyBytes(tempPath, bytes);
    }

    [UnsupportedOSPlatform("windows")]
    private static void WriteUnixOwnerOnlyBytes(string tempPath, byte[] bytes)
    {
        var options = new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            Share = FileShare.None,
            UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite
        };
        using var stream = File.Open(tempPath, options);
        stream.Write(bytes, 0, bytes.Length);
        stream.Flush(flushToDisk: true);
    }

    private static void WritePreservingDirectoryAcls(string fullDir, string targetPath, string content)
    {
        // Inherit destination directory NTFS ACLs so IIS AppPool identities granted read access on the folder can read .envx (ADR-013).
        var tempPath = Path.Combine(fullDir, $".{Path.GetFileName(targetPath)}.{Guid.NewGuid():N}.tmp");
        try
        {
            File.WriteAllText(tempPath, content + Environment.NewLine, Utf8NoBom);
            File.Move(tempPath, targetPath, overwrite: true);
        }
        catch
        {
            RestrictedFileStore.TryDeleteFile(tempPath);
            throw;
        }
    }

    private static Result<string> EncryptWithDpapi(string plaintextContent, string scope)
    {
        if (!OperatingSystem.IsWindows())
            return CliError.Configuration("DpapiUnsupported", "Windows DPAPI is only supported on Windows.");

        return ProtectWindowsDpapi(plaintextContent, scope);
    }

    [SupportedOSPlatform("windows")]
    private static Result<string> ProtectWindowsDpapi(string plaintextContent, string scope)
    {
        var raw = Utf8NoBom.GetBytes(plaintextContent);
        var entropy = Utf8NoBom.GetBytes($"dotvault-envx-v1|{DpapiAlgorithm}|{scope}");
        try
        {
            var cipher = ProtectedData.Protect(raw, entropy, DataProtectionScope.LocalMachine);
            var envelope = new EnvxEnvelopeDto(FormatVersion, DpapiAlgorithm, scope, null, WirePayloadCipher.EncodeBase64Url(cipher), null);
            return JsonSerializer.Serialize(envelope, EnvelopeJsonOptions);
        }
        catch (CryptographicException ex)
        {
            return CliError.Io("ConfEncryptionFailed", $"Failed to encrypt configuration with Windows DPAPI: {ex.Message}");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(raw);
        }
    }

    private static Result<string> EncryptWithMasterKey(
        string plaintextContent,
        string scope,
        string? masterKeyFileOption,
        Func<string, string?> getEnv)
    {
        var masterKeyResult = ResolveMasterKeyBytes(masterKeyFileOption, getEnv);
        if (masterKeyResult.IsFailure)
            return masterKeyResult.Error;

        return EncryptBytesWithMasterKey(masterKeyResult.Value, plaintextContent, scope);
    }

    private static Result<string> EncryptBytesWithMasterKey(byte[] masterKey, string plaintextContent, string scope)
    {
        var plaintext = Utf8NoBom.GetBytes(plaintextContent);
        var encKey = HMACSHA256.HashData(masterKey, EncInfoBytes);
        var macKey = HMACSHA256.HashData(masterKey, MacInfoBytes);
        try
        {
            var iv = RandomNumberGenerator.GetBytes(AesIvSizeBytes);
            var ciphertext = EncryptAesCbc(encKey, iv, plaintext);
            var tag = ComputeTag(macKey, scope, iv, ciphertext);
            var envelope = new EnvxEnvelopeDto(
                FormatVersion, MasterKeyAlgorithm, scope,
                WirePayloadCipher.EncodeBase64Url(iv),
                WirePayloadCipher.EncodeBase64Url(ciphertext),
                WirePayloadCipher.EncodeBase64Url(tag));
            return JsonSerializer.Serialize(envelope, EnvelopeJsonOptions);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(masterKey);
            CryptographicOperations.ZeroMemory(plaintext);
            CryptographicOperations.ZeroMemory(encKey);
            CryptographicOperations.ZeroMemory(macKey);
        }
    }

    private static Result<byte[]> ResolveMasterKeyBytes(string? masterKeyFileOption, Func<string, string?> getEnv)
    {
        var explicitFile = TrimOrNull(masterKeyFileOption);
        var envFile = TrimOrNull(getEnv(MasterKeyFileEnvVar));
        var envInline = TrimOrNull(getEnv(MasterKeyEnvVar));
        var filePath = explicitFile ?? envFile;

        if (filePath is not null && envInline is not null && explicitFile is null)
            return CliError.Configuration("InvalidConfMasterKey",
                $"Configure only one master key source: either {MasterKeyEnvVar} or {MasterKeyFileEnvVar}, not both.");

        if (filePath is not null)
            return ReadMasterKeyFile(filePath);

        return envInline is not null
            ? DecodeMasterKey(envInline)
            : CliError.Configuration("MissingConfMasterKey",
                $"Master key is required for '--kms masterkey'. Pass '--master-key-file <path>', or set {MasterKeyFileEnvVar} or {MasterKeyEnvVar}.");
    }

    private static Result<byte[]> ReadMasterKeyFile(string filePath)
    {
        var fullPath = Path.GetFullPath(filePath);
        if (!File.Exists(fullPath))
            return CliError.Io("MissingConfMasterKey", $"Master key file was not found: '{fullPath}'.");

        try
        {
            var content = File.ReadAllText(fullPath, Encoding.UTF8).Trim();
            return content.Length == 0
                ? CliError.Configuration("InvalidConfMasterKey", $"Master key file '{fullPath}' is empty.")
                : DecodeMasterKey(content);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return CliError.Io("InvalidConfMasterKey", $"Failed to read master key file '{fullPath}': {ex.Message}");
        }
    }

    private static Result<byte[]> DecodeMasterKey(string base64Key)
    {
        try
        {
            var decoded = Convert.FromBase64String(base64Key);
            if (decoded.Length == MasterKeySizeBytes)
                return decoded;

            CryptographicOperations.ZeroMemory(decoded);
            return CliError.Validation("InvalidConfMasterKey", "Master key must be a valid base64-encoded 256-bit (32-byte) key.");
        }
        catch (FormatException)
        {
            return CliError.Validation("InvalidConfMasterKey", "Master key must be a valid base64-encoded 256-bit (32-byte) key.");
        }
    }

    private static byte[] EncryptAesCbc(byte[] encKey, byte[] iv, ReadOnlySpan<byte> plaintext)
    {
        using var aes = Aes.Create();
        aes.Key = encKey;
        return aes.EncryptCbc(plaintext, iv, PaddingMode.PKCS7);
    }

    private static byte[] ComputeTag(byte[] macKey, string scope, ReadOnlySpan<byte> iv, ReadOnlySpan<byte> ciphertext)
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
        return HMACSHA256.HashData(macKey, buffer);
    }

    private static void WriteLengthPrefixed(byte[] destination, ref int offset, ReadOnlySpan<byte> segment)
    {
        BinaryPrimitives.WriteInt32BigEndian(destination.AsSpan(offset, 4), segment.Length);
        offset += 4;
        segment.CopyTo(destination.AsSpan(offset));
        offset += segment.Length;
    }

    private static string? TrimOrNull(string? value)
    {
        var trimmed = value?.Trim();
        return string.IsNullOrEmpty(trimmed) ? null : trimmed;
    }

    private sealed record EnvxEnvelopeDto(
        [property: JsonPropertyName("v")] int Version,
        [property: JsonPropertyName("alg")] string Algorithm,
        [property: JsonPropertyName("scope")] string Scope,
        [property: JsonPropertyName("iv")] string? Iv,
        [property: JsonPropertyName("ct")] string Ciphertext,
        [property: JsonPropertyName("tag")] string? Tag);
}
