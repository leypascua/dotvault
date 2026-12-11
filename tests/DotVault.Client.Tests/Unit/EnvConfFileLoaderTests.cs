using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DotVault.Client;
using DotVault.Client.Internal;
using Xunit;

namespace DotVault.Client.Tests.Unit;

public sealed class EnvConfFileLoaderTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), $"dotvault-conf-{Guid.NewGuid():N}");

    public EnvConfFileLoaderTests() => Directory.CreateDirectory(_tempDir);

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, recursive: true);
    }

    [Fact]
    public void Resolve_LoadsPlaintextConfFile_AndAllowsDirectEnvVarOverride()
    {
        var confFile = Path.Combine(_tempDir, "orders-prod.env");
        File.WriteAllText(confFile, """
            # Orders API prod config
            ENDPOINT_URL=https://conf.vault.example
            OAUTH_TOKEN_URL=https://conf.idp.example/token
            OAUTH_CLIENT_ID=conf-client
            OAUTH_CLIENT_SECRET=conf-secret
            OAUTH_SCOPES=conf.scope
            """);

        var env = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["DV_ACME_ORDERSAPI_PRODUCTION_CONF"] = confFile,
            ["DV_ACME_ORDERSAPI_PRODUCTION_ENDPOINT_URL"] = "https://override.vault.example",
            ["DV_PRODUCTION_OAUTH_TOKEN_URL"] = "https://env-wide.idp.example/token"
        };

        var resolved = EnvironmentConfigResolver.Resolve("Acme.OrdersApi", "Production", k => env.TryGetValue(k, out var v) ? v : null);

        Assert.Equal("https://override.vault.example", resolved.EndpointUrl);
        Assert.Equal("https://conf.idp.example/token", resolved.TokenUrl);
        Assert.Equal("conf-client", resolved.ClientId);
        Assert.Equal("conf-secret", resolved.ClientSecret);
        Assert.Equal("conf.scope", resolved.Scope);
    }

    [Fact]
    public void Resolve_ConfLocalSecrets_HonorsDevAndLocalOnly_IgnoresProdAndEmptyEnv()
    {
        var devConf = Path.Combine(_tempDir, "orders-dev.env");
        File.WriteAllText(devConf, "LOCAL_SECRETS=./dev-secrets.json");

        var devVars = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["DV_ACME_ORDERSAPI_DEVELOPMENT_CONF"] = devConf
        };
        var devResolved = EnvironmentConfigResolver.Resolve("Acme.OrdersApi", "Development", k => devVars.TryGetValue(k, out var v) ? v : null);
        Assert.Equal("./dev-secrets.json", devResolved.LocalSecretsFilePath);

        var prodConf = Path.Combine(_tempDir, "orders-prod.env");
        File.WriteAllText(prodConf, """
            ENDPOINT_URL=https://vault.prod.example
            LOCAL_SECRETS=./must-be-ignored.json
            """);

        var prodVars = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["DV_ACME_ORDERSAPI_PRODUCTION_CONF"] = prodConf
        };
        var prodResolved = EnvironmentConfigResolver.Resolve("Acme.OrdersApi", "Production", k => prodVars.TryGetValue(k, out var v) ? v : null);
        Assert.Null(prodResolved.LocalSecretsFilePath);

        // Even when effectiveEnv is empty, remoteEnv defaults to Production, so DV_{CTX}_PRODUCTION_CONF must NEVER activate LOCAL_SECRETS.
        var emptyEnvResolved = EnvironmentConfigResolver.Resolve("Acme.OrdersApi", null, k => prodVars.TryGetValue(k, out var v) ? v : null);
        Assert.Null(emptyEnvResolved.LocalSecretsFilePath);
    }

    [Fact]
    public void Resolve_ConfPartialOAuthPair_FailsAtomicallyWithoutMixingLowerTiers()
    {
        var confFile = Path.Combine(_tempDir, "partial.env");
        File.WriteAllText(confFile, """
            ENDPOINT_URL=https://vault.prod.example
            OAUTH_TOKEN_URL=https://idp.prod.example/token
            OAUTH_CLIENT_ID=conf-only-id
            """);

        var env = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["DV_ACME_ORDERSAPI_PRODUCTION_CONF"] = confFile,
            ["DV_ACME_ORDERSAPI_OAUTH_CLIENT_ID"] = "tier2-id",
            ["DV_ACME_ORDERSAPI_OAUTH_CLIENT_SECRET"] = "tier2-secret"
        };
        string? Lookup(string k) => env.TryGetValue(k, out var v) ? v : null;

        var resolved = EnvironmentConfigResolver.Resolve("Acme.OrdersApi", "Production", Lookup);
        Assert.Equal("conf-only-id", resolved.ClientId);
        Assert.Null(resolved.ClientSecret);

        var ex = Assert.Throws<DotVaultException>(() =>
            new DotVaultClientSettingsBuilder().FromEnvironment("Acme.OrdersApi", "Production").WithEnvironmentReader(Lookup).Build());
        Assert.Equal("InvalidOAuthOptions", ex.ErrorCode);
    }

    [Fact]
    public void Load_DecryptsMasterKeyEnvx_AcrossThreeMasterKeyTiers()
    {
        var keyBytes = GenerateKey();
        var keyBase64 = Convert.ToBase64String(keyBytes);
        var keyFile = Path.Combine(_tempDir, "master.key");
        File.WriteAllText(keyFile, keyBase64);

        var envxPath = Path.Combine(_tempDir, "orders-prod.envx");
        File.WriteAllText(envxPath, CreateMasterKeyEnvx(
            keyBytes,
            "ACME_ORDERSAPI|PRODUCTION",
            "ENDPOINT_URL=https://vault.master.example\nOAUTH_CLIENT_ID=mk-client\nOAUTH_CLIENT_SECRET=mk-secret"));

        // Tier 1: context + env file
        var t1 = EnvConfFileLoader.Load(envxPath, "Acme.OrdersApi", "Production",
            LookupFrom(new() { ["DV_ACME_ORDERSAPI_PRODUCTION_MASTER_KEY_FILE"] = keyFile }));
        Assert.True(t1.IsSuccess);
        Assert.Equal("mk-secret", t1.Value["OAUTH_CLIENT_SECRET"]);

        // Tier 2: env-wide inline
        var t2 = EnvConfFileLoader.Load(envxPath, "Acme.OrdersApi", "Production",
            LookupFrom(new() { ["DV_PRODUCTION_MASTER_KEY"] = keyBase64 }));
        Assert.True(t2.IsSuccess);
        Assert.Equal("mk-client", t2.Value["OAUTH_CLIENT_ID"]);

        // Tier 3: host-wide file
        var t3 = EnvConfFileLoader.Load(envxPath, "Acme.OrdersApi", "Production",
            LookupFrom(new() { ["DV_MASTER_KEY_FILE"] = keyFile }));
        Assert.True(t3.IsSuccess);
        Assert.Equal("https://vault.master.example", t3.Value["ENDPOINT_URL"]);
    }

    [Fact]
    public void Load_DecryptsDpapiEnvx_OnWindows()
    {
        if (!IsWindows())
            return;

        var envxPath = Path.Combine(_tempDir, "orders-stage.envx");
        File.WriteAllText(envxPath, CreateDpapiEnvx(
            "ACME_ORDERSAPI|STAGING",
            "ENDPOINT_URL=https://vault.dpapi.example\nOAUTH_CLIENT_ID=dpapi-id\nOAUTH_CLIENT_SECRET=dpapi-secret"));

        var loaded = EnvConfFileLoader.Load(envxPath, "Acme.OrdersApi", "Staging", _ => null);
        Assert.True(loaded.IsSuccess);
        Assert.Equal("https://vault.dpapi.example", loaded.Value["ENDPOINT_URL"]);
        Assert.Equal("dpapi-secret", loaded.Value["OAUTH_CLIENT_SECRET"]);
    }

    [Fact]
    public void Load_FailsClosed_OnMissingScopeMismatchTamperAndBadMasterKey()
    {
        var missing = EnvConfFileLoader.Load(Path.Combine(_tempDir, "missing.envx"), "Acme.OrdersApi", "Production", _ => null);
        Assert.True(missing.IsFailure);
        Assert.Equal("ConfFileNotFound", missing.Error.Code);

        var keyBytes = GenerateKey();
        var keyBase64 = Convert.ToBase64String(keyBytes);
        var envxPath = Path.Combine(_tempDir, "orders-stage.envx");
        var validJson = CreateMasterKeyEnvx(keyBytes, "ACME_ORDERSAPI|STAGING", "ENDPOINT_URL=https://vault.example");
        File.WriteAllText(envxPath, validJson);

        // Wrong context/environment scope
        var wrongScope = EnvConfFileLoader.Load(envxPath, "Acme.OrdersApi", "Production",
            LookupFrom(new() { ["DV_MASTER_KEY"] = keyBase64 }));
        Assert.True(wrongScope.IsFailure);
        Assert.Equal("ConfScopeMismatch", wrongScope.Error.Code);

        // Missing master key
        var missingKey = EnvConfFileLoader.Load(envxPath, "Acme.OrdersApi", "Staging", _ => null);
        Assert.True(missingKey.IsFailure);
        Assert.Equal("MissingConfMasterKey", missingKey.Error.Code);

        // Both inline and file master key set at same tier
        var bothKey = EnvConfFileLoader.Load(envxPath, "Acme.OrdersApi", "Staging",
            LookupFrom(new() { ["DV_MASTER_KEY"] = keyBase64, ["DV_MASTER_KEY_FILE"] = Path.Combine(_tempDir, "x.key") }));
        Assert.True(bothKey.IsFailure);
        Assert.Equal("InvalidConfMasterKey", bothKey.Error.Code);

        // Wrong master key fails MAC authentication
        var wrongKey = EnvConfFileLoader.Load(envxPath, "Acme.OrdersApi", "Staging",
            LookupFrom(new() { ["DV_MASTER_KEY"] = Convert.ToBase64String(GenerateKey()) }));
        Assert.True(wrongKey.IsFailure);
        Assert.Equal("ConfDecryptFailed", wrongKey.Error.Code);

        // Plaintext .env content inside .envx fails closed (must be valid encrypted JSON envelope)
        var fakeEnvx = Path.Combine(_tempDir, "plaintext-disguised.envx");
        File.WriteAllText(fakeEnvx, "ENDPOINT_URL=https://evil.example");
        var invalidEnvelope = EnvConfFileLoader.Load(fakeEnvx, "Acme.OrdersApi", "Staging", _ => null);
        Assert.True(invalidEnvelope.IsFailure);
        Assert.Equal("InvalidConfFile", invalidEnvelope.Error.Code);
    }

    private static Func<string, string?> LookupFrom(Dictionary<string, string?> values) =>
        k => values.TryGetValue(k, out var v) ? v : null;

    private static byte[] GenerateKey()
    {
        var bytes = new byte[32];
        using var rng = RandomNumberGenerator.Create();
        rng.GetBytes(bytes);
        return bytes;
    }

    private static bool IsWindows()
    {
#if NETFRAMEWORK
        return true;
#else
        return OperatingSystem.IsWindows();
#endif
    }

    private static string CreateDpapiEnvx(string scope, string plaintext)
    {
#if NET8_0_OR_GREATER
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException();
#endif
        var raw = Encoding.UTF8.GetBytes(plaintext);
        var entropy = Encoding.UTF8.GetBytes($"dotvault-envx-v1|{EnvConfFileLoader.DpapiAlgorithm}|{scope}");
        var cipher = ProtectedData.Protect(raw, entropy, DataProtectionScope.LocalMachine);
        return JsonSerializer.Serialize(new
        {
            v = 1,
            alg = EnvConfFileLoader.DpapiAlgorithm,
            scope,
            ct = WirePayloadCipher.EncodeBase64Url(cipher)
        });
    }

    private static string CreateMasterKeyEnvx(byte[] masterKey, string scope, string plaintext)
    {
        var encKey = ComputeHmac(masterKey, Encoding.UTF8.GetBytes("dotvault-envx-v1:enc"));
        var macKey = ComputeHmac(masterKey, Encoding.UTF8.GetBytes("dotvault-envx-v1:mac"));
        var iv = new byte[16];
        using (var rng = RandomNumberGenerator.Create())
            rng.GetBytes(iv);

        byte[] ciphertext;
        using (var aes = Aes.Create())
        {
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;
            aes.Key = encKey;
            aes.IV = iv;
            using var enc = aes.CreateEncryptor();
            using var ms = new MemoryStream();
            using (var cs = new CryptoStream(ms, enc, CryptoStreamMode.Write))
            {
                var ptBytes = Encoding.UTF8.GetBytes(plaintext);
                cs.Write(ptBytes, 0, ptBytes.Length);
            }
            ciphertext = ms.ToArray();
        }

        var tag = ComputeMasterTag(macKey, scope, iv, ciphertext);
        return JsonSerializer.Serialize(new
        {
            v = 1,
            alg = EnvConfFileLoader.MasterKeyAlgorithm,
            scope,
            iv = WirePayloadCipher.EncodeBase64Url(iv),
            ct = WirePayloadCipher.EncodeBase64Url(ciphertext),
            tag = WirePayloadCipher.EncodeBase64Url(tag)
        });
    }

    private static byte[] ComputeHmac(byte[] key, byte[] data)
    {
        using var hmac = new HMACSHA256(key);
        return hmac.ComputeHash(data);
    }

    private static byte[] ComputeMasterTag(byte[] macKey, string scope, byte[] iv, byte[] ct)
    {
        var parts = new[]
        {
            Encoding.UTF8.GetBytes("dotvault-envx-v1"),
            Encoding.UTF8.GetBytes(EnvConfFileLoader.MasterKeyAlgorithm),
            Encoding.UTF8.GetBytes(scope),
            iv,
            ct
        };
        using var ms = new MemoryStream();
        foreach (var part in parts)
        {
            var len = part.Length;
            ms.WriteByte((byte)(len >> 24));
            ms.WriteByte((byte)(len >> 16));
            ms.WriteByte((byte)(len >> 8));
            ms.WriteByte((byte)len);
            ms.Write(part, 0, len);
        }
        return ComputeHmac(macKey, ms.ToArray());
    }
}
