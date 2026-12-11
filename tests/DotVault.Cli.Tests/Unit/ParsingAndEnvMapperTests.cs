using System.Security.Cryptography;
using DotVault.Cli.Crypto;
using DotVault.Cli.Parsing;
using DotVault.Client;
using Xunit;

namespace DotVault.Cli.Tests.Unit;

public sealed class ParsingAndEnvMapperTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), $"dotvault-cli-parse-{Guid.NewGuid():N}");

    public ParsingAndEnvMapperTests() => Directory.CreateDirectory(_tempDir);

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, recursive: true);
    }

    [Fact]
    public void SecretsFileParser_ParsesJsonFormat_AndDetectsMetadataMismatch()
    {
        var jsonPath = Path.Combine(_tempDir, "secrets.json");
        File.WriteAllText(jsonPath, """
            {
              "context": "Acme.OrdersApi",
              "secrets": {
                "/": {
                  "API_URL": "https://api.internal"
                },
                "/ConnectionStrings": {
                  "OrdersDatabase": "Server=sql01;Database=ops;"
                }
              }
            }
            """);

        var parsed = SecretsFileParser.Parse(jsonPath, explicitContext: null, explicitEnvironment: "Production", format: "auto", envFilePathPrefix: null);
        Assert.True(parsed.IsSuccess);
        Assert.Equal("Acme.OrdersApi", parsed.Value.Context);
        Assert.Equal("Production", parsed.Value.Environment);
        Assert.Equal(2, parsed.Value.TotalEntries);
        Assert.Equal("https://api.internal", parsed.Value.SecretsByPath["/"]["API_URL"]);
        Assert.Equal("Server=sql01;Database=ops;", parsed.Value.SecretsByPath["/ConnectionStrings"]["OrdersDatabase"]);

        var mismatch = SecretsFileParser.Parse(jsonPath, explicitContext: "Other.Context", explicitEnvironment: "Production", format: "auto", envFilePathPrefix: null);
        Assert.True(mismatch.IsFailure);
        Assert.Equal("MetadataMismatch", mismatch.Error.Code);
    }

    [Fact]
    public void SecretsFileParser_ParsesDotEnvFileWithCustomPath()
    {
        var envPath = Path.Combine(_tempDir, "prod.env");
        File.WriteAllText(envPath, """
            # Database settings
            OrdersDatabase="Server=prod;Database=ops;"
            export ReadOnlyReplica='Server=ro;Database=ops;'
            """);

        var parsed = SecretsFileParser.Parse(envPath, explicitContext: "Acme.OrdersApi", explicitEnvironment: "Production", format: "auto", envFilePathPrefix: "ConnectionStrings");
        Assert.True(parsed.IsSuccess);
        Assert.Equal(2, parsed.Value.TotalEntries);
        Assert.Equal("Server=prod;Database=ops;", parsed.Value.SecretsByPath["/ConnectionStrings"]["OrdersDatabase"]);
        Assert.Equal("Server=ro;Database=ops;", parsed.Value.SecretsByPath["/ConnectionStrings"]["ReadOnlyReplica"]);
    }

    [Fact]
    public void EnvVariableMapper_ValidatesSource_BuildsConfVar_AndWarnsOnProdLocalSecrets()
    {
        var entries = new Dictionary<string, string>
        {
            ["ENDPOINT_URL"] = "https://vault.prod.internal/DotVault",
            ["OAUTH_TOKEN_URL"] = "https://idp.prod/token",
            ["OAUTH_CLIENT_ID"] = "orders-api",
            ["OAUTH_CLIENT_SECRET"] = "client-secret-xyz",
            ["LOCAL_SECRETS"] = "./secrets.json"
        };

        var validated = EnvVariableMapper.ValidateSource("Acme.OrdersApi", "Production", entries, allowUnknown: false);
        Assert.True(validated.IsSuccess);
        Assert.Equal("DV_ACME_ORDERSAPI_PRODUCTION_CONF", validated.Value.ConfVariableName);
        Assert.Single(validated.Value.Warnings);
        Assert.Contains("LOCAL_SECRETS", validated.Value.Warnings[0], StringComparison.Ordinal);

        var psScript = EnvVariableMapper.RenderExportScript("powershell", validated.Value.ConfVariableName, @"C:\DotVault\orders.envx", "Machine");
        Assert.True(psScript.IsSuccess);
        Assert.Equal(
            @"[System.Environment]::SetEnvironmentVariable('DV_ACME_ORDERSAPI_PRODUCTION_CONF', 'C:\DotVault\orders.envx', 'Machine')",
            psScript.Value);

        var shScript = EnvVariableMapper.RenderExportScript("sh", validated.Value.ConfVariableName, "/etc/dotvault/orders.envx", "User");
        Assert.True(shScript.IsSuccess);
        Assert.Equal("export DV_ACME_ORDERSAPI_PRODUCTION_CONF='/etc/dotvault/orders.envx'", shScript.Value);
    }

    [Fact]
    public void EnvVariableMapper_RejectsUnknownAndPrefixedKeysByDefault()
    {
        var unknown = EnvVariableMapper.ValidateSource("Acme.OrdersApi", "Staging", new Dictionary<string, string>
        {
            ["OAUTH_CLINET_ID"] = "typo"
        }, allowUnknown: false);
        Assert.True(unknown.IsFailure);
        Assert.Equal("UnknownEnvKey", unknown.Error.Code);

        var prefixed = EnvVariableMapper.ValidateSource("Acme.OrdersApi", "Staging", new Dictionary<string, string>
        {
            ["DV_ACME_ORDERSAPI_STAGING_ENDPOINT_URL"] = "https://vault.local"
        }, allowUnknown: false);
        Assert.True(prefixed.IsFailure);
        Assert.Equal("PrefixedKeyNotAllowed", prefixed.Error.Code);

        var allowed = EnvVariableMapper.ValidateSource("Acme.OrdersApi", "Staging", new Dictionary<string, string>
        {
            ["CUSTOM_KEY"] = "val"
        }, allowUnknown: true);
        Assert.True(allowed.IsSuccess);
    }

    [Fact]
    public void EnvVariableMapper_BuildPrepTemplate_IncludesLocalSecretsOnlyInLocalOrDev()
    {
        var devTemplate = EnvVariableMapper.BuildPrepTemplate("Acme.OrdersApi", "Development", "https://dev.vault", "https://dev.idp/token");
        Assert.Contains("ENDPOINT_URL=https://dev.vault", devTemplate, StringComparison.Ordinal);
        Assert.Contains("OAUTH_TOKEN_URL=https://dev.idp/token", devTemplate, StringComparison.Ordinal);
        Assert.Contains("# LOCAL_SECRETS=./secrets.json", devTemplate, StringComparison.Ordinal);

        var prodTemplate = EnvVariableMapper.BuildPrepTemplate("Acme.OrdersApi", "Production", null, null);
        Assert.DoesNotContain("LOCAL_SECRETS", prodTemplate, StringComparison.Ordinal);
        Assert.Contains("DV_ACME_ORDERSAPI_PRODUCTION_CONF", prodTemplate, StringComparison.Ordinal);
    }

    [Fact]
    public void EnvFileProtector_MasterKeyRoundTrip_InteroperatesWithDotVaultClient()
    {
        var keyBase64 = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        var keyFile = Path.Combine(_tempDir, "master.key");
        File.WriteAllText(keyFile, keyBase64);

        const string plaintext = """
            ENDPOINT_URL=https://vault.prod.example/DotVault
            OAUTH_TOKEN_URL=https://idp.prod.example/token
            OAUTH_CLIENT_ID=orders-api
            OAUTH_CLIENT_SECRET=top-secret-client-value
            OAUTH_SCOPES=dotvault.read
            """;

        var encrypted = EnvFileProtector.EncryptToEnvelopeJson(
            plaintext, "Acme.OrdersApi", "Production", EnvFileProtector.MasterKeyKms, keyFile);
        Assert.True(encrypted.IsSuccess);
        Assert.DoesNotContain("top-secret-client-value", encrypted.Value, StringComparison.Ordinal);

        var destDir = Path.Combine(_tempDir, "out");
        var written = EnvFileProtector.WriteEncryptedFile(destDir, Path.Combine(_tempDir, "orders-prod.env"), encrypted.Value);
        Assert.True(written.IsSuccess);
        Assert.EndsWith("orders-prod.envx", written.Value, StringComparison.OrdinalIgnoreCase);

        var clientEnv = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["DV_ACME_ORDERSAPI_PRODUCTION_CONF"] = written.Value,
            ["DV_ACME_ORDERSAPI_PRODUCTION_MASTER_KEY_FILE"] = keyFile
        };
        var settings = new DotVaultClientSettingsBuilder()
            .FromEnvironment("Acme.OrdersApi", "Production")
            .WithEnvironmentReader(k => clientEnv.GetValueOrDefault(k))
            .Build();

        Assert.Equal("https://vault.prod.example/DotVault", settings.HostUri!.AbsoluteUri);
        Assert.Equal("https://idp.prod.example/token", settings.OAuthOptions!.TokenUrl);
        Assert.Equal("orders-api", settings.OAuthOptions.ClientId);
        Assert.Equal("top-secret-client-value", settings.OAuthOptions.ClientSecret);
        Assert.Equal("dotvault.read", settings.OAuthOptions.Scope);
    }

    [Fact]
    public void EnvFileProtector_DpapiRoundTrip_InteroperatesWithDotVaultClientOnWindows()
    {
        if (!OperatingSystem.IsWindows())
            return;

        const string plaintext = """
            ENDPOINT_URL=https://vault.stage.example
            OAUTH_TOKEN_URL=https://idp.stage.example/token
            OAUTH_CLIENT_ID=orders-stage
            OAUTH_CLIENT_SECRET=dpapi-secret-value
            """;

        var encrypted = EnvFileProtector.EncryptToEnvelopeJson(
            plaintext, "Acme.OrdersApi", "Staging", EnvFileProtector.DpapiKms);
        Assert.True(encrypted.IsSuccess);
        Assert.DoesNotContain("dpapi-secret-value", encrypted.Value, StringComparison.Ordinal);

        var destDir = Path.Combine(_tempDir, "dpapi-out");
        var written = EnvFileProtector.WriteEncryptedFile(destDir, Path.Combine(_tempDir, ".env"), encrypted.Value);
        Assert.True(written.IsSuccess);
        Assert.EndsWith(".env.envx", written.Value, StringComparison.OrdinalIgnoreCase);

        var clientEnv = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["DV_ACME_ORDERSAPI_STAGING_CONF"] = written.Value
        };
        var settings = new DotVaultClientSettingsBuilder()
            .FromEnvironment("Acme.OrdersApi", "Staging")
            .WithEnvironmentReader(k => clientEnv.GetValueOrDefault(k))
            .Build();

        Assert.Equal("https://vault.stage.example/", settings.HostUri!.AbsoluteUri);
        Assert.Equal("orders-stage", settings.OAuthOptions!.ClientId);
        Assert.Equal("dpapi-secret-value", settings.OAuthOptions.ClientSecret);
    }

    [Fact]
    public void EnvFileProtector_RejectsBothEnvAndFileMasterKeyAndInvalidKeyLength()
    {
        var keyBase64 = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        var bothVars = new Dictionary<string, string?>
        {
            [EnvFileProtector.MasterKeyEnvVar] = keyBase64,
            [EnvFileProtector.MasterKeyFileEnvVar] = Path.Combine(_tempDir, "k.key")
        };

        var conflict = EnvFileProtector.ValidateMasterKeySource(null, k => bothVars.GetValueOrDefault(k));
        Assert.True(conflict.IsFailure);
        Assert.Equal("InvalidConfMasterKey", conflict.Error.Code);

        var shortKey = new Dictionary<string, string?>
        {
            [EnvFileProtector.MasterKeyEnvVar] = Convert.ToBase64String(new byte[16])
        };
        var invalidLen = EnvFileProtector.ValidateMasterKeySource(null, k => shortKey.GetValueOrDefault(k));
        Assert.True(invalidLen.IsFailure);
        Assert.Equal("InvalidConfMasterKey", invalidLen.Error.Code);
    }

    [Fact]
    public void EnvFileProtector_GenerateMasterKeyFile_CreatesValid256BitKeyAndRespectsForce()
    {
        var keyFile = Path.Combine(_tempDir, "keys", "client-master.key");
        var created = EnvFileProtector.GenerateMasterKeyFile(keyFile, force: false);
        Assert.True(created.IsSuccess);
        Assert.True(File.Exists(keyFile));

        var firstKey = File.ReadAllText(keyFile).Trim();
        Assert.Equal(32, Convert.FromBase64String(firstKey).Length);

        var conflict = EnvFileProtector.GenerateMasterKeyFile(keyFile, force: false);
        Assert.True(conflict.IsFailure);
        Assert.Equal("FileAlreadyExists", conflict.Error.Code);

        var overwritten = EnvFileProtector.GenerateMasterKeyFile(keyFile, force: true);
        Assert.True(overwritten.IsSuccess);
        var secondKey = File.ReadAllText(keyFile).Trim();
        Assert.Equal(32, Convert.FromBase64String(secondKey).Length);
        Assert.NotEqual(firstKey, secondKey);
    }
}
