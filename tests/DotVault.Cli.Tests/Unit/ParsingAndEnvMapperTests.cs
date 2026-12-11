using DotVault.Cli.Parsing;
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
              "context": "GreeNova.OpsBackend",
              "secrets": {
                "/": {
                  "API_URL": "https://api.internal"
                },
                "/ConnectionStrings": {
                  "OpsBackendDatabase": "Server=sql01;Database=ops;"
                }
              }
            }
            """);

        var parsed = SecretsFileParser.Parse(jsonPath, explicitContext: null, explicitEnvironment: "Production", format: "auto", envFilePathPrefix: null);
        Assert.True(parsed.IsSuccess);
        Assert.Equal("GreeNova.OpsBackend", parsed.Value.Context);
        Assert.Equal("Production", parsed.Value.Environment);
        Assert.Equal(2, parsed.Value.TotalEntries);
        Assert.Equal("https://api.internal", parsed.Value.SecretsByPath["/"]["API_URL"]);
        Assert.Equal("Server=sql01;Database=ops;", parsed.Value.SecretsByPath["/ConnectionStrings"]["OpsBackendDatabase"]);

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
            OpsBackendDatabase="Server=prod;Database=ops;"
            export ReadOnlyReplica='Server=ro;Database=ops;'
            """);

        var parsed = SecretsFileParser.Parse(envPath, explicitContext: "GreeNova.OpsBackend", explicitEnvironment: "Production", format: "auto", envFilePathPrefix: "ConnectionStrings");
        Assert.True(parsed.IsSuccess);
        Assert.Equal(2, parsed.Value.TotalEntries);
        Assert.Equal("Server=prod;Database=ops;", parsed.Value.SecretsByPath["/ConnectionStrings"]["OpsBackendDatabase"]);
        Assert.Equal("Server=ro;Database=ops;", parsed.Value.SecretsByPath["/ConnectionStrings"]["ReadOnlyReplica"]);
    }

    [Fact]
    public void EnvVariableMapper_MapsContextAndEnvironmentVariables_AndWarnsOnProdLocalSecrets()
    {
        var entries = new Dictionary<string, string>
        {
            ["ENDPOINT_URL"] = "https://vault.prod.internal/DotVault",
            ["OAUTH_CLIENT_ID"] = "ops-backend",
            ["OAUTH_CLIENT_SECRET"] = "client-secret-xyz",
            ["LOCAL_SECRETS"] = "./secrets.json",
            ["DV_PRODUCTION_OAUTH_TOKEN_URL"] = "https://idp.prod/token"
        };

        var mapped = EnvVariableMapper.Map("GreeNova.OpsBackend", "Production", entries, allowUnknown: false);
        Assert.True(mapped.IsSuccess);
        Assert.Single(mapped.Value.Warnings);
        Assert.Contains("LOCAL_SECRETS", mapped.Value.Warnings[0], StringComparison.Ordinal);

        var dict = mapped.Value.Variables.ToDictionary(v => v.TargetName, v => v);
        Assert.Equal("https://vault.prod.internal/DotVault", dict["DV_GREENOVA_OPSBACKEND_PRODUCTION_ENDPOINT_URL"].Value);
        Assert.Equal("ops-backend", dict["DV_GREENOVA_OPSBACKEND_PRODUCTION_OAUTH_CLIENT_ID"].Value);
        Assert.True(dict["DV_GREENOVA_OPSBACKEND_PRODUCTION_OAUTH_CLIENT_SECRET"].IsSensitive);
        Assert.Equal("https://idp.prod/token", dict["DV_PRODUCTION_OAUTH_TOKEN_URL"].Value);

        var psScript = EnvVariableMapper.RenderExportScript("powershell", mapped.Value.Variables, "Machine");
        Assert.True(psScript.IsSuccess);
        Assert.Contains("DV_GREENOVA_OPSBACKEND_PRODUCTION_ENDPOINT_URL", psScript.Value, StringComparison.Ordinal);
        Assert.Contains("'Machine'", psScript.Value, StringComparison.Ordinal);
    }

    [Fact]
    public void EnvVariableMapper_RejectsUnknownUnprefixedKeysByDefault_AndAllowsEnvironmentDefaults()
    {
        var unknown = EnvVariableMapper.Map("GreeNova.OpsBackend", "Staging", new Dictionary<string, string>
        {
            ["OAUTH_CLINET_ID"] = "typo"
        }, allowUnknown: false);
        Assert.True(unknown.IsFailure);
        Assert.Equal("UnknownEnvKey", unknown.Error.Code);

        var envDefaults = EnvVariableMapper.Map(null, "Staging", new Dictionary<string, string>
        {
            ["ENDPOINT_URL"] = "https://staging.vault.local",
            ["OAUTH_TOKEN_URL"] = "https://staging.idp.local/token",
            ["OAUTH_SCOPES"] = "dotvault.read"
        }, allowUnknown: false);
        Assert.True(envDefaults.IsSuccess);
        Assert.Contains(envDefaults.Value.Variables, v => v.TargetName == "DV_STAGING_ENDPOINT_URL");
        Assert.Contains(envDefaults.Value.Variables, v => v.TargetName == "DV_STAGING_OAUTH_TOKEN_URL");
        Assert.Contains(envDefaults.Value.Variables, v => v.TargetName == "DV_STAGING_OAUTH_SCOPES");
    }

    [Fact]
    public void EnvVariableMapper_SupportsContextOnlyScope_AndRejectsEnvOnlyKeys()
    {
        var valid = EnvVariableMapper.Map("GreeNova.OpsBackend", null, new Dictionary<string, string>
        {
            ["OAUTH_CLIENT_ID"] = "ops-backend",
            ["OAUTH_CLIENT_SECRET"] = "ops-secret",
            ["LOCAL_SECRETS"] = "./secrets.json"
        }, allowUnknown: false);

        Assert.True(valid.IsSuccess);
        Assert.Empty(valid.Value.Warnings);
        Assert.Contains(valid.Value.Variables, v => v.TargetName == "DV_GREENOVA_OPSBACKEND_OAUTH_CLIENT_ID");
        Assert.Contains(valid.Value.Variables, v => v.TargetName == "DV_GREENOVA_OPSBACKEND_OAUTH_CLIENT_SECRET" && v.IsSensitive);
        Assert.Contains(valid.Value.Variables, v => v.TargetName == "DV_GREENOVA_OPSBACKEND_LOCAL_SECRETS");

        var invalid = EnvVariableMapper.Map("GreeNova.OpsBackend", null, new Dictionary<string, string>
        {
            ["ENDPOINT_URL"] = "https://vault.local"
        }, allowUnknown: false);
        Assert.True(invalid.IsFailure);
        Assert.Equal("UnknownEnvKey", invalid.Error.Code);
    }

    [Fact]
    public void EnvVariableMapper_AllowsEnvWideCredentialsWithWarning_AndRequiresScope()
    {
        var shared = EnvVariableMapper.Map(null, "Production", new Dictionary<string, string>
        {
            ["OAUTH_CLIENT_ID"] = "host-client",
            ["OAUTH_CLIENT_SECRET"] = "host-secret"
        }, allowUnknown: false);

        Assert.True(shared.IsSuccess);
        Assert.Contains(shared.Value.Variables, v => v.TargetName == "DV_PRODUCTION_OAUTH_CLIENT_ID");
        Assert.Contains(shared.Value.Variables, v => v.TargetName == "DV_PRODUCTION_OAUTH_CLIENT_SECRET" && v.IsSensitive);
        Assert.Single(shared.Value.Warnings);
        Assert.Contains("DV_PRODUCTION_OAUTH_CLIENT_", shared.Value.Warnings[0], StringComparison.Ordinal);

        var missingScope = EnvVariableMapper.Map(null, null, new Dictionary<string, string>
        {
            ["OAUTH_CLIENT_ID"] = "host-client"
        }, allowUnknown: false);
        Assert.True(missingScope.IsFailure);
        Assert.Equal("MissingScope", missingScope.Error.Code);
    }
}
