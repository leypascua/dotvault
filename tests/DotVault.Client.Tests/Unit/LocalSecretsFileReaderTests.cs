using DotVault.Client.Internal;
using Xunit;

namespace DotVault.Client.Tests.Unit;

public sealed class LocalSecretsFileReaderTests : IDisposable
{
    private readonly string _tempDir;

    public LocalSecretsFileReaderTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "dotvault-local-secrets-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    [Fact]
    public void Load_ParsesValidSecretsJsonAndCanonicalizesPaths()
    {
        var file = Path.Combine(_tempDir, "secrets.json");
        File.WriteAllText(file, """
            {
              "context": "GreeNova.OpsBackend",
              "secrets": {
                "/": { "API_URL": "https://localhost:5001" },
                "ConnectionStrings/": { "OpsBackendDatabase": "Server=(local);Database=ops;" }
              }
            }
            """);

        var result = LocalSecretsFileReader.Load(file, "greenova.opsbackend");

        Assert.True(result.IsSuccess);
        Assert.Equal("https://localhost:5001", result.Value.SecretsByPath["/"]["API_URL"]);
        Assert.Equal("Server=(local);Database=ops;", result.Value.SecretsByPath["/ConnectionStrings"]["OpsBackendDatabase"]);
    }

    [Fact]
    public void Load_FailsOnContextMismatch()
    {
        var file = Path.Combine(_tempDir, "secrets.json");
        File.WriteAllText(file, """{ "context": "OtherApp", "secrets": { "/": { "K": "V" } } }""");

        var result = LocalSecretsFileReader.Load(file, "GreeNova.OpsBackend");

        Assert.True(result.IsFailure);
        Assert.Equal("LocalSecretsContextMismatch", result.Error.Code);
    }

    [Fact]
    public void Load_FailsCleanlyOnMissingOrInvalidFileWithoutLeakingValues()
    {
        var missing = LocalSecretsFileReader.Load(Path.Combine(_tempDir, "nope.json"), "App");
        Assert.True(missing.IsFailure);
        Assert.Equal("LocalSecretsFileNotFound", missing.Error.Code);

        var badJson = Path.Combine(_tempDir, "bad.json");
        File.WriteAllText(badJson, "{ \"secrets\": { \"/\": { \"K\": \"SUPER_SECRET_DO_NOT_LEAK\" }");
        var parsed = LocalSecretsFileReader.Load(badJson, "App");
        Assert.True(parsed.IsFailure);
        Assert.Equal("InvalidLocalSecretsFile", parsed.Error.Code);
        Assert.DoesNotContain("SUPER_SECRET_DO_NOT_LEAK", parsed.Error.Message);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, recursive: true);
    }
}
