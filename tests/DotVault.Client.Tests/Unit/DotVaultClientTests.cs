using System.Net;
using DotVault.Client.Secrets;
using Xunit;

namespace DotVault.Client.Tests.Unit;

public sealed class DotVaultClientTests : IDisposable
{
    private readonly string _tempDir;

    public DotVaultClientTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "dotvault-client-unit-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    [Fact]
    public async Task GetAndListAsync_UseCacheWhenEnabledAndRespectBypassCache()
    {
        var now = new DateTimeOffset(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);
        var calls = 0;
        using var handler = new StubHttpMessageHandler((req, _) =>
        {
            calls++;
            if (req.RequestUri!.Query.Contains("key=API_URL"))
            {
                return Task.FromResult(StubHttpMessageHandler.JsonResponse(HttpStatusCode.OK,
                    $$"""{"context":"App","environment":"Production","path":"/","key":"API_URL","value":"https://v{{calls}}.example","version":{{calls}},"updatedAtUtc":"2026-12-08T00:00:00Z"}"""));
            }

            return Task.FromResult(StubHttpMessageHandler.JsonResponse(HttpStatusCode.OK,
                """{"context":"App","environment":"Production","path":"/ConnectionStrings","secrets":{"Main":{"value":"Server=db;","version":2,"updatedAtUtc":"2026-12-08T00:00:00Z"}}}"""));
        });

        var settings = new DotVaultClientSettingsBuilder()
            .WithHostUri("vault.internal.test") // schemeless defaults to https://
            .WithContext("App")
            .WithEnvironment("Production")
            .WithAccessToken("jwt-token")
            .WithCache(TimeSpan.FromMinutes(2))
            .WithHttpMessageHandler(handler)
            .WithClock(() => now)
            .Build();

        Assert.Equal("https://vault.internal.test", settings.HostUri!.AbsoluteUri.TrimEnd('/'));
        using var client = new DotVaultClient(settings);

        var first = await client.Secrets().GetAsync(new GetSecretOptions { SecretKey = "API_URL" });
        var cached = await client.Secrets().GetAsync(new GetSecretOptions { SecretKey = "API_URL" });
        Assert.Equal("https://v1.example", first.Value);
        Assert.Equal("https://v1.example", cached.Value);
        Assert.Equal(1, calls);

        var bypassed = await client.Secrets().GetAsync(new GetSecretOptions { SecretKey = "API_URL", BypassCache = true });
        Assert.Equal("https://v2.example", bypassed.Value);
        Assert.Equal(2, calls);

        var list = await client.Secrets().ListAsync(new ListSecretsOptions { SecretPath = "ConnectionStrings" });
        Assert.Single(list);
        Assert.Equal("Main", list[0].Key);
        Assert.Equal("Server=db;", list[0].Value);
    }

    [Fact]
    public async Task ListAsync_SetSecretsAsEnvironmentVariables_DoesNotOverwriteExisting()
    {
        var newKey = "DV_TEST_NEW_" + Guid.NewGuid().ToString("N");
        var existingKey = "DV_TEST_EXISTING_" + Guid.NewGuid().ToString("N");
        Environment.SetEnvironmentVariable(existingKey, "keep-me");
        try
        {
            using var handler = new StubHttpMessageHandler((_, _) =>
                Task.FromResult(StubHttpMessageHandler.JsonResponse(HttpStatusCode.OK,
                    $$"""
                    {"context":"App","environment":"Production","path":"/","secrets":{"{{newKey}}":{"value":"from-vault","version":1,"updatedAtUtc":"2026-12-08T00:00:00Z"},"{{existingKey}}":{"value":"overwrite-attempt","version":1,"updatedAtUtc":"2026-12-08T00:00:00Z"} } }
                    """)));

            var settings = new DotVaultClientSettingsBuilder()
                .WithHostUri("https://vault.test")
                .WithContext("App")
                .WithEnvironment("Production")
                .WithAccessToken("jwt")
                .WithHttpMessageHandler(handler)
                .Build();
            using var client = new DotVaultClient(settings);

            await client.Secrets().ListAsync(new ListSecretsOptions { SetSecretsAsEnvironmentVariables = true });

            Assert.Equal("from-vault", Environment.GetEnvironmentVariable(newKey));
            Assert.Equal("keep-me", Environment.GetEnvironmentVariable(existingKey));
        }
        finally
        {
            Environment.SetEnvironmentVariable(newKey, null);
            Environment.SetEnvironmentVariable(existingKey, null);
        }
    }

    [Fact]
    public async Task LocalSecretsFile_WorksOfflineInDevelopmentAndIsIgnoredInProduction()
    {
        var file = Path.Combine(_tempDir, "local-secrets.json");
        File.WriteAllText(file, """
            {
              "context": "GreeNova.OpsBackend",
              "secrets": {
                "/": { "API_URL": "https://localhost:5001" },
                "/ConnectionStrings": { "MainDb": "Server=(local);" }
              }
            }
            """);

        var devVars = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["DV_GREENOVA_OPSBACKEND_DEVELOPMENT_LOCAL_SECRETS"] = file
        };
        using var forbiddenHandler = new StubHttpMessageHandler((_, _) => throw new InvalidOperationException("Must not call remote server in Development local mode"));

        var devSettings = new DotVaultClientSettingsBuilder()
            .FromEnvironment("GreeNova.OpsBackend", "Development")
            .WithEnvironmentReader(k => devVars.TryGetValue(k, out var v) ? v : null)
            .WithHttpMessageHandler(forbiddenHandler)
            .Build();

        Assert.True(devSettings.IsLocalSecretsMode);
        using var devClient = new DotVaultClient(devSettings);

        var localToken = await devClient.Auth().OAuth().LoginAsync();
        Assert.Equal("Local", localToken.TokenType);

        var single = await devClient.Secrets().GetAsync(new GetSecretOptions { SecretKey = "API_URL" });
        Assert.Equal("https://localhost:5001", single.Value);
        Assert.Equal(1, single.Version);

        var connList = await devClient.Secrets().ListAsync(new ListSecretsOptions { SecretPath = "/ConnectionStrings" });
        Assert.Single(connList);
        Assert.Equal("Server=(local);", connList[0].Value);

        var missingEx = await Assert.ThrowsAsync<DotVaultException>(() =>
            devClient.Secrets().GetAsync(new GetSecretOptions { SecretKey = "NOPE" }));
        Assert.Equal(HttpStatusCode.NotFound, missingEx.StatusCode);
        Assert.Equal("SecretNotFound", missingEx.ErrorCode);

        // Production MUST ignore DV_*_LOCAL_SECRETS and call the remote server!
        var prodCalls = 0;
        var prodVars = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["DV_GREENOVA_OPSBACKEND_PRODUCTION_LOCAL_SECRETS"] = file,
            ["DV_PRODUCTION_ENDPOINT_URL"] = "https://prod.vault.test"
        };
        using var prodHandler = new StubHttpMessageHandler((_, _) =>
        {
            prodCalls++;
            return Task.FromResult(StubHttpMessageHandler.JsonResponse(HttpStatusCode.OK,
                """{"context":"GreeNova.OpsBackend","environment":"Production","path":"/","key":"API_URL","value":"https://prod.api","version":3,"updatedAtUtc":"2026-12-08T00:00:00Z"}"""));
        });

        var prodSettings = new DotVaultClientSettingsBuilder()
            .FromEnvironment("GreeNova.OpsBackend", "Production")
            .WithEnvironmentReader(k => prodVars.TryGetValue(k, out var v) ? v : null)
            .WithAccessToken("prod-jwt")
            .WithHttpMessageHandler(prodHandler)
            .Build();

        Assert.False(prodSettings.IsLocalSecretsMode);
        using var prodClient = new DotVaultClient(prodSettings);

        var prodSecret = await prodClient.Secrets().GetAsync(new GetSecretOptions { SecretKey = "API_URL" });
        Assert.Equal("https://prod.api", prodSecret.Value);
        Assert.Equal(1, prodCalls);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, recursive: true);
    }
}
