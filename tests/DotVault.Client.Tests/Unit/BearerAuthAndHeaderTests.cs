using System.Net;
using System.Net.Http;
using System.Text;
using DotVault.Client.Secrets;
using Xunit;

namespace DotVault.Client.Tests.Unit;

public sealed class BearerAuthAndHeaderTests : IDisposable
{
    private readonly string _tempDir;

    public BearerAuthAndHeaderTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "dv-client-bearer-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, recursive: true);
    }

    [Fact]
    public async Task FromEnvironment_Resolves3TierBearerToken_And_CustomAuthHeader()
    {
        var capturedHeaderName = string.Empty;
        var capturedHeaderValue = string.Empty;
        string? capturedStdAuth = null;

        var handler = new StubHandler(req =>
        {
            if (req.Headers.TryGetValues("X-DOTVAULT-Authorization", out var custom))
            {
                capturedHeaderName = "X-DOTVAULT-Authorization";
                capturedHeaderValue = string.Join(",", custom);
            }
            capturedStdAuth = req.Headers.Authorization?.ToString();

            var body = """{"path":"/","key":"ApiKey","value":"val-123","version":1}""";
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json")
            };
        });

        var env = new Dictionary<string, string?>
        {
            ["DV_ACME_ORDERSAPI_PRODUCTION_ENDPOINT_URL"] = "https://vault.example",
            ["DV_ACME_ORDERSAPI_PRODUCTION_AUTH_HEADER"] = "X-DOTVAULT-Authorization",
            ["DV_ACME_ORDERSAPI_AUTH_BEARER_TOKEN"] = "dv_c_0123456789abcdef.secret_tier2_token_value_1234567890"
        };

        var settings = new DotVaultClientSettingsBuilder()
            .FromEnvironment("Acme.OrdersApi", "Production")
            .WithEnvironmentReader(k => env.TryGetValue(k, out var v) ? v : null)
            .WithHttpMessageHandler(handler)
            .AllowPlaintextTransport()
            .Build();

        using var client = new DotVaultClient(settings);
        var secret = await client.Secrets().GetAsync(new GetSecretOptions { SecretKey = "ApiKey" });

        Assert.Equal("val-123", secret.Value);
        Assert.Equal("X-DOTVAULT-Authorization", capturedHeaderName);
        Assert.Equal("Bearer dv_c_0123456789abcdef.secret_tier2_token_value_1234567890", capturedHeaderValue);
        Assert.Null(capturedStdAuth);
    }

    [Fact]
    public void FromEnvironment_FailsClosed_WhenBothBearerTokenAndOAuthConfigured()
    {
        var env = new Dictionary<string, string?>
        {
            ["DV_ACME_ORDERSAPI_PRODUCTION_ENDPOINT_URL"] = "https://vault.example",
            ["DV_ACME_ORDERSAPI_PRODUCTION_AUTH_BEARER_TOKEN"] = "dv_c_0123456789abcdef.secret_token",
            ["DV_ACME_ORDERSAPI_PRODUCTION_OAUTH_TOKEN_URL"] = "https://idp.example/token",
            ["DV_ACME_ORDERSAPI_PRODUCTION_OAUTH_CLIENT_ID"] = "cid",
            ["DV_ACME_ORDERSAPI_PRODUCTION_OAUTH_CLIENT_SECRET"] = "csec"
        };

        var ex = Assert.Throws<DotVaultException>(() =>
            new DotVaultClientSettingsBuilder()
                .FromEnvironment("Acme.OrdersApi", "Production")
                .WithEnvironmentReader(k => env.TryGetValue(k, out var v) ? v : null)
                .Build());

        Assert.Equal("AmbiguousAuthOptions", ex.ErrorCode);
    }

    [Fact]
    public async Task ConfFile_BearerToken_ReloadsAutomaticallyOn401_WithoutRestart()
    {
        var confFile = Path.Combine(_tempDir, "orders-prod.env");
        File.WriteAllText(confFile, """
            ENDPOINT_URL=https://vault.example
            AUTH_HEADER=X-DOTVAULT-Authorization
            AUTH_BEARER_TOKEN=dv_c_oldtoken.11111111111111111111111111111111
            """);

        var attempts = 0;
        var handler = new StubHandler(req =>
        {
            attempts++;
            req.Headers.TryGetValues("X-DOTVAULT-Authorization", out var vals);
            var headerVal = vals?.FirstOrDefault();
            if (headerVal == "Bearer dv_c_oldtoken.11111111111111111111111111111111")
            {
                // Simulate scheduled cron task atomically updating the conf file before the 401 retry
                File.WriteAllText(confFile, """
                    ENDPOINT_URL=https://vault.example
                    AUTH_HEADER=X-DOTVAULT-Authorization
                    AUTH_BEARER_TOKEN=dv_c_newtoken.22222222222222222222222222222222
                    """);
                return new HttpResponseMessage(HttpStatusCode.Unauthorized);
            }

            Assert.Equal("Bearer dv_c_newtoken.22222222222222222222222222222222", headerVal);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"path":"/","key":"DbPwd","value":"reloaded-ok","version":2}""", Encoding.UTF8, "application/json")
            };
        });

        var env = new Dictionary<string, string?>
        {
            ["DV_ACME_ORDERSAPI_PRODUCTION_CONF"] = confFile
        };

        var settings = new DotVaultClientSettingsBuilder()
            .FromEnvironment("Acme.OrdersApi", "Production")
            .WithEnvironmentReader(k => env.TryGetValue(k, out var v) ? v : null)
            .WithHttpMessageHandler(handler)
            .AllowPlaintextTransport()
            .Build();

        using var client = new DotVaultClient(settings);
        var secret = await client.Secrets().GetAsync(new GetSecretOptions { SecretKey = "DbPwd" });

        Assert.Equal(2, attempts);
        Assert.Equal("reloaded-ok", secret.Value);
    }

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(responder(request));
    }
}
