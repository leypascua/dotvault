#if NET8_0_OR_GREATER
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DotVault.Client.Auth;
using DotVault.Client.Secrets;
using DotVault.Server.Data.Persistence;
using DotVault.Server.Features.Clients;
using DotVault.Server.Features.Contexts;
using DotVault.Server.Features.Secrets;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace DotVault.Client.Tests.Modern;

public sealed class DotVaultClientServerE2ETests : IAsyncLifetime
{
    private readonly LiveServerFixture _server = new();

    public Task InitializeAsync() => _server.EnsureMigratedAsync();

    public Task DisposeAsync()
    {
        _server.Dispose();
        return Task.CompletedTask;
    }

    [Fact]
    public async Task DotVaultClientAndAddDotVault_AuthenticateViaOAuthAndReadEncryptedSecretsEndToEnd()
    {
        // Seed context, allowed OAuth client + CIDR, and secrets via Admin API
        var ctxName = "GreeNova.OpsBackend";
        using (var admin = _server.CreateClient())
        {
            admin.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", _server.MintToken(["dotvault.admin"], "admin-cli"));
            Assert.Equal(HttpStatusCode.Created, (await admin.PostAsJsonAsync("/api/v1/contexts", new CreateContextRequest(ctxName, "E2E"))).StatusCode);
            Assert.Equal(HttpStatusCode.Created, (await admin.PostAsJsonAsync($"/api/v1/contexts/{ctxName}/clients", new UpsertClientRequest("ops-backend", "10.20.0.0/16"))).StatusCode);

            await admin.PutAsJsonAsync($"/api/v1/contexts/{ctxName}/environments/Production/secrets", new UpsertSecretRequest("/", "API_URL", "https://v1.ops.internal"));
            await admin.PutAsJsonAsync($"/api/v1/contexts/{ctxName}/environments/Production/secrets", new UpsertSecretRequest("/", "API_URL", "https://v2.ops.internal"));
            await admin.PutAsJsonAsync($"/api/v1/contexts/{ctxName}/environments/Production/secrets", new UpsertSecretRequest("/ConnectionStrings", "OpsBackendDatabase", "Server=prod-sql;Database=ops;"));
        }

        // Wire DotVaultClient -> simulated OAuth token endpoint + live DotVault.Server with allowed IP 10.20.1.5
        using var bridgeHandler = _server.CreateBridgeHandler(remoteIp: "10.20.1.5", validClientId: "ops-backend", validClientSecret: "ops-secret-123");
        var settings = new DotVaultClientSettingsBuilder()
            .WithHostUri(_server.Server.BaseAddress.AbsoluteUri)
            .WithContext(ctxName)
            .WithEnvironment("Production")
            .WithHttpMessageHandler(bridgeHandler)
            .Build();

        using var client = new DotVaultClient(settings);
        var token = await client.Auth().OAuth().LoginAsync(new OAuthClientCredentialsOptions
        {
            TokenUrl = LiveServerFixture.TokenEndpoint,
            ClientId = "ops-backend",
            ClientSecret = "ops-secret-123",
            Scope = "dotvault.read"
        });
        Assert.NotEmpty(token.AccessToken);

        // Single latest + explicit historical version 1
        var latest = await client.Secrets().GetAsync(new GetSecretOptions { SecretKey = "API_URL", SecretPath = "/" });
        Assert.Equal("https://v2.ops.internal", latest.Value);
        Assert.Equal(2, latest.Version);

        var historical = await client.Secrets().GetAsync(new GetSecretOptions { SecretKey = "API_URL", SecretPath = "/", Version = 1 });
        Assert.Equal("https://v1.ops.internal", historical.Value);
        Assert.Equal(1, historical.Version);

        // Modern IConfigurationBuilder.AddDotVault(...) using the same live server
        var config = new ConfigurationBuilder()
            .AddDotVault(client, opt =>
            {
                opt.Context = ctxName;
                opt.Environment = "Production";
                opt.Paths = ["/", "/ConnectionStrings"];
            })
            .Build();
        using var _ = config as IDisposable;

        Assert.Equal("https://v2.ops.internal", config["API_URL"]);
        Assert.Equal("Server=prod-sql;Database=ops;", config.GetConnectionString("OpsBackendDatabase"));

        // Verify raw HTTP wire responses were encrypted and never contained plaintext secrets
        Assert.NotEmpty(bridgeHandler.CapturedSecretResponses);
        foreach (var (mediaType, rawBody) in bridgeHandler.CapturedSecretResponses)
        {
            Assert.Equal("application/vnd.dotvault.encrypted+json", mediaType);
            Assert.DoesNotContain("https://v1.ops.internal", rawBody, StringComparison.Ordinal);
            Assert.DoesNotContain("https://v2.ops.internal", rawBody, StringComparison.Ordinal);
            Assert.DoesNotContain("Server=prod-sql;Database=ops;", rawBody, StringComparison.Ordinal);
        }

        // Disallowed IP must fail closed with 403 Forbidden DotVaultException
        using var blockedBridge = _server.CreateBridgeHandler(remoteIp: "172.16.9.9", validClientId: "ops-backend", validClientSecret: "ops-secret-123");
        using var blockedClient = new DotVaultClient(new DotVaultClientSettingsBuilder()
            .WithHostUri(_server.Server.BaseAddress.AbsoluteUri)
            .WithContext(ctxName)
            .WithEnvironment("Production")
            .WithOAuthClientCredentials(new OAuthClientCredentialsOptions
            {
                TokenUrl = LiveServerFixture.TokenEndpoint,
                ClientId = "ops-backend",
                ClientSecret = "ops-secret-123"
            })
            .WithHttpMessageHandler(blockedBridge)
            .Build());

        var forbiddenEx = await Assert.ThrowsAsync<DotVaultException>(() =>
            blockedClient.Secrets().GetAsync(new GetSecretOptions { SecretKey = "API_URL" }));
        Assert.Equal(HttpStatusCode.Forbidden, forbiddenEx.StatusCode);
    }

    private sealed class LiveServerFixture : WebApplicationFactory<Program>
    {
        public const string Issuer = "https://idp.client-e2e.test";
        public const string MetadataAddress = "https://idp.client-e2e.test/.well-known/openid-configuration";
        public const string JwksAddress = "https://idp.client-e2e.test/jwks.json";
        public const string TokenEndpoint = "https://idp.client-e2e.test/oauth/token";
        public const string Audience = "dotvault-api";
        private const string RemoteIpHeader = "X-Test-Remote-Ip";

        private readonly string _tempDir;
        private readonly string? _prevAspNetEnv;
        private readonly string? _prevConfigDir;
        private readonly RSA _rsa = RSA.Create(2048);
        private readonly RsaSecurityKey _signingKey;
        private readonly string _discoveryJson;
        private readonly string _jwksJson;

        public LiveServerFixture()
        {
            _tempDir = Path.Combine(Path.GetTempPath(), "dotvault-client-e2e-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(_tempDir);
            WriteConfig(_tempDir);

            _prevAspNetEnv = Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT");
            _prevConfigDir = Environment.GetEnvironmentVariable("DOTVAULT_SERVER_TESTING_CONFIGURATION");
            Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", "Testing");
            Environment.SetEnvironmentVariable("DOTVAULT_SERVER_TESTING_CONFIGURATION", _tempDir);

            _signingKey = new RsaSecurityKey(_rsa) { KeyId = "client-e2e-kid" };
            var pubJwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(
                new RsaSecurityKey(_rsa.ExportParameters(false)) { KeyId = _signingKey.KeyId });
            _discoveryJson = JsonSerializer.Serialize(new { issuer = Issuer, jwks_uri = JwksAddress });
            _jwksJson = JsonSerializer.Serialize(new
            {
                keys = new[] { new { kty = pubJwk.Kty, use = "sig", kid = pubJwk.Kid, alg = SecurityAlgorithms.RsaSha256, n = pubJwk.N, e = pubJwk.E } }
            });
        }

        public async Task EnsureMigratedAsync()
        {
            var dbPath = Path.Combine(_tempDir, "dotvault.db");
            var opts = new DbContextOptionsBuilder<SqliteDotVaultDbContext>()
                .UseSqlite($"Data Source={dbPath}")
                .Options;
            await using var db = new SqliteDotVaultDbContext(opts);
            await db.Database.MigrateAsync();
        }

        public string MintToken(string[]? roles, string azp)
        {
            var now = DateTime.UtcNow;
            var claims = new Dictionary<string, object> { ["sub"] = azp, ["azp"] = azp };
            if (roles is { Length: > 0 })
                claims["roles"] = roles;

            var descriptor = new SecurityTokenDescriptor
            {
                Issuer = Issuer,
                Audience = Audience,
                Claims = claims,
                NotBefore = now.AddMinutes(-1),
                IssuedAt = now,
                Expires = now.AddHours(1),
                SigningCredentials = new SigningCredentials(_signingKey, SecurityAlgorithms.RsaSha256)
            };
            return new JsonWebTokenHandler().CreateToken(descriptor);
        }

        public BridgeHandler CreateBridgeHandler(string remoteIp, string validClientId, string validClientSecret) =>
            new(Server.CreateHandler(), remoteIp, validClientId, validClientSecret, MintToken);

        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureServices(services =>
            {
                services.AddTransient<IStartupFilter, RemoteIpStartupFilter>();
                services.Configure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, jwt =>
                {
                    jwt.BackchannelHttpHandler = new StaticOidcBackchannel(_discoveryJson, _jwksJson);
                });
            });
        }

        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            if (!disposing)
                return;

            _rsa.Dispose();
            Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", _prevAspNetEnv);
            Environment.SetEnvironmentVariable("DOTVAULT_SERVER_TESTING_CONFIGURATION", _prevConfigDir);
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(_tempDir))
                Directory.Delete(_tempDir, recursive: true);
        }

        private static void WriteConfig(string dir)
        {
            var dbPath = Path.Combine(dir, "dotvault.db");
            File.WriteAllText(Path.Combine(dir, ".env.Testing"), $"""
                DOTVAULT_SERVER_DB_CONNECTION_STRING=Data Source={dbPath}
                DOTVAULT_SERVER_OAUTH_METADATA_ADDRESS={MetadataAddress}
                DOTVAULT_SERVER_OAUTH_ISSUER={Issuer}
                DOTVAULT_SERVER_KMS_PATH={dir}
                """);

            File.WriteAllText(Path.Combine(dir, "appsettings.json"), """
                {
                  "ConnectionStrings": {
                    "DotVault.Server.Data.Persistence.DotVaultDbContext": "${DOTVAULT_SERVER_DB_CONNECTION_STRING}"
                  },
                  "DotVault": {
                    "Server": {
                      "Database": { "Provider": "Sqlite" },
                      "Cache": { "SecretTtlMinutes": 15 },
                      "Auth": {
                        "OAuth": {
                          "MetadataAddress": "${DOTVAULT_SERVER_OAUTH_METADATA_ADDRESS}",
                          "Issuer": "${DOTVAULT_SERVER_OAUTH_ISSUER}",
                          "Audience": "dotvault-api",
                          "RolesClaim": "roles",
                          "AdminRole": "dotvault.admin",
                          "ClientIdClaim": "azp",
                          "RequireHttpsMetadata": false
                        }
                      },
                      "KeyManagement": {
                        "Type": "DotVault.KeyManagement.DPAPIEncodedKeyProvider,DotVault.Server",
                        "KekLifetimeDays": 90,
                        "Options": { "Path": "${DOTVAULT_SERVER_KMS_PATH}" }
                      }
                    }
                  }
                }
                """);
        }

        private sealed class StaticOidcBackchannel(string discoveryJson, string jwksJson) : HttpMessageHandler
        {
            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                var body = request.RequestUri?.AbsoluteUri switch
                {
                    MetadataAddress => discoveryJson,
                    JwksAddress => jwksJson,
                    _ => null
                };
                return Task.FromResult(body is not null
                    ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") }
                    : new HttpResponseMessage(HttpStatusCode.NotFound));
            }
        }

        public sealed class BridgeHandler(
            HttpMessageHandler serverHandler,
            string remoteIp,
            string validClientId,
            string validClientSecret,
            Func<string[]?, string, string> mintToken) : DelegatingHandler(serverHandler)
        {
            public List<(string? MediaType, string RawBody)> CapturedSecretResponses { get; } = [];

            protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                if (request.RequestUri?.AbsoluteUri == TokenEndpoint)
                {
                    var body = await request.Content!.ReadAsStringAsync(cancellationToken);
                    if (body.Contains($"client_id={validClientId}") && body.Contains($"client_secret={validClientSecret}"))
                    {
                        var jwt = mintToken(null, validClientId);
                        var json = JsonSerializer.Serialize(new { access_token = jwt, expires_in = 3600, token_type = "Bearer" });
                        return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
                    }

                    return new HttpResponseMessage(HttpStatusCode.Unauthorized)
                    {
                        Content = new StringContent("""{"error":"invalid_client"}""", Encoding.UTF8, "application/json")
                    };
                }

                request.Headers.Remove(RemoteIpHeader);
                request.Headers.Add(RemoteIpHeader, remoteIp);
                var response = await base.SendAsync(request, cancellationToken);
                if (response.IsSuccessStatusCode && request.RequestUri?.AbsolutePath.EndsWith("/secrets", StringComparison.Ordinal) == true)
                {
                    var raw = await response.Content.ReadAsStringAsync(cancellationToken);
                    CapturedSecretResponses.Add((response.Content.Headers.ContentType?.MediaType, raw));
                }

                return response;
            }
        }

        private sealed class RemoteIpStartupFilter : IStartupFilter
        {
            public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
            {
                app.Use(async (ctx, nextMiddleware) =>
                {
                    var rawIp = ctx.Request.Headers[RemoteIpHeader].FirstOrDefault();
                    ctx.Connection.RemoteIpAddress = IPAddress.TryParse(rawIp, out var parsed) ? parsed : IPAddress.Loopback;
                    await nextMiddleware();
                });
                next(app);
            };
        }
    }
}
#endif
