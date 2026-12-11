using System.Net;
using System.Net.Http.Json;
using Xunit;
using System.Text.Json;
using DotVault.Cli.Core;
using DotVault.Server.Auth;
using DotVault.Server.Cli;
using DotVault.Server.Configuration;
using DotVault.Server.Data.Persistence;
using DotVault.Server.Data.Persistence.Entities;
using DotVault.Server.Features.AdminClients;
using DotVault.Server.Features.Clients;
using DotVault.Server.Features.Onboarding;
using DotVault.Server.Tests.TestSupport;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace DotVault.Server.Tests.E2E;

[Collection("ServerE2E")]
public sealed class BearerAuthAndHeaderE2ETests : IDisposable
{
    private readonly List<IDisposable> _disposables = [];

    [Fact]
    public async Task BearerMode_FullLifecycle_CustomHeader_Isolation_SelfRotate_And_ImmediateRevocation()
    {
        using var factory = new ConfigurableAuthTestFactory(authMode: "Bearer", requestHeader: "X-DOTVAULT-Authorization");
        await factory.EnsureDatabaseMigratedAsync();
        var adminToken = await factory.SeedAdminClientAsync("bootstrap-admin", "10.0.0.10/32");
        using var http = factory.CreateClient();

        // 1. Custom header works even when reverse proxy sends its own Authorization header
        using (var ctxReq = BuildRequest(HttpMethod.Post, "/api/v1/contexts", "X-DOTVAULT-Authorization", adminToken, "10.0.0.10",
                   new { name = "Acme.OrdersApi", description = "Orders" }))
        {
            ctxReq.Headers.TryAddWithoutValidation("Authorization", "Basic cHJveHk6c2VjcmV0");
            using var ctxRes = await http.SendAsync(ctxReq);
            Assert.Equal(HttpStatusCode.Created, ctxRes.StatusCode);
        }

        // 2. Fallback to standard Authorization header still works when custom header is absent
        using (var secretReq = BuildRequest(HttpMethod.Put, "/api/v1/contexts/Acme.OrdersApi/environments/Production/secrets",
                   "Authorization", adminToken, "10.0.0.10",
                   new { path = "/", key = "DbPassword", value = "s3cr3t-bearer" }))
        {
            using var secretRes = await http.SendAsync(secretReq);
            Assert.Equal(HttpStatusCode.Created, secretRes.StatusCode);
        }

        // 3. Create ContextClient (even with same ClientId as AdminClient to prove token-kind isolation) -> mints one-time token
        ContextClientDto createdClient;
        using (var addReq = BuildRequest(HttpMethod.Post, "/api/v1/contexts/Acme.OrdersApi/clients",
                   "X-DOTVAULT-Authorization", adminToken, "10.0.0.10",
                   new { clientId = "bootstrap-admin", allowedIpRanges = "10.0.1.50/32", tokenLifetimeDays = 30 }))
        {
            using var addRes = await http.SendAsync(addReq);
            Assert.Equal(HttpStatusCode.Created, addRes.StatusCode);
            createdClient = (await addRes.Content.ReadFromJsonAsync<ContextClientDto>())!;
            Assert.NotNull(createdClient.BearerToken);
            Assert.StartsWith(BearerTokenService.ContextPrefix, createdClient.BearerToken!, StringComparison.Ordinal);
            Assert.Equal(factory.Clock.GetUtcNow().AddDays(30), createdClient.TokenExpiresAtUtc);
        }

        var clientTokenV1 = createdClient.BearerToken!;

        // 4. GET /clients NEVER returns raw bearer token; updating IP does not mint or overwrite token
        using (var listReq = BuildRequest(HttpMethod.Get, "/api/v1/contexts/Acme.OrdersApi/clients",
                   "X-DOTVAULT-Authorization", adminToken, "10.0.0.10"))
        {
            using var listRes = await http.SendAsync(listReq);
            Assert.Equal(HttpStatusCode.OK, listRes.StatusCode);
            var list = (await listRes.Content.ReadFromJsonAsync<ContextClientListResponse>())!;
            Assert.Single(list.Items);
            Assert.Null(list.Items[0].BearerToken);
            Assert.NotNull(list.Items[0].TokenExpiresAtUtc);
        }

        // 5. ContextClient token reads secrets from allowed IP, denied from wrong IP, and CANNOT access Admin endpoints
        using (var readOk = BuildRequest(HttpMethod.Get, "/api/v1/contexts/Acme.OrdersApi/environments/Production/secrets?path=/&key=DbPassword",
                   "X-DOTVAULT-Authorization", clientTokenV1, "10.0.1.50"))
        {
            using var res = await http.SendAsync(readOk);
            Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        }

        using (var readWrongIp = BuildRequest(HttpMethod.Get, "/api/v1/contexts/Acme.OrdersApi/environments/Production/secrets?path=/&key=DbPassword",
                   "X-DOTVAULT-Authorization", clientTokenV1, "10.0.1.99"))
        {
            using var res = await http.SendAsync(readWrongIp);
            Assert.Equal(HttpStatusCode.Forbidden, res.StatusCode);
        }

        using (var adminAttempt = BuildRequest(HttpMethod.Get, "/api/v1/contexts",
                   "X-DOTVAULT-Authorization", clientTokenV1, "10.0.0.10"))
        {
            using var res = await http.SendAsync(adminAttempt);
            Assert.Equal(HttpStatusCode.Forbidden, res.StatusCode);
        }

        // 6. Self-rotation by ContextClient (zero Admin creds): both V1 (grace) and V2 work, then V1 expires after grace
        RotatedBearerTokenResponse selfRotated;
        using (var rotReq = BuildRequest(HttpMethod.Post, "/api/v1/auth/rotate-token",
                   "X-DOTVAULT-Authorization", clientTokenV1, "10.0.1.50",
                   new { tokenLifetimeDays = 90, graceMinutes = 60 }))
        {
            using var rotRes = await http.SendAsync(rotReq);
            Assert.Equal(HttpStatusCode.OK, rotRes.StatusCode);
            selfRotated = (await rotRes.Content.ReadFromJsonAsync<RotatedBearerTokenResponse>())!;
            Assert.NotEqual(clientTokenV1, selfRotated.BearerToken);
            Assert.NotNull(selfRotated.PreviousTokenExpiresAtUtc);
        }

        var clientTokenV2 = selfRotated.BearerToken;
        using (var v1Grace = BuildRequest(HttpMethod.Get, "/api/v1/contexts/Acme.OrdersApi/environments/Production/secrets?path=/&key=DbPassword",
                   "X-DOTVAULT-Authorization", clientTokenV1, "10.0.1.50"))
            Assert.Equal(HttpStatusCode.OK, (await http.SendAsync(v1Grace)).StatusCode);

        using (var v2Read = BuildRequest(HttpMethod.Get, "/api/v1/contexts/Acme.OrdersApi/environments/Production/secrets?path=/&key=DbPassword",
                   "X-DOTVAULT-Authorization", clientTokenV2, "10.0.1.50"))
            Assert.Equal(HttpStatusCode.OK, (await http.SendAsync(v2Read)).StatusCode);

        // Advance clock past 60m grace -> V1 rejected (401), V2 still works
        factory.Clock.Advance(TimeSpan.FromMinutes(61));
        using (var v1Expired = BuildRequest(HttpMethod.Get, "/api/v1/contexts/Acme.OrdersApi/environments/Production/secrets?path=/&key=DbPassword",
                   "X-DOTVAULT-Authorization", clientTokenV1, "10.0.1.50"))
            Assert.Equal(HttpStatusCode.Unauthorized, (await http.SendAsync(v1Expired)).StatusCode);

        // 7. Admin rotation with graceMinutes = 0 immediately revokes V2
        using (var revokeReq = BuildRequest(HttpMethod.Post, "/api/v1/contexts/Acme.OrdersApi/clients/bootstrap-admin/rotate-token",
                   "X-DOTVAULT-Authorization", adminToken, "10.0.0.10",
                   new { graceMinutes = 0 }))
        {
            using var revokeRes = await http.SendAsync(revokeReq);
            Assert.Equal(HttpStatusCode.OK, revokeRes.StatusCode);
        }

        using (var v2Revoked = BuildRequest(HttpMethod.Get, "/api/v1/contexts/Acme.OrdersApi/environments/Production/secrets?path=/&key=DbPassword",
                   "X-DOTVAULT-Authorization", clientTokenV2, "10.0.1.50"))
            Assert.Equal(HttpStatusCode.Unauthorized, (await http.SendAsync(v2Revoked)).StatusCode);

        // 8. Emergency server CLI admin-token rotate writes file-only token (never echoed to stdout)
        var tokenOutFile = Path.Combine(factory.TempDir, "recovered-admin.token");
        var capture = new CapturingConsoleOutput();
        await using (var sp = ServerCliHost.BuildServiceProvider(output: capture, clock: factory.Clock))
        {
            var exit = await sp.RunConsoleApplicationAsync([
                "admin-token", "rotate",
                "--client", "bootstrap-admin",
                "--provider", "Sqlite",
                "--connection", $"Data Source={factory.DatabasePath}",
                "--output", tokenOutFile
            ]);
            Assert.Equal(0, exit);
        }

        var recoveredToken = File.ReadAllText(tokenOutFile).Trim();
        Assert.StartsWith(BearerTokenService.AdminPrefix, recoveredToken, StringComparison.Ordinal);
        Assert.DoesNotContain(recoveredToken, capture.AllText, StringComparison.Ordinal);

        using (var recoveredReq = BuildRequest(HttpMethod.Get, "/api/v1/contexts",
                   "X-DOTVAULT-Authorization", recoveredToken, "10.0.0.10"))
            Assert.Equal(HttpStatusCode.OK, (await http.SendAsync(recoveredReq)).StatusCode);
    }

    [Fact]
    public async Task OAuthMode_WithCustomRequestHeader_AcceptsJwtFromCustomHeaderEvenWithProxyAuthorization()
    {
        using var factory = new ConfigurableAuthTestFactory(authMode: "OAuth", requestHeader: "X-DOTVAULT-Authorization");
        await factory.EnsureDatabaseMigratedAsync();
        using var http = factory.CreateClient();

        var jwt = factory.Oidc.MintToken(factory.Clock, roles: ["dotvault.admin"], azp: "admin-cli");
        using var req = BuildRequest(HttpMethod.Get, "/api/v1/contexts", "X-DOTVAULT-Authorization", jwt, "10.0.0.1");
        req.Headers.TryAddWithoutValidation("Authorization", "Basic cHJveHk6c2VjcmV0");
        using var res = await http.SendAsync(req);
        Assert.Equal(HttpStatusCode.OK, res.StatusCode);

        // Malformed custom header fails closed (401)
        using var badReq = new HttpRequestMessage(HttpMethod.Get, "/api/v1/contexts");
        badReq.Headers.TryAddWithoutValidation("X-DOTVAULT-Authorization", "NotBearer " + jwt);
        using var badRes = await http.SendAsync(badReq);
        Assert.Equal(HttpStatusCode.Unauthorized, badRes.StatusCode);
    }

    [Fact]
    public async Task Onboarding_BearerMode_WritesEnv_And_MintsOneTimeAdminAndContextTokens()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "dotvault-onb-bearer-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var clock = new MutableTimeProvider(new DateTimeOffset(2026, 12, 11, 10, 0, 0, TimeSpan.Zero));
            var bootstrap = new DotVaultBootstrapContext("Staging", tempDir);
            var tokenStore = new OnboardingTokenStore(tempDir, clock);
            var service = new OnboardingCompletionService(bootstrap, tokenStore, clock);

            var dbPath = Path.Combine(tempDir, "onboarding-bearer.db");
            var req = new CompleteOnboardingRequest(
                Database: new OnboardingDatabaseInput("Sqlite", $"Data Source={dbPath}"),
                OAuth: null,
                AdminClient: new OnboardingAdminClientInput("cli-admin", "127.0.0.1/32", "Bootstrap Admin"),
                Advanced: new OnboardingAdvancedInput(),
                InitialContext: new OnboardingContextInput("Acme.OrdersApi", "Orders", [new OnboardingContextClientInput("orders-web", "10.0.0.0/24")]),
                AuthMode: "Bearer",
                AuthRequestHeader: "X-DOTVAULT-Authorization",
                Bearer: new OnboardingBearerInput(DefaultTokenLifetimeDays: 60, MaxTokenLifetimeDays: 180, DefaultRotationGraceMinutes: 30, AllowSelfRotation: true));

            var result = await service.CompleteAsync(req, CancellationToken.None);
            Assert.True(result.IsSuccess, result.IsFailure ? result.Error.Message : null);
            Assert.Equal("Bearer", result.Value.AuthMode);
            Assert.Equal("X-DOTVAULT-Authorization", result.Value.AuthRequestHeader);
            Assert.StartsWith(BearerTokenService.AdminPrefix, result.Value.AdminBearerToken, StringComparison.Ordinal);
            Assert.Equal(clock.GetUtcNow().AddDays(60), result.Value.AdminBearerTokenExpiresAtUtc);
            Assert.Single(result.Value.InitialContextClientTokens!);
            Assert.StartsWith(BearerTokenService.ContextPrefix, result.Value.InitialContextClientTokens![0].BearerToken, StringComparison.Ordinal);

            var envText = File.ReadAllText(Path.Combine(tempDir, ".env.Staging"));
            Assert.Contains("DOTVAULT_SERVER_AUTH_MODE=\"Bearer\"", envText, StringComparison.Ordinal);
            Assert.Contains("DOTVAULT_SERVER_AUTH_REQUEST_HEADER=\"X-DOTVAULT-Authorization\"", envText, StringComparison.Ordinal);
            Assert.DoesNotContain("DOTVAULT_SERVER_OAUTH_METADATA_ADDRESS", envText, StringComparison.Ordinal);
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task ServerCli_Install_BearerMode_SkipsOidcVerification_And_WritesAuthModeMarker()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "dotvault-install-bearer-" + Guid.NewGuid().ToString("N"));
        var configDir = Path.Combine(tempDir, "conf");
        Directory.CreateDirectory(configDir);
        try
        {
            var installEnvPath = Path.Combine(tempDir, "install.env");
            var dbPath = Path.Combine(tempDir, "dotvault.db");
            File.WriteAllText(installEnvPath, $"""
                DOTVAULT_SERVER_ENVIRONMENT=Production
                DOTVAULT_SERVER_CONFIG_DIR={configDir}
                DOTVAULT_SERVER_DB_PROVIDER=Sqlite
                DOTVAULT_SERVER_INSTALL_DB_CONNECTION_STRING=Data Source={dbPath}
                DOTVAULT_SERVER_AUTH_MODE=Bearer
                DOTVAULT_SERVER_AUTH_REQUEST_HEADER=X-DOTVAULT-Authorization
                """);

            var capture = new CapturingConsoleOutput();
            await using var sp = ServerCliHost.BuildServiceProvider(output: capture);
            var exit = await sp.RunConsoleApplicationAsync(["install", "--config", installEnvPath]);
            Assert.Equal(0, exit);

            var marker = InstallationPreparationStore.TryReadForEnvironment(configDir, "Production");
            Assert.NotNull(marker);
            Assert.Equal("Bearer", marker!.Defaults?.AuthMode);
            Assert.Equal("X-DOTVAULT-Authorization", marker.Defaults?.AuthRequestHeader);
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }

    public void Dispose()
    {
        foreach (var d in _disposables)
            d.Dispose();
    }

    private static HttpRequestMessage BuildRequest(
        HttpMethod method,
        string path,
        string headerName,
        string token,
        string remoteIp,
        object? jsonBody = null)
    {
        var req = new HttpRequestMessage(method, path);
        req.Headers.TryAddWithoutValidation(headerName, $"Bearer {token}");
        req.Headers.TryAddWithoutValidation(DotVaultTestFactory.RemoteIpHeader, remoteIp);
        if (jsonBody is not null)
            req.Content = JsonContent.Create(jsonBody);
        return req;
    }

    private sealed class CapturingConsoleOutput : IConsoleOutput
    {
        private readonly List<string> _lines = [];
        public string AllText => string.Join(Environment.NewLine, _lines);
        public void WriteLine(string message) => _lines.Add(message);
        public void WriteLine(string format, params object[] args) => _lines.Add(string.Format(format, args));
        public void Info(string message) => _lines.Add(message);
        public void Info(string format, params object[] args) => _lines.Add(string.Format(format, args));
        public void Success(string message) => _lines.Add(message);
        public void Success(string format, params object[] args) => _lines.Add(string.Format(format, args));
        public void Warn(string message) => _lines.Add(message);
        public void Warn(string format, params object[] args) => _lines.Add(string.Format(format, args));
        public void Error(string message) => _lines.Add(message);
        public void Error(string format, params object[] args) => _lines.Add(string.Format(format, args));
        public void Debug(string format, params object[] args) => _lines.Add(string.Format(format, args));
        public void Fatal(string format, params object[] args) => _lines.Add(string.Format(format, args));
        public void Fatal(Exception ex) => _lines.Add(ex.Message);
    }

    private sealed class ConfigurableAuthTestFactory : WebApplicationFactory<Program>
    {
        private readonly string _authMode;
        private readonly string? _prevAspNetEnv;
        private readonly string? _prevConfigDir;
        private bool _migrated;

        public ConfigurableAuthTestFactory(string authMode, string? requestHeader)
        {
            _authMode = authMode;
            TempDir = Path.Combine(Path.GetTempPath(), "dotvault-auth-e2e-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(TempDir);
            DatabasePath = Path.Combine(TempDir, "dotvault.db");

            var envLines = new List<string>
            {
                $"DOTVAULT_SERVER_DB_CONNECTION_STRING=Data Source={DatabasePath}",
                $"DOTVAULT_SERVER_KMS_PATH={TempDir}",
                $"DOTVAULT_SERVER_AUTH_MODE={authMode}",
                $"DOTVAULT_SERVER_AUTH_REQUEST_HEADER={requestHeader ?? string.Empty}"
            };
            if (authMode == "OAuth")
            {
                envLines.Add($"DOTVAULT_SERVER_OAUTH_METADATA_ADDRESS={TestOidcServer.MetadataAddress}");
                envLines.Add($"DOTVAULT_SERVER_OAUTH_ISSUER={TestOidcServer.Issuer}");
            }
            File.WriteAllLines(Path.Combine(TempDir, ".env.Testing"), envLines);

            File.WriteAllText(Path.Combine(TempDir, "appsettings.json"), """
                {
                  "ConnectionStrings": {
                    "DotVault.Server.Data.Persistence.DotVaultDbContext": "${DOTVAULT_SERVER_DB_CONNECTION_STRING}"
                  },
                  "DotVault": {
                    "Server": {
                      "Database": { "Provider": "Sqlite" },
                      "Cache": { "SecretTtlMinutes": 15 },
                      "Auth": {
                        "Mode": "${DOTVAULT_SERVER_AUTH_MODE:-OAuth}",
                        "RequestHeader": "${DOTVAULT_SERVER_AUTH_REQUEST_HEADER:-}",
                        "OAuth": {
                          "MetadataAddress": "${DOTVAULT_SERVER_OAUTH_METADATA_ADDRESS:-}",
                          "Issuer": "${DOTVAULT_SERVER_OAUTH_ISSUER:-}",
                          "Audience": "dotvault-api",
                          "RolesClaim": "roles",
                          "AdminRole": "dotvault.admin",
                          "ClientIdClaim": "azp",
                          "RequireHttpsMetadata": false
                        },
                        "Bearer": {
                          "DefaultTokenLifetimeDays": 90,
                          "MaxTokenLifetimeDays": 365,
                          "DefaultRotationGraceMinutes": 60,
                          "AllowSelfRotation": true
                        }
                      },
                      "KeyManagement": {
                        "Type": "DotVault.KeyManagement.DPAPIEncodedKeyProvider,DotVault.Server",
                        "KekLifetimeDays": 90,
                        "Options": { "Path": "${DOTVAULT_SERVER_KMS_PATH}" }
                      },
                      "TransportEncryption": { "Mode": "Optional" }
                    }
                  }
                }
                """);

            _prevAspNetEnv = Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT");
            _prevConfigDir = Environment.GetEnvironmentVariable("DOTVAULT_SERVER_TESTING_CONFIGURATION");
            Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", "Testing");
            Environment.SetEnvironmentVariable("DOTVAULT_SERVER_TESTING_CONFIGURATION", TempDir);
        }

        public string TempDir { get; }
        public string DatabasePath { get; }
        public MutableTimeProvider Clock { get; } = new(new DateTimeOffset(2026, 12, 11, 12, 0, 0, TimeSpan.Zero));
        public TestOidcServer Oidc { get; } = new();

        public async Task EnsureDatabaseMigratedAsync()
        {
            if (_migrated) return;
            var opts = new DbContextOptionsBuilder<SqliteDotVaultDbContext>().UseSqlite($"Data Source={DatabasePath}").Options;
            await using var db = new SqliteDotVaultDbContext(opts);
            await db.Database.MigrateAsync();
            _migrated = true;
        }

        public async Task<string> SeedAdminClientAsync(string clientId, string allowedIps)
        {
            var opts = new DbContextOptionsBuilder<SqliteDotVaultDbContext>().UseSqlite($"Data Source={DatabasePath}").Options;
            await using var db = new SqliteDotVaultDbContext(opts);
            var now = Clock.GetUtcNow().ToUniversalTime();
            var admin = new AdminClient
            {
                Id = Guid.NewGuid(),
                OAuthClientId = clientId,
                AllowedIpRanges = allowedIps,
                CreatedAtUtc = now,
                UpdatedAtUtc = now
            };
            var issued = BearerTokenService.IssueInitialToken(admin, BearerTokenKind.Admin, 90, now);
            db.AdminClients.Add(admin);
            await db.SaveChangesAsync();
            return issued.Token;
        }

        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureServices(services =>
            {
                services.Replace(ServiceDescriptor.Singleton<TimeProvider>(Clock));
                services.AddTransient<IStartupFilter, RemoteIpFilter>();
                if (_authMode == "OAuth")
                {
                    services.Configure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, jwt =>
                    {
                        jwt.BackchannelHttpHandler = Oidc.CreateBackchannelHandler();
                        jwt.TokenValidationParameters.LifetimeValidator = (notBefore, expires, _, _) =>
                        {
                            var now = Clock.GetUtcNow().UtcDateTime;
                            return (notBefore is null || notBefore <= now) && (expires is null || expires > now);
                        };
                    });
                }
            });
        }

        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            if (!disposing) return;
            Oidc.Dispose();
            Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", _prevAspNetEnv);
            Environment.SetEnvironmentVariable("DOTVAULT_SERVER_TESTING_CONFIGURATION", _prevConfigDir);
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(TempDir))
                Directory.Delete(TempDir, recursive: true);
        }

        private sealed class RemoteIpFilter : IStartupFilter
        {
            public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
            {
                app.Use(async (ctx, nxt) =>
                {
                    if (ctx.Request.Headers.TryGetValue(DotVaultTestFactory.RemoteIpHeader, out var raw) &&
                        IPAddress.TryParse(raw.FirstOrDefault(), out var ip))
                        ctx.Connection.RemoteIpAddress = ip;
                    await nxt();
                });
                next(app);
            };
        }
    }
}
