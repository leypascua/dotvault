using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using DotVault.Server.Data.Persistence;
using DotVault.Server.Features.Contexts;
using DotVault.Server.Features.Onboarding;
using DotVault.Server.Features.Secrets;
using DotVault.Server.Tests.TestSupport;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Xunit;

namespace DotVault.Server.Tests.E2E;

[Collection("ServerE2E")]
public sealed class OnboardingE2ETests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _dbPath;
    private readonly string? _prevAspNetEnv;
    private readonly string? _prevConfigDir;
    private readonly TestOidcServer _oidc = new();
    private readonly MutableTimeProvider _clock = new(new DateTimeOffset(2026, 12, 8, 12, 0, 0, TimeSpan.Zero));

    public OnboardingE2ETests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "dotvault-onboard-e2e-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
        _dbPath = Path.Combine(_tempDir, "dotvault.db");

        _prevAspNetEnv = Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT");
        _prevConfigDir = Environment.GetEnvironmentVariable("DOTVAULT_SERVER_TESTING_CONFIGURATION");
        Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", "Testing");
        Environment.SetEnvironmentVariable("DOTVAULT_SERVER_TESTING_CONFIGURATION", _tempDir);
    }

    [Fact]
    public async Task FullOnboardingLifecycle_SecuresTokenEnforcesMigrationsWritesEnvAndLocksOutOnRestart()
    {
        var shutdownTriggered = 0;

        // Phase 1: Fresh boot enters Onboarding Mode
        using (var onboardingFactory = new OnboardingTestFactory(_oidc, _clock, () => Interlocked.Increment(ref shutdownTriggered)))
        {
            using var client = onboardingFactory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
            client.DefaultRequestHeaders.Add(DotVaultTestFactory.RemoteIpHeader, "10.50.0.10");

            // Root redirects to /onboarding/; /onboarding/ serves SPA with CSP when built; /health reports Onboarding; /api/v1/* is NOT mounted (404)
            var rootResp = await client.GetAsync("/");
            Assert.Equal(HttpStatusCode.Redirect, rootResp.StatusCode);
            Assert.Equal("/onboarding/", rootResp.Headers.Location?.OriginalString);

            var spaResp = await client.GetAsync("/onboarding/");
            Assert.Equal(HttpStatusCode.OK, spaResp.StatusCode);
            Assert.True(spaResp.Headers.Contains("Content-Security-Policy"));
            Assert.Equal("DENY", spaResp.Headers.GetValues("X-Frame-Options").Single());
            var spaHtml = await spaResp.Content.ReadAsStringAsync();
            Assert.Contains("DotVault Setup", spaHtml);

            var health = await client.GetFromJsonAsync<JsonElement>("/health");
            Assert.Equal("Onboarding", health.GetProperty("status").GetString());
            Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync("/api/v1/contexts")).StatusCode);

            var rawStatus = await client.GetFromJsonAsync<JsonElement>("/api/onboarding/status");
            var rawDefaults = rawStatus.GetProperty("defaults");
            Assert.Equal("dotvault-server", rawDefaults.GetProperty("oauthAudience").GetString());
            Assert.Equal("dotvault.Admin", rawDefaults.GetProperty("oauthAdminRole").GetString());
            Assert.Equal("roles", rawDefaults.GetProperty("oauthRolesClaim").GetString());
            Assert.Equal("", rawDefaults.GetProperty("oauthClientIdClaim").GetString());
            Assert.True(rawDefaults.GetProperty("oauthRequireHttpsMetadata").GetBoolean());

            var status = rawStatus.Deserialize<OnboardingStatusResponse>(new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
            Assert.Equal("Testing", status!.EnvironmentName);
            Assert.Equal(Path.GetFullPath(_tempDir), status.ConfigurationDirectory);
            Assert.True(Path.IsPathFullyQualified(status.ConfigurationDirectory));
            Assert.Equal("File", status.TokenSource);
            Assert.Equal($"Data Source={Path.Combine(Directory.GetCurrentDirectory(), "dotvault.db")}", status.Defaults.DefaultSqliteConnectionString);
            Assert.Equal("dotvault-server", status.Defaults.OAuthAudience);
            Assert.Equal("dotvault.Admin", status.Defaults.OAuthAdminRole);
            Assert.Equal("roles", status.Defaults.OAuthRolesClaim);
            Assert.NotNull(status.TokenFilePath);
            Assert.True(File.Exists(status.TokenFilePath));

            var setupToken = File.ReadAllText(status.TokenFilePath!).Trim();

            // Missing token -> 401
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.PostAsync("/api/onboarding/verify-token", null)).StatusCode);

            // Brute-force lockout from a different IP -> 429
            using var attacker = onboardingFactory.CreateClient();
            attacker.DefaultRequestHeaders.Add(DotVaultTestFactory.RemoteIpHeader, "192.168.99.99");
            attacker.DefaultRequestHeaders.Add(OnboardingTokenStore.TokenHeaderName, "wrong-token");
            for (var i = 0; i < OnboardingTokenStore.MaxFailedAttempts; i++)
                Assert.Equal(HttpStatusCode.Unauthorized, (await attacker.PostAsync("/api/onboarding/verify-token", null)).StatusCode);
            Assert.Equal(HttpStatusCode.TooManyRequests, (await attacker.PostAsync("/api/onboarding/verify-token", null)).StatusCode);

            // Valid token succeeds
            client.DefaultRequestHeaders.Add(OnboardingTokenStore.TokenHeaderName, setupToken);
            Assert.Equal(HttpStatusCode.OK, (await client.PostAsync("/api/onboarding/verify-token", null)).StatusCode);

            // :memory: SQLite connection string is rejected
            Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsJsonAsync(
                "/api/onboarding/test-database",
                new TestDatabaseRequest("Sqlite", "Data Source=:memory:"))).StatusCode);

            // Existing unmigrated SQLite DB -> schemaReady == false, willCreateOnInitialize == false & complete rejected with 400
            var existingUnmigratedPath = Path.Combine(_tempDir, "existing-unmigrated.db");
            File.WriteAllBytes(existingUnmigratedPath, []);
            var existingConnString = $"Data Source={existingUnmigratedPath}";
            var unmigrated = await (await client.PostAsJsonAsync(
                "/api/onboarding/test-database",
                new TestDatabaseRequest("Sqlite", existingConnString))).Content.ReadFromJsonAsync<TestDatabaseResponse>();
            Assert.True(unmigrated!.CanConnect);
            Assert.False(unmigrated.SchemaReady);
            Assert.False(unmigrated.WillCreateOnInitialize);
            Assert.NotEmpty(unmigrated.PendingMigrations);
            Assert.Contains("SqliteDotVaultDbContext", unmigrated.MigrationCommandHint);

            var unmigratedReq = new CompleteOnboardingRequest(
                new OnboardingDatabaseInput("Sqlite", existingConnString),
                new OnboardingOAuthInput(TestOidcServer.MetadataAddress, TestOidcServer.Issuer, RequireHttpsMetadata: false),
                new OnboardingAdminClientInput("bootstrap-admin-cli", "10.50.0.0/16", "Bootstrap admin"));
            Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsJsonAsync("/api/onboarding/complete", unmigratedReq)).StatusCode);

            // Non-existent SQLite DB -> willCreateOnInitialize == true -> created & migrated implicitly on Step 5 complete!
            var connString = $"Data Source={_dbPath}";
            Assert.False(File.Exists(_dbPath));
            var newSqlite = await (await client.PostAsJsonAsync(
                "/api/onboarding/test-database",
                new TestDatabaseRequest("Sqlite", connString))).Content.ReadFromJsonAsync<TestDatabaseResponse>();
            Assert.False(newSqlite!.CanConnect);
            Assert.False(newSqlite.SchemaReady);
            Assert.True(newSqlite.WillCreateOnInitialize);
            Assert.NotEmpty(newSqlite.PendingMigrations);
            Assert.False(File.Exists(_dbPath)); // probe must not create the file

            // Test OIDC discovery
            var oidcResp = await (await client.PostAsJsonAsync(
                "/api/onboarding/test-oauth",
                new TestOAuthRequest(TestOidcServer.MetadataAddress, RequireHttpsMetadata: false))).Content.ReadFromJsonAsync<TestOAuthResponse>();
            Assert.True(oidcResp!.Reachable);
            Assert.Equal(TestOidcServer.Issuer, oidcResp.Issuer);

            // Complete onboarding -> implicitly creates & migrates new SQLite DB, writes .env.Testing, deletes token, schedules shutdown
            var completeReq = new CompleteOnboardingRequest(
                new OnboardingDatabaseInput("Sqlite", connString),
                new OnboardingOAuthInput(
                    TestOidcServer.MetadataAddress,
                    TestOidcServer.Issuer,
                    Audience: TestOidcServer.Audience,
                    RequireHttpsMetadata: false),
                new OnboardingAdminClientInput("bootstrap-admin-cli", "10.50.0.0/16", "Bootstrap admin"));

            var completeResp = await client.PostAsJsonAsync("/api/onboarding/complete", completeReq);
            Assert.Equal(HttpStatusCode.OK, completeResp.StatusCode);
            Assert.True(File.Exists(_dbPath));
            var payload = await completeResp.Content.ReadFromJsonAsync<CompleteOnboardingResponse>();
            Assert.True(payload!.Initialized);
            Assert.True(File.Exists(payload.EnvFilePath));
            Assert.False(File.Exists(status.TokenFilePath));
            Assert.Equal(1, Volatile.Read(ref shutdownTriggered));

            // Second complete attempt immediately rejected with 409 Conflict
            Assert.Equal(HttpStatusCode.Conflict, (await client.PostAsJsonAsync("/api/onboarding/complete", completeReq)).StatusCode);
        }

        // Phase 2: Fresh boot against the initialized config dir runs in Normal Mode
        using var normalFactory = new NormalRestartTestFactory(_oidc, _clock);
        using var normalClient = normalFactory.CreateClient();
        normalClient.DefaultRequestHeaders.Add(DotVaultTestFactory.RemoteIpHeader, "10.50.0.10");

        var normalHealth = await normalClient.GetFromJsonAsync<JsonElement>("/health");
        Assert.Equal("Healthy", normalHealth.GetProperty("status").GetString());

        // Onboarding routes are completely gone (404)
        Assert.Equal(HttpStatusCode.NotFound, (await normalClient.GetAsync("/onboarding/")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await normalClient.GetAsync("/api/onboarding/status")).StatusCode);

        // Onboarded AdminClient (NO AdminRole!) can immediately create contexts & write/read secrets
        var adminJwt = _oidc.MintToken(_clock, roles: null, azp: "bootstrap-admin-cli");
        normalClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminJwt);

        Assert.Equal(HttpStatusCode.Created, (await normalClient.PostAsJsonAsync(
            "/api/v1/contexts", new CreateContextRequest("PostOnboardingApp", "Works!"))).StatusCode);
        Assert.Equal(HttpStatusCode.Created, (await normalClient.PutAsJsonAsync(
            "/api/v1/contexts/PostOnboardingApp/environments/Production/secrets",
            new UpsertSecretRequest("/", "HELLO", "world"))).StatusCode);

        var secret = await normalClient.GetFromJsonAsync<SecretValueResponse>(
            "/api/v1/contexts/PostOnboardingApp/environments/Production/secrets?path=/&key=HELLO");
        Assert.Equal("world", secret!.Value);
    }

    public void Dispose()
    {
        _oidc.Dispose();
        Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", _prevAspNetEnv);
        Environment.SetEnvironmentVariable("DOTVAULT_SERVER_TESTING_CONFIGURATION", _prevConfigDir);
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, recursive: true);
    }

    private sealed class OnboardingTestFactory(
        TestOidcServer oidc,
        MutableTimeProvider clock,
        Action onShutdown) : WebApplicationFactory<Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureServices(services =>
            {
                services.Replace(ServiceDescriptor.Singleton<TimeProvider>(clock));
                services.Replace(ServiceDescriptor.Singleton(new OnboardingShutdownTrigger(onShutdown)));
                services.AddTransient<IStartupFilter, RemoteIpFilter>();
                services.AddHttpClient(OnboardingOidcValidator.HttpClientName)
                    .ConfigurePrimaryHttpMessageHandler(oidc.CreateBackchannelHandler);
            });
        }
    }

    private sealed class NormalRestartTestFactory(
        TestOidcServer oidc,
        MutableTimeProvider clock) : WebApplicationFactory<Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureServices(services =>
            {
                services.Replace(ServiceDescriptor.Singleton<TimeProvider>(clock));
                services.AddTransient<IStartupFilter, RemoteIpFilter>();
                services.Configure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, jwt =>
                {
                    jwt.BackchannelHttpHandler = oidc.CreateBackchannelHandler();
                    jwt.TokenValidationParameters.LifetimeValidator = (notBefore, expires, _, _) =>
                    {
                        var now = clock.GetUtcNow().UtcDateTime;
                        return (notBefore is null || notBefore <= now) && (expires is null || expires > now);
                    };
                });
            });
        }
    }

    private sealed class RemoteIpFilter : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use(async (ctx, nextMiddleware) =>
            {
                var raw = ctx.Request.Headers[DotVaultTestFactory.RemoteIpHeader].FirstOrDefault();
                ctx.Connection.RemoteIpAddress = IPAddress.TryParse(raw, out var ip) ? ip : IPAddress.Loopback;
                await nextMiddleware();
            });
            next(app);
        };
    }
}
