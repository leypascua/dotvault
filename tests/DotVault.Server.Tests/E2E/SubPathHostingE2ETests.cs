using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using DotVault.Server.Configuration;
using DotVault.Server.Features.AdminClients;
using DotVault.Server.Features.Clients;
using DotVault.Server.Features.Contexts;
using DotVault.Server.Features.Onboarding;
using DotVault.Server.Features.Secrets;
using DotVault.Server.Tests.TestSupport;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Xunit;

namespace DotVault.Server.Tests.E2E;

[Collection("ServerE2E")]
public sealed class SubPathHostingE2ETests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _dbPath;
    private readonly TestOidcServer _oidc = new();
    private readonly MutableTimeProvider _clock = new(new DateTimeOffset(2026, 12, 9, 12, 0, 0, TimeSpan.Zero));
    private readonly Dictionary<string, string?> _savedEnv = new(StringComparer.OrdinalIgnoreCase);

    public SubPathHostingE2ETests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "dotvault-subpath-e2e-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
        _dbPath = Path.Combine(_tempDir, "dotvault.db");

        SetEnv("ASPNETCORE_ENVIRONMENT", "Testing");
        SetEnv("DOTVAULT_SERVER_TESTING_CONFIGURATION", _tempDir);
    }

    [Fact]
    public async Task PathBaseSubPath_WorksEndToEndAcrossOnboardingSpaAndNormalModeLocations()
    {
        SetEnv("DOTVAULT_SERVER_PATH_BASE", "/DotVault");

        // Phase 1: Onboarding Mode under /DotVault
        using (var onboardingFactory = new SubPathTestFactory(_oidc, _clock, isOnboarding: true))
        {
            using var client = onboardingFactory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
            client.DefaultRequestHeaders.Add(DotVaultTestFactory.RemoteIpHeader, "10.50.0.10");

            var rootResp = await client.GetAsync("/DotVault/");
            Assert.Equal(HttpStatusCode.Redirect, rootResp.StatusCode);
            Assert.Equal("/DotVault/onboarding/", rootResp.Headers.Location?.OriginalString);

            var bareRootResp = await client.GetAsync("/DotVault");
            Assert.Equal(HttpStatusCode.Redirect, bareRootResp.StatusCode);
            Assert.Equal("/DotVault/onboarding/", bareRootResp.Headers.Location?.OriginalString);

            var noSlashOnboarding = await client.GetAsync("/DotVault/onboarding");
            Assert.Equal(HttpStatusCode.MovedPermanently, noSlashOnboarding.StatusCode);
            Assert.Equal("/DotVault/onboarding/", noSlashOnboarding.Headers.Location?.AbsolutePath);

            var spaResp = await client.GetAsync("/DotVault/onboarding/");
            Assert.Equal(HttpStatusCode.OK, spaResp.StatusCode);
            var html = await spaResp.Content.ReadAsStringAsync();
            Assert.Contains("DotVault Setup", html);
            Assert.DoesNotContain("\"/onboarding/assets/", html);
            Assert.Contains("\"./assets/", html);

            var jsMatch = System.Text.RegularExpressions.Regex.Match(html, @"src=""\./(assets/[^""]+\.js)""");
            Assert.True(jsMatch.Success);
            var jsResp = await client.GetAsync($"/DotVault/onboarding/{jsMatch.Groups[1].Value}");
            Assert.Equal(HttpStatusCode.OK, jsResp.StatusCode);

            var health = await client.GetFromJsonAsync<JsonElement>("/DotVault/health");
            Assert.Equal("Onboarding", health.GetProperty("status").GetString());

            var status = await client.GetFromJsonAsync<OnboardingStatusResponse>("/DotVault/api/onboarding/status");
            var setupToken = File.ReadAllText(status!.TokenFilePath!).Trim();
            client.DefaultRequestHeaders.Add(OnboardingTokenStore.TokenHeaderName, setupToken);

            var completeReq = new CompleteOnboardingRequest(
                new OnboardingDatabaseInput("Sqlite", $"Data Source={_dbPath}"),
                new OnboardingOAuthInput(TestOidcServer.MetadataAddress, TestOidcServer.Issuer, Audience: TestOidcServer.Audience),
                new OnboardingAdminClientInput("subpath-admin", "10.50.0.10/32"),
                new OnboardingAdvancedInput(PathBase: "/DotVault"));

            var completeResp = await client.PostAsJsonAsync("/DotVault/api/onboarding/complete", completeReq);
            Assert.Equal(HttpStatusCode.OK, completeResp.StatusCode);
        }

        // Clear process env var to prove DOTVAULT_SERVER_PATH_BASE persisted into .env.Testing drives Normal Mode
        SetEnv("DOTVAULT_SERVER_PATH_BASE", null);

        // Phase 2: Normal Mode under /DotVault
        using (var normalFactory = new SubPathTestFactory(_oidc, _clock, isOnboarding: false))
        {
            using var client = normalFactory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
            client.DefaultRequestHeaders.Add(DotVaultTestFactory.RemoteIpHeader, "10.50.0.10");

            var health = await client.GetFromJsonAsync<JsonElement>("/DotVault/health");
            Assert.Equal("Healthy", health.GetProperty("status").GetString());
            Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync("/DotVault/onboarding/")).StatusCode);

            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue(
                "Bearer", _oidc.MintToken(_clock, azp: "subpath-admin"));

            // Verify all four 201 Created Location headers prepend /DotVault
            var ctxResp = await client.PostAsJsonAsync("/DotVault/api/v1/contexts", new CreateContextRequest("Billing", "Billing app"));
            Assert.Equal(HttpStatusCode.Created, ctxResp.StatusCode);
            Assert.Equal("/DotVault/api/v1/contexts/Billing", ctxResp.Headers.Location?.OriginalString);

            var clientResp = await client.PostAsJsonAsync(
                "/DotVault/api/v1/contexts/Billing/clients",
                new UpsertClientRequest("billing-web", "10.50.0.20/32"));
            Assert.Equal(HttpStatusCode.Created, clientResp.StatusCode);
            Assert.Equal("/DotVault/api/v1/contexts/Billing/clients/billing-web", clientResp.Headers.Location?.OriginalString);

            var adminResp = await client.PostAsJsonAsync(
                "/DotVault/api/v1/admin-clients",
                new CreateAdminClientRequest("second-admin", "10.50.0.10/32", "Backup"));
            Assert.Equal(HttpStatusCode.Created, adminResp.StatusCode);
            Assert.Equal("/DotVault/api/v1/admin-clients/second-admin", adminResp.Headers.Location?.OriginalString);

            var secretResp = await client.PutAsJsonAsync(
                "/DotVault/api/v1/contexts/Billing/environments/Prod/secrets",
                new UpsertSecretRequest("/", "DbConn", "Server=db;"));
            Assert.Equal(HttpStatusCode.Created, secretResp.StatusCode);
            Assert.Equal(
                "/DotVault/api/v1/contexts/Billing/environments/Prod/secrets?path=%2F&key=DbConn",
                secretResp.Headers.Location?.OriginalString);

            var readSecret = await client.GetFromJsonAsync<SecretValueResponse>(secretResp.Headers.Location!.OriginalString);
            Assert.Equal("Server=db;", readSecret!.Value);
        }
    }

    [Fact]
    public async Task XForwardedPrefix_AppliesFromTrustedProxyOnlyInOnboardingAndNormalModes()
    {
        SetEnv("DOTVAULT_SERVER_FORWARDED_HEADERS_ENABLED", "true");
        SetEnv("DotVault__Server__Auth__ForwardedHeaders__KnownProxies__0", "10.99.0.1");

        // Phase 1: Onboarding Mode honors X-Forwarded-Prefix & X-Forwarded-For ONLY from KnownProxies
        using (var onboardingFactory = new SubPathTestFactory(_oidc, _clock, isOnboarding: true))
        {
            using var client = onboardingFactory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

            // Trusted proxy
            using var trustedRoot = new HttpRequestMessage(HttpMethod.Get, "/");
            trustedRoot.Headers.Add(DotVaultTestFactory.RemoteIpHeader, "10.99.0.1");
            trustedRoot.Headers.Add("X-Forwarded-Prefix", "/DotVault");
            trustedRoot.Headers.Add("X-Forwarded-For", "192.168.50.25");
            var trustedRootResp = await client.SendAsync(trustedRoot);
            Assert.Equal(HttpStatusCode.Redirect, trustedRootResp.StatusCode);
            Assert.Equal("/DotVault/onboarding/", trustedRootResp.Headers.Location?.OriginalString);

            using var trustedOnboardingNoSlash = new HttpRequestMessage(HttpMethod.Get, "/onboarding");
            trustedOnboardingNoSlash.Headers.Add(DotVaultTestFactory.RemoteIpHeader, "10.99.0.1");
            trustedOnboardingNoSlash.Headers.Add("X-Forwarded-Prefix", "/DotVault");
            var trustedOnboardingResp = await client.SendAsync(trustedOnboardingNoSlash);
            Assert.Equal(HttpStatusCode.MovedPermanently, trustedOnboardingResp.StatusCode);
            Assert.Equal("/DotVault/onboarding/", trustedOnboardingResp.Headers.Location?.AbsolutePath);

            using var trustedStatusReq = new HttpRequestMessage(HttpMethod.Get, "/api/onboarding/status");
            trustedStatusReq.Headers.Add(DotVaultTestFactory.RemoteIpHeader, "10.99.0.1");
            trustedStatusReq.Headers.Add("X-Forwarded-Prefix", "/DotVault");
            trustedStatusReq.Headers.Add("X-Forwarded-For", "192.168.50.25");
            var trustedStatusResp = await client.SendAsync(trustedStatusReq);
            var trustedStatus = await trustedStatusResp.Content.ReadFromJsonAsync<OnboardingStatusResponse>();
            Assert.Equal("192.168.50.25", trustedStatus!.CallerIp);

            // Untrusted sender -> must fail closed (ignore both X-Forwarded-Prefix and X-Forwarded-For)
            using var untrustedRoot = new HttpRequestMessage(HttpMethod.Get, "/");
            untrustedRoot.Headers.Add(DotVaultTestFactory.RemoteIpHeader, "10.99.0.99");
            untrustedRoot.Headers.Add("X-Forwarded-Prefix", "/Evil");
            untrustedRoot.Headers.Add("X-Forwarded-For", "1.2.3.4");
            var untrustedRootResp = await client.SendAsync(untrustedRoot);
            Assert.Equal(HttpStatusCode.Redirect, untrustedRootResp.StatusCode);
            Assert.Equal("/onboarding/", untrustedRootResp.Headers.Location?.OriginalString);

            using var untrustedStatusReq = new HttpRequestMessage(HttpMethod.Get, "/api/onboarding/status");
            untrustedStatusReq.Headers.Add(DotVaultTestFactory.RemoteIpHeader, "10.99.0.99");
            untrustedStatusReq.Headers.Add("X-Forwarded-For", "1.2.3.4");
            var untrustedStatusResp = await client.SendAsync(untrustedStatusReq);
            var untrustedStatus = await untrustedStatusResp.Content.ReadFromJsonAsync<OnboardingStatusResponse>();
            Assert.Equal("10.99.0.99", untrustedStatus!.CallerIp);

            // Complete onboarding with ForwardedHeaders persisted
            var setupToken = File.ReadAllText(trustedStatus.TokenFilePath!).Trim();
            using var completeReq = new HttpRequestMessage(HttpMethod.Post, "/api/onboarding/complete")
            {
                Content = JsonContent.Create(new CompleteOnboardingRequest(
                    new OnboardingDatabaseInput("Sqlite", $"Data Source={_dbPath}"),
                    new OnboardingOAuthInput(TestOidcServer.MetadataAddress, TestOidcServer.Issuer, Audience: TestOidcServer.Audience),
                    new OnboardingAdminClientInput("proxy-admin", "192.168.50.25/32"),
                    new OnboardingAdvancedInput(
                        ForwardedHeaders: new OnboardingForwardedHeadersInput(true, ["10.99.0.1"]))))
            };
            completeReq.Headers.Add(DotVaultTestFactory.RemoteIpHeader, "10.99.0.1");
            completeReq.Headers.Add("X-Forwarded-For", "192.168.50.25");
            completeReq.Headers.Add(OnboardingTokenStore.TokenHeaderName, setupToken);
            var completeResp = await client.SendAsync(completeReq);
            Assert.Equal(HttpStatusCode.OK, completeResp.StatusCode);
        }

        // Phase 2: Normal Mode honors X-Forwarded-Prefix from trusted proxy on 201 Created Location headers
        using (var normalFactory = new SubPathTestFactory(_oidc, _clock, isOnboarding: false))
        {
            using var client = normalFactory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
            using var req = new HttpRequestMessage(HttpMethod.Post, "/api/v1/contexts")
            {
                Content = JsonContent.Create(new CreateContextRequest("ProxyApp", null))
            };
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _oidc.MintToken(_clock, azp: "proxy-admin"));
            req.Headers.Add(DotVaultTestFactory.RemoteIpHeader, "10.99.0.1");
            req.Headers.Add("X-Forwarded-For", "192.168.50.25");
            req.Headers.Add("X-Forwarded-Prefix", "/DotVault");

            var resp = await client.SendAsync(req);
            Assert.Equal(HttpStatusCode.Created, resp.StatusCode);
            Assert.Equal("/DotVault/api/v1/contexts/ProxyApp", resp.Headers.Location?.OriginalString);
        }
    }

    public void Dispose()
    {
        _oidc.Dispose();
        foreach (var (key, value) in _savedEnv)
            Environment.SetEnvironmentVariable(key, value);

        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, recursive: true);
    }

    private void SetEnv(string key, string? value)
    {
        if (!_savedEnv.ContainsKey(key))
            _savedEnv[key] = Environment.GetEnvironmentVariable(key);
        Environment.SetEnvironmentVariable(key, value);
    }

    private sealed class SubPathTestFactory(TestOidcServer oidc, MutableTimeProvider clock, bool isOnboarding)
        : WebApplicationFactory<Program>
    {
        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment("Testing");
            builder.ConfigureServices(services =>
            {
                services.Replace(ServiceDescriptor.Singleton<TimeProvider>(clock));
                services.AddTransient<IStartupFilter, RemoteIpFilter>();

                if (isOnboarding)
                {
                    services.Replace(ServiceDescriptor.Singleton(new OnboardingShutdownTrigger(() => { })));
                    services.AddHttpClient(OnboardingOidcValidator.HttpClientName)
                        .ConfigurePrimaryHttpMessageHandler(() => oidc.CreateBackchannelHandler(clock));
                }
                else
                {
                    services.Configure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, jwt =>
                    {
                        jwt.BackchannelHttpHandler = oidc.CreateBackchannelHandler(clock);
                        jwt.TokenValidationParameters.LifetimeValidator = (notBefore, expires, _, _) =>
                        {
                            var now = clock.GetUtcNow().UtcDateTime;
                            return (notBefore is null || notBefore <= now) && (expires is null || expires > now);
                        };
                    });
                }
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
