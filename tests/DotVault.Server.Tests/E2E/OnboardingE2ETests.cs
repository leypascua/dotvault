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
    public async Task FullOnboardingLifecycle_WithDiagnosticsCredentialsAndInitialContext_WorksEndToEnd()
    {
        var shutdownTriggered = 0;

        // Phase 1: Fresh boot enters Onboarding Mode
        using (var onboardingFactory = new OnboardingTestFactory(_oidc, _clock, () => Interlocked.Increment(ref shutdownTriggered)))
        {
            using var client = onboardingFactory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
            client.DefaultRequestHeaders.Add(DotVaultTestFactory.RemoteIpHeader, "10.50.0.10");

            // Root redirects to /onboarding/; /onboarding/ serves SPA with CSP; /health reports Onboarding; /api/v1/* is NOT mounted (404)
            var rootResp = await client.GetAsync("/");
            Assert.Equal(HttpStatusCode.Redirect, rootResp.StatusCode);
            Assert.Equal("/onboarding/", rootResp.Headers.Location?.OriginalString);

            var spaResp = await client.GetAsync("/onboarding/");
            Assert.Equal(HttpStatusCode.OK, spaResp.StatusCode);
            Assert.True(spaResp.Headers.Contains("Content-Security-Policy"));
            Assert.Equal("DENY", spaResp.Headers.GetValues("X-Frame-Options").Single());
            Assert.Contains("DotVault Setup", await spaResp.Content.ReadAsStringAsync());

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
            Assert.Equal($"Data Source={Path.Combine(status.ConfigurationDirectory, "dotvault.db")}", status.Defaults.DefaultSqliteConnectionString);
            Assert.NotNull(status.TokenFilePath);
            Assert.True(File.Exists(status.TokenFilePath));

            var setupToken = File.ReadAllText(status.TokenFilePath!).Trim();

            // Missing token -> 401; brute-force -> 429
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.PostAsync("/api/onboarding/verify-token", null)).StatusCode);
            using var attacker = onboardingFactory.CreateClient();
            attacker.DefaultRequestHeaders.Add(DotVaultTestFactory.RemoteIpHeader, "192.168.99.99");
            attacker.DefaultRequestHeaders.Add(OnboardingTokenStore.TokenHeaderName, "wrong-token");
            for (var i = 0; i < OnboardingTokenStore.MaxFailedAttempts; i++)
                Assert.Equal(HttpStatusCode.Unauthorized, (await attacker.PostAsync("/api/onboarding/verify-token", null)).StatusCode);
            Assert.Equal(HttpStatusCode.TooManyRequests, (await attacker.PostAsync("/api/onboarding/verify-token", null)).StatusCode);

            // Valid token succeeds
            client.DefaultRequestHeaders.Add(OnboardingTokenStore.TokenHeaderName, setupToken);
            Assert.Equal(HttpStatusCode.OK, (await client.PostAsync("/api/onboarding/verify-token", null)).StatusCode);

            // :memory: SQLite rejected with 400
            Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsJsonAsync(
                "/api/onboarding/test-database",
                new TestDatabaseRequest("Sqlite", "Data Source=:memory:"))).StatusCode);

            // Existing non-empty unmigrated SQLite DB -> warning diagnostic + complete rejected with 400
            var existingUnmigratedPath = Path.Combine(_tempDir, "existing-unmigrated.db");
            var existingConnString = $"Data Source={existingUnmigratedPath}";
            await using (var existingConn = new SqliteConnection(existingConnString))
            {
                await existingConn.OpenAsync();
                await using var cmd = existingConn.CreateCommand();
                cmd.CommandText = "CREATE TABLE LegacyPlaceholder (Id INTEGER PRIMARY KEY);";
                await cmd.ExecuteNonQueryAsync();
            }

            var unmigrated = await (await client.PostAsJsonAsync(
                "/api/onboarding/test-database",
                new TestDatabaseRequest("Sqlite", existingConnString))).Content.ReadFromJsonAsync<TestDatabaseResponse>();
            Assert.True(unmigrated!.CanConnect);
            Assert.False(unmigrated.SchemaReady);
            Assert.False(unmigrated.WillCreateOnInitialize);
            Assert.NotEmpty(unmigrated.PendingMigrations);
            Assert.Contains("DotVault.Server database migrate --provider Sqlite", unmigrated.MigrationCommandHint);
            Assert.Contains(unmigrated.Diagnostics, d => d.Severity == DiagnosticSeverity.Warning && d.Code == "DatabaseMigrationsPending" && !string.IsNullOrWhiteSpace(d.Remediation));

            var unmigratedReq = new CompleteOnboardingRequest(
                new OnboardingDatabaseInput("Sqlite", existingConnString),
                new OnboardingOAuthInput(TestOidcServer.MetadataAddress, TestOidcServer.Issuer, RequireHttpsMetadata: false),
                new OnboardingAdminClientInput("bootstrap-admin-cli", "10.50.0.0/16", "Bootstrap admin"));
            Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsJsonAsync("/api/onboarding/complete", unmigratedReq)).StatusCode);

            // Empty 0-byte SQLite file -> treated as uninitialized (willCreateOnInitialize == true)
            var emptySqlitePath = Path.Combine(_tempDir, "empty.db");
            File.WriteAllBytes(emptySqlitePath, []);
            var emptySqlite = await (await client.PostAsJsonAsync(
                "/api/onboarding/test-database",
                new TestDatabaseRequest("Sqlite", $"Data Source={emptySqlitePath}"))).Content.ReadFromJsonAsync<TestDatabaseResponse>();
            Assert.True(emptySqlite!.WillCreateOnInitialize);
            Assert.Contains(emptySqlite.Diagnostics, d => d.Code == "SqliteWillInitialize" && d.Severity == DiagnosticSeverity.Info);

            // Non-existent SQLite DB under a non-existent nested directory -> willCreateOnInitialize == true and directory created on complete
            var nestedDbPath = Path.Combine(_tempDir, "nested", "data", "dotvault.db");
            var connString = $"Data Source={nestedDbPath}";
            Assert.False(Directory.Exists(Path.GetDirectoryName(nestedDbPath)));
            var newSqlite = await (await client.PostAsJsonAsync(
                "/api/onboarding/test-database",
                new TestDatabaseRequest("Sqlite", connString))).Content.ReadFromJsonAsync<TestDatabaseResponse>();
            Assert.False(newSqlite!.CanConnect);
            Assert.False(newSqlite.SchemaReady);
            Assert.True(newSqlite.WillCreateOnInitialize);
            Assert.NotEmpty(newSqlite.PendingMigrations);
            Assert.Contains(newSqlite.Diagnostics, d => d.Code == "SqliteWillInitialize" && d.Severity == DiagnosticSeverity.Info);
            Assert.False(File.Exists(nestedDbPath)); // probe must not create file
            Assert.False(Directory.Exists(Path.GetDirectoryName(nestedDbPath))); // probe must not create directory

            // Test OIDC discovery + live JWKS verification + issuer mismatch warning
            var oidcResp = await (await client.PostAsJsonAsync(
                "/api/onboarding/test-oauth",
                new TestOAuthRequest(TestOidcServer.MetadataAddress, RequireHttpsMetadata: true, ExpectedIssuer: TestOidcServer.Issuer + "/"))).Content.ReadFromJsonAsync<TestOAuthResponse>();
            Assert.True(oidcResp!.Reachable);
            Assert.True(oidcResp.JwksReachable);
            Assert.Equal(1, oidcResp.SigningKeyCount);
            Assert.Equal(TestOidcServer.Issuer, oidcResp.Issuer);
            Assert.Equal(TestOidcServer.TokenAddress, oidcResp.TokenEndpoint);
            Assert.Contains(oidcResp.Diagnostics, d => d.Code == "OAuthJwksVerified" && d.Severity == DiagnosticSeverity.Success);
            Assert.Contains(oidcResp.Diagnostics, d => d.Code == "OAuthIssuerAdjusted" && d.Severity == DiagnosticSeverity.Warning);

            // Live client credential diagnostics: bad secret -> invalid_client with remediation
            var oauthInput = new OnboardingOAuthInput(
                TestOidcServer.MetadataAddress, TestOidcServer.Issuer, Audience: TestOidcServer.Audience, RequireHttpsMetadata: true);
            var badSecret = await (await client.PostAsJsonAsync(
                "/api/onboarding/test-client-credentials",
                new TestClientCredentialsRequest(oauthInput, "bootstrap-admin-cli", "wrong-secret", "10.50.0.0/16", "Admin")))
                .Content.ReadFromJsonAsync<TestClientCredentialsResponse>();
            Assert.False(badSecret!.OverallPassed);
            Assert.False(badSecret.TokenAcquired);
            Assert.Contains(badSecret.Diagnostics, d => d.Code == "OAuthInvalidClient" && d.Severity == DiagnosticSeverity.Error && !string.IsNullOrWhiteSpace(d.Remediation));

            // Live client credential diagnostics: wrong audience -> JwtAudienceMismatch
            var badAud = await (await client.PostAsJsonAsync(
                "/api/onboarding/test-client-credentials",
                new TestClientCredentialsRequest(oauthInput, "bootstrap-admin-cli", TestOidcServer.ValidTestSecret, "10.50.0.0/16", "Admin", Scope: "wrong-aud")))
                .Content.ReadFromJsonAsync<TestClientCredentialsResponse>();
            Assert.False(badAud!.OverallPassed);
            Assert.True(badAud.SignatureValid);
            Assert.False(badAud.AudienceValid);
            Assert.Contains(badAud.Diagnostics, d => d.Code == "JwtAudienceMismatch" && d.Severity == DiagnosticSeverity.Error);

            // Live client credential diagnostics: client ID mismatch -> JwtClientIdMismatch
            var badClientClaim = await (await client.PostAsJsonAsync(
                "/api/onboarding/test-client-credentials",
                new TestClientCredentialsRequest(oauthInput, "bootstrap-admin-cli", TestOidcServer.ValidTestSecret, "10.50.0.0/16", "Admin", Scope: "wrong-client-claim")))
                .Content.ReadFromJsonAsync<TestClientCredentialsResponse>();
            Assert.False(badClientClaim!.OverallPassed);
            Assert.False(badClientClaim.ClientIdMatched);
            Assert.Contains(badClientClaim.Diagnostics, d => d.Code == "JwtClientIdMismatch" && d.Severity == DiagnosticSeverity.Error);

            // Live client credential diagnostics: valid credentials, caller IP outside allowlist -> passes with warning
            var ipWarn = await (await client.PostAsJsonAsync(
                "/api/onboarding/test-client-credentials",
                new TestClientCredentialsRequest(oauthInput, "billing-worker", TestOidcServer.ValidTestSecret, "10.60.0.0/16", "ContextClient")))
                .Content.ReadFromJsonAsync<TestClientCredentialsResponse>();
            Assert.True(ipWarn!.OverallPassed);
            Assert.False(ipWarn.IpAllowedForCaller);
            Assert.Contains(ipWarn.Diagnostics, d => d.Code == "CallerIpNotInAllowlist" && d.Severity == DiagnosticSeverity.Warning);

            // Live client credential diagnostics: full green Admin pass with AdminRole info
            var fullPass = await (await client.PostAsJsonAsync(
                "/api/onboarding/test-client-credentials",
                new TestClientCredentialsRequest(oauthInput, "bootstrap-admin-cli", TestOidcServer.ValidTestSecret, "10.50.0.0/16", "Admin", Scope: "with-admin-role")))
                .Content.ReadFromJsonAsync<TestClientCredentialsResponse>();
            Assert.True(fullPass!.OverallPassed);
            Assert.True(fullPass.TokenAcquired);
            Assert.True(fullPass.SignatureValid);
            Assert.True(fullPass.AudienceValid);
            Assert.True(fullPass.ClientIdMatched);
            Assert.True(fullPass.IpAllowedForCaller);
            Assert.True(fullPass.HasAdminRole);

            // Duplicate client IDs in InitialContext rejected with 400 (token remains valid)
            var dupCtxReq = new CompleteOnboardingRequest(
                new OnboardingDatabaseInput("Sqlite", connString),
                oauthInput,
                new OnboardingAdminClientInput("bootstrap-admin-cli", "10.50.0.0/16", "Bootstrap admin"),
                InitialContext: new OnboardingContextInput("billing-api", "Billing", [
                    new OnboardingContextClientInput("billing-web", "10.50.0.0/16"),
                    new OnboardingContextClientInput("billing-web", "10.60.0.0/16")
                ]));
            Assert.Equal(HttpStatusCode.BadRequest, (await client.PostAsJsonAsync("/api/onboarding/complete", dupCtxReq)).StatusCode);

            // Complete onboarding WITH initial context + 2 runtime clients -> 200 OK
            var completeReq = new CompleteOnboardingRequest(
                new OnboardingDatabaseInput("Sqlite", connString),
                oauthInput,
                new OnboardingAdminClientInput("bootstrap-admin-cli", "10.50.0.0/16", "Bootstrap admin"),
                InitialContext: new OnboardingContextInput("billing-api", "Billing secrets", [
                    new OnboardingContextClientInput("billing-web", "10.50.0.0/16"),
                    new OnboardingContextClientInput("billing-worker", "10.60.0.0/16")
                ]));

            var completeResp = await client.PostAsJsonAsync("/api/onboarding/complete", completeReq);
            Assert.Equal(HttpStatusCode.OK, completeResp.StatusCode);
            Assert.True(File.Exists(nestedDbPath));
            var payload = await completeResp.Content.ReadFromJsonAsync<CompleteOnboardingResponse>();
            Assert.True(payload!.Initialized);
            Assert.Equal("billing-api", payload.InitialContextName);
            Assert.Equal(2, payload.InitialContextClientCount);
            Assert.NotNull(payload.ExecutedSteps);
            Assert.Equal(4, payload.ExecutedSteps!.Count);
            Assert.All(payload.ExecutedSteps, s => Assert.Equal(DiagnosticSeverity.Success, s.Status));
            Assert.True(File.Exists(payload.EnvFilePath));
            Assert.False(File.Exists(status.TokenFilePath));
            Assert.Equal(1, Volatile.Read(ref shutdownTriggered));

            // Second complete attempt immediately rejected with 409 Conflict
            Assert.Equal(HttpStatusCode.Conflict, (await client.PostAsJsonAsync("/api/onboarding/complete", completeReq)).StatusCode);
        }

        // Phase 2: Restart in Normal Mode
        using var normalFactory = new NormalRestartTestFactory(_oidc, _clock);
        using var adminClient = normalFactory.CreateClient();
        adminClient.DefaultRequestHeaders.Add(DotVaultTestFactory.RemoteIpHeader, "10.50.0.10");

        var normalHealth = await adminClient.GetFromJsonAsync<JsonElement>("/health");
        Assert.Equal("Healthy", normalHealth.GetProperty("status").GetString());

        // Onboarding routes are completely gone (404)
        Assert.Equal(HttpStatusCode.NotFound, (await adminClient.GetAsync("/onboarding/")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await adminClient.GetAsync("/api/onboarding/status")).StatusCode);

        // Onboarded AdminClient sees the seeded context & clients and writes a secret
        var adminJwt = _oidc.MintToken(_clock, roles: null, azp: "bootstrap-admin-cli");
        adminClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminJwt);

        var ctxDetail = await adminClient.GetFromJsonAsync<ContextDetailDto>("/api/v1/contexts/billing-api");
        Assert.Equal("billing-api", ctxDetail!.Name);
        Assert.Equal(2, ctxDetail.Clients.Count);

        Assert.Equal(HttpStatusCode.Created, (await adminClient.PutAsJsonAsync(
            "/api/v1/contexts/billing-api/environments/Production/secrets",
            new UpsertSecretRequest("/", "DB_PASS", "s3cr3t"))).StatusCode);

        // Onboarded ContextClient 'billing-web' reads secret immediately from allowed IP (10.50.0.10)
        using var webClient = normalFactory.CreateClient();
        webClient.DefaultRequestHeaders.Add(DotVaultTestFactory.RemoteIpHeader, "10.50.0.10");
        webClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", _oidc.MintToken(_clock, azp: "billing-web"));
        var readBack = await webClient.GetFromJsonAsync<SecretValueResponse>(
            "/api/v1/contexts/billing-api/environments/Production/secrets?path=/&key=DB_PASS");
        Assert.Equal("s3cr3t", readBack!.Value);

        // Onboarded ContextClient 'billing-worker' is rejected (403) from 10.50.0.10, allowed (200) from 10.60.0.5
        using var workerBlocked = normalFactory.CreateClient();
        workerBlocked.DefaultRequestHeaders.Add(DotVaultTestFactory.RemoteIpHeader, "10.50.0.10");
        workerBlocked.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", _oidc.MintToken(_clock, azp: "billing-worker"));
        Assert.Equal(HttpStatusCode.Forbidden, (await workerBlocked.GetAsync(
            "/api/v1/contexts/billing-api/environments/Production/secrets?path=/&key=DB_PASS")).StatusCode);

        using var workerAllowed = normalFactory.CreateClient();
        workerAllowed.DefaultRequestHeaders.Add(DotVaultTestFactory.RemoteIpHeader, "10.60.0.5");
        workerAllowed.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", _oidc.MintToken(_clock, azp: "billing-worker"));
        var workerSecret = await workerAllowed.GetFromJsonAsync<SecretValueResponse>(
            "/api/v1/contexts/billing-api/environments/Production/secrets?path=/&key=DB_PASS");
        Assert.Equal("s3cr3t", workerSecret!.Value);
    }

    [Fact]
    public async Task Onboarding_WithSkippedContextOrPreExistingContextUpsert_SucceedsIdempotently()
    {
        var connString = $"Data Source={_dbPath}";
        var opts = new DbContextOptionsBuilder<SqliteDotVaultDbContext>().UseSqlite(connString).Options;
        await using (var db = new SqliteDotVaultDbContext(opts))
        {
            await db.Database.MigrateAsync();
            await db.UpsertContextAsync("ExistingApp", "EXISTINGAPP", "Pre-existing", _clock.GetUtcNow().ToUniversalTime());
            await db.SaveChangesAsync();
        }

        using var factory = new OnboardingTestFactory(_oidc, _clock, () => { });
        using var client = factory.CreateClient();
        var status = await client.GetFromJsonAsync<OnboardingStatusResponse>("/api/onboarding/status");
        var setupToken = File.ReadAllText(status!.TokenFilePath!).Trim();
        client.DefaultRequestHeaders.Add(OnboardingTokenStore.TokenHeaderName, setupToken);

        // Probe reports existingContextCount == 1 and info diagnostic
        var probe = await (await client.PostAsJsonAsync(
            "/api/onboarding/test-database",
            new TestDatabaseRequest("Sqlite", connString))).Content.ReadFromJsonAsync<TestDatabaseResponse>();
        Assert.True(probe!.SchemaReady);
        Assert.Equal(1, probe.ExistingContextCount);
        Assert.Contains(probe.Diagnostics, d => d.Code == "ExistingDataDetected" && d.Severity == DiagnosticSeverity.Info);

        // Upserting into ExistingApp (case-insensitive normalized name) succeeds idempotently
        var completeReq = new CompleteOnboardingRequest(
            new OnboardingDatabaseInput("Sqlite", connString),
            new OnboardingOAuthInput(TestOidcServer.MetadataAddress, TestOidcServer.Issuer, Audience: TestOidcServer.Audience),
            new OnboardingAdminClientInput("admin-1", "127.0.0.1/32"),
            InitialContext: new OnboardingContextInput("existingapp", null, [new OnboardingContextClientInput("existing-web", "127.0.0.1/32")]));

        var resp = await client.PostAsJsonAsync("/api/onboarding/complete", completeReq);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        var payload = await resp.Content.ReadFromJsonAsync<CompleteOnboardingResponse>();
        Assert.Equal("existingapp", payload!.InitialContextName);
        Assert.Equal(1, payload.InitialContextClientCount);

        await using (var verifyDb = new SqliteDotVaultDbContext(opts))
        {
            var ctx = await verifyDb.FindContextWithClientsAsync("EXISTINGAPP");
            Assert.NotNull(ctx);
            Assert.Equal("Pre-existing", ctx!.Description); // preserved when new description is null
            var clientEntity = Assert.Single(ctx.Clients);
            Assert.Equal("existing-web", clientEntity.OAuthClientId);
        }
    }

    [Fact]
    public async Task Onboarding_WithNullInitialContext_SkipsContextSeedingCleanly()
    {
        var connString = $"Data Source={_dbPath}";
        using var factory = new OnboardingTestFactory(_oidc, _clock, () => { });
        using var client = factory.CreateClient();
        var status = await client.GetFromJsonAsync<OnboardingStatusResponse>("/api/onboarding/status");
        var setupToken = File.ReadAllText(status!.TokenFilePath!).Trim();
        client.DefaultRequestHeaders.Add(OnboardingTokenStore.TokenHeaderName, setupToken);

        var completeReq = new CompleteOnboardingRequest(
            new OnboardingDatabaseInput("Sqlite", connString),
            new OnboardingOAuthInput(TestOidcServer.MetadataAddress, TestOidcServer.Issuer, Audience: TestOidcServer.Audience),
            new OnboardingAdminClientInput("admin-only", "127.0.0.1/32"),
            InitialContext: null);

        var resp = await client.PostAsJsonAsync("/api/onboarding/complete", completeReq);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        var payload = await resp.Content.ReadFromJsonAsync<CompleteOnboardingResponse>();
        Assert.Null(payload!.InitialContextName);
        Assert.Equal(0, payload.InitialContextClientCount);

        var opts = new DbContextOptionsBuilder<SqliteDotVaultDbContext>().UseSqlite(connString).Options;
        await using var verifyDb = new SqliteDotVaultDbContext(opts);
        Assert.Equal(0, await verifyDb.CountContextsAsync());
        Assert.Equal(1, await verifyDb.CountAdminClientsAsync());
    }

    [Fact]
    public async Task Onboarding_UnpreparedHost_OffersOnlySqliteAndRejectsSqlServerFailClosed()
    {
        using var factory = new OnboardingTestFactory(_oidc, _clock, () => { });
        using var client = factory.CreateClient();

        var status = await client.GetFromJsonAsync<OnboardingStatusResponse>("/api/onboarding/status");
        Assert.NotNull(status);
        Assert.Equal(["Sqlite"], status!.AllowedDatabaseProviders);
        Assert.False(status.DatabaseProviderLocked);
        Assert.False(status.Preparation.IsPrepared);

        var setupToken = File.ReadAllText(status.TokenFilePath!).Trim();
        client.DefaultRequestHeaders.Add(OnboardingTokenStore.TokenHeaderName, setupToken);

        var testResp = await client.PostAsJsonAsync(
            "/api/onboarding/test-database",
            new TestDatabaseRequest("SqlServer", "Server=localhost;Database=DotVault;Trusted_Connection=True;"));
        Assert.Equal(HttpStatusCode.BadRequest, testResp.StatusCode);
        var testProblem = await testResp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("SqlServerRequiresCliInstall", testProblem.GetProperty("errorCode").GetString());

        var completeResp = await client.PostAsJsonAsync(
            "/api/onboarding/complete",
            new CompleteOnboardingRequest(
                new OnboardingDatabaseInput("SqlServer", "Server=localhost;Database=DotVault;Trusted_Connection=True;"),
                new OnboardingOAuthInput(TestOidcServer.MetadataAddress, TestOidcServer.Issuer),
                new OnboardingAdminClientInput("admin-1", "127.0.0.1/32")));
        Assert.Equal(HttpStatusCode.BadRequest, completeResp.StatusCode);
        var completeProblem = await completeResp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("SqlServerRequiresCliInstall", completeProblem.GetProperty("errorCode").GetString());
    }

    [Fact]
    public async Task Onboarding_PreparedForSqlServer_LocksProviderToSqlServerAndExposesNonSecretPrefills()
    {
        DotVault.Server.Configuration.InstallationPreparationStore.Write(_tempDir, new(
            DotVault.Server.Configuration.InstallationPreparationStore.CurrentSchemaVersion,
            "Testing",
            "SqlServer",
            _clock.GetUtcNow().ToUniversalTime(),
            ["20261208103213_InitialCreate", "20261208114253_AddAdminClients"],
            new(TestOidcServer.MetadataAddress, TestOidcServer.Issuer, false, Path.Combine(_tempDir, "kms"), "/DotVault", true)));

        using var factory = new OnboardingTestFactory(_oidc, _clock, () => { });
        using var client = factory.CreateClient();

        var status = await client.GetFromJsonAsync<OnboardingStatusResponse>("/api/onboarding/status");
        Assert.NotNull(status);
        Assert.Equal(["SqlServer"], status!.AllowedDatabaseProviders);
        Assert.True(status.DatabaseProviderLocked);
        Assert.Equal("SqlServer", status.Defaults.DatabaseProvider);
        Assert.True(status.Preparation.IsPrepared);
        Assert.Equal(TestOidcServer.MetadataAddress, status.Preparation.Defaults?.OAuthMetadataAddress);
        Assert.Equal("/DotVault", status.Preparation.Defaults?.PathBase);

        var setupToken = File.ReadAllText(status.TokenFilePath!).Trim();
        client.DefaultRequestHeaders.Add(OnboardingTokenStore.TokenHeaderName, setupToken);

        // Sqlite is rejected while locked to SqlServer
        var testResp = await client.PostAsJsonAsync(
            "/api/onboarding/test-database",
            new TestDatabaseRequest("Sqlite", $"Data Source={_dbPath}"));
        Assert.Equal(HttpStatusCode.BadRequest, testResp.StatusCode);
        var problem = await testResp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("DatabaseProviderLocked", problem.GetProperty("errorCode").GetString());
    }

    [Fact]
    public async Task Onboarding_PreparedForSqlite_DeletesPreparationMarkerOnCompletion()
    {
        var connString = $"Data Source={_dbPath}";
        var opts = new DbContextOptionsBuilder<SqliteDotVaultDbContext>().UseSqlite(connString).Options;
        await using (var db = new SqliteDotVaultDbContext(opts))
            await db.Database.MigrateAsync();

        DotVault.Server.Configuration.InstallationPreparationStore.Write(_tempDir, new(
            DotVault.Server.Configuration.InstallationPreparationStore.CurrentSchemaVersion,
            "Testing",
            "Sqlite",
            _clock.GetUtcNow().ToUniversalTime(),
            ["20261208103208_InitialCreate", "20261208114248_AddAdminClients"],
            null));

        using var factory = new OnboardingTestFactory(_oidc, _clock, () => { });
        using var client = factory.CreateClient();
        var status = await client.GetFromJsonAsync<OnboardingStatusResponse>("/api/onboarding/status");
        var setupToken = File.ReadAllText(status!.TokenFilePath!).Trim();
        client.DefaultRequestHeaders.Add(OnboardingTokenStore.TokenHeaderName, setupToken);

        var resp = await client.PostAsJsonAsync(
            "/api/onboarding/complete",
            new CompleteOnboardingRequest(
                new OnboardingDatabaseInput("Sqlite", connString),
                new OnboardingOAuthInput(TestOidcServer.MetadataAddress, TestOidcServer.Issuer, Audience: TestOidcServer.Audience),
                new OnboardingAdminClientInput("admin-prepared", "127.0.0.1/32")));
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        Assert.False(File.Exists(DotVault.Server.Configuration.InstallationPreparationStore.GetMarkerPath(_tempDir)));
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
                    .ConfigurePrimaryHttpMessageHandler(() => oidc.CreateBackchannelHandler(clock));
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
                    jwt.BackchannelHttpHandler = oidc.CreateBackchannelHandler(clock);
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
