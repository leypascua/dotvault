using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using DotVault.Server.Features.Clients;
using DotVault.Server.Features.Contexts;
using DotVault.Server.Features.Secrets;
using Xunit;

namespace DotVault.Server.Tests.E2E;

[Collection("ServerE2E")]
public sealed class DotVaultServerE2ETests : IClassFixture<DotVaultTestFactory>
{
    private readonly DotVaultTestFactory _factory;

    public DotVaultServerE2ETests(DotVaultTestFactory factory)
    {
        _factory = factory;
    }

    [Fact]
    public async Task HealthIsAnonymousAndProtectedEndpointsEnforceJwtAndAdminRole()
    {
        await _factory.EnsureDatabaseMigratedAsync();
        using var client = _factory.CreateClient();

        var health = await client.GetAsync("/health");
        Assert.Equal(HttpStatusCode.OK, health.StatusCode);

        var unauth = await client.GetAsync("/api/v1/contexts");
        Assert.Equal(HttpStatusCode.Unauthorized, unauth.StatusCode);

        SetBearer(client, _factory.Oidc.MintToken(_factory.Clock, roles: ["viewer"], azp: "some-app"));
        var nonAdmin = await client.GetAsync("/api/v1/contexts");
        Assert.Equal(HttpStatusCode.Forbidden, nonAdmin.StatusCode);
    }

    [Fact]
    public async Task ContextAndClientLifecycle_CreatesInspectsUpdatesAndDeletesCleanly()
    {
        await _factory.EnsureDatabaseMigratedAsync();
        using var client = CreateAdminClient();
        var ctxName = "CtxLifecycle." + Guid.NewGuid().ToString("N")[..8];

        var create = await client.PostAsJsonAsync("/api/v1/contexts", new CreateContextRequest(ctxName, "Primary ops"));
        Assert.Equal(HttpStatusCode.Created, create.StatusCode);

        var dup = await client.PostAsJsonAsync("/api/v1/contexts", new CreateContextRequest(ctxName.ToLowerInvariant(), null));
        Assert.Equal(HttpStatusCode.Conflict, dup.StatusCode);

        var badIp = await client.PostAsJsonAsync($"/api/v1/contexts/{ctxName}/clients", new UpsertClientRequest("svc-a", "bad-cidr"));
        Assert.Equal(HttpStatusCode.BadRequest, badIp.StatusCode);

        var addClient = await client.PostAsJsonAsync($"/api/v1/contexts/{ctxName}/clients", new UpsertClientRequest("svc-a", "10.0.0.0/24"));
        Assert.Equal(HttpStatusCode.Created, addClient.StatusCode);

        var updateClient = await client.PostAsJsonAsync($"/api/v1/contexts/{ctxName}/clients", new UpsertClientRequest("svc-a", "10.0.0.0/24,192.168.1.5"));
        Assert.Equal(HttpStatusCode.OK, updateClient.StatusCode);

        var detail = await client.GetFromJsonAsync<ContextDetailDto>($"/api/v1/contexts/{ctxName}");
        Assert.NotNull(detail);
        Assert.Single(detail!.Clients);
        Assert.Equal("10.0.0.0/24,192.168.1.5", detail.Clients[0].AllowedIpRanges);

        Assert.Equal(HttpStatusCode.NoContent, (await client.DeleteAsync($"/api/v1/contexts/{ctxName}/clients/svc-a")).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await client.DeleteAsync($"/api/v1/contexts/{ctxName}")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync($"/api/v1/contexts/{ctxName}")).StatusCode);
    }

    [Fact]
    public async Task SecretVersioningBulkPushSoftDeleteRecoverAndPurge_FollowKeyVaultLifecycle()
    {
        await _factory.EnsureDatabaseMigratedAsync();
        using var client = CreateAdminClient();
        var ctxName = "SecretsFlow." + Guid.NewGuid().ToString("N")[..8];
        await client.PostAsJsonAsync("/api/v1/contexts", new CreateContextRequest(ctxName, null));

        // Upsert v1 -> v2 (write response must not echo plaintext)
        var putV1 = await client.PutAsJsonAsync($"/api/v1/contexts/{ctxName}/environments/Production/secrets",
            new UpsertSecretRequest("/", "API_URL", "https://v1.example"));
        Assert.Equal(HttpStatusCode.Created, putV1.StatusCode);
        Assert.DoesNotContain("https://v1.example", await putV1.Content.ReadAsStringAsync());

        var putV2 = await client.PutAsJsonAsync($"/api/v1/contexts/{ctxName}/environments/Production/secrets",
            new UpsertSecretRequest("/", "API_URL", "https://v2.example"));
        Assert.Equal(HttpStatusCode.OK, putV2.StatusCode);

        // Read latest and explicit historical version 1
        var latest = await client.GetFromJsonAsync<SecretValueResponse>($"/api/v1/contexts/{ctxName}/environments/Production/secrets?path=/&key=API_URL");
        Assert.Equal("https://v2.example", latest!.Value);
        Assert.Equal(2, latest.Version);

        var v1 = await client.GetFromJsonAsync<SecretValueResponse>($"/api/v1/contexts/{ctxName}/environments/Production/secrets?path=/&key=API_URL&version=1");
        Assert.Equal("https://v1.example", v1!.Value);
        Assert.Equal(1, v1.Version);

        // Bulk push matching cli-commands.md secrets.json shape
        var bulk = await client.PostAsJsonAsync($"/api/v1/contexts/{ctxName}/environments/Production/secrets/bulk",
            new BulkPushSecretsRequest(new()
            {
                ["/"] = new() { ["API_URL"] = "https://v3.example" },
                ["/ConnectionStrings"] = new() { ["OpsBackendDatabase"] = "Server=(local);Database=ops;" }
            }));
        Assert.Equal(HttpStatusCode.OK, bulk.StatusCode);

        var connPath = await client.GetFromJsonAsync<PathSecretsResponse>($"/api/v1/contexts/{ctxName}/environments/Production/secrets?path=/ConnectionStrings");
        Assert.Equal("Server=(local);Database=ops;", connPath!.Secrets["OpsBackendDatabase"].Value);

        // Active secret cannot be purged
        Assert.Equal(HttpStatusCode.Conflict,
            (await client.DeleteAsync($"/api/v1/contexts/{ctxName}/environments/Production/secrets/purge?path=/&key=API_URL")).StatusCode);

        // Soft-delete -> 404 on read, 409 on upsert & atomic bulk rollback
        Assert.Equal(HttpStatusCode.NoContent,
            (await client.DeleteAsync($"/api/v1/contexts/{ctxName}/environments/Production/secrets?path=/&key=API_URL")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound,
            (await client.GetAsync($"/api/v1/contexts/{ctxName}/environments/Production/secrets?path=/&key=API_URL")).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict,
            (await client.PutAsJsonAsync($"/api/v1/contexts/{ctxName}/environments/Production/secrets", new UpsertSecretRequest("/", "API_URL", "blocked"))).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict,
            (await client.PostAsJsonAsync($"/api/v1/contexts/{ctxName}/environments/Production/secrets/bulk",
                new BulkPushSecretsRequest(new()
                {
                    ["/"] = new() { ["NEW_UNCOMMITTED"] = "should-rollback", ["API_URL"] = "conflict" }
                }))).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound,
            (await client.GetAsync($"/api/v1/contexts/{ctxName}/environments/Production/secrets?path=/&key=NEW_UNCOMMITTED")).StatusCode);

        // Recover restores access; soft-delete + purge permanently removes secret
        Assert.Equal(HttpStatusCode.OK,
            (await client.PostAsJsonAsync($"/api/v1/contexts/{ctxName}/environments/Production/secrets/recover", new RecoverSecretRequest("/", "API_URL"))).StatusCode);
        var recovered = await client.GetFromJsonAsync<SecretValueResponse>($"/api/v1/contexts/{ctxName}/environments/Production/secrets?path=/&key=API_URL");
        Assert.Equal("https://v3.example", recovered!.Value);

        Assert.Equal(HttpStatusCode.NoContent,
            (await client.DeleteAsync($"/api/v1/contexts/{ctxName}/environments/Production/secrets?path=/&key=API_URL")).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent,
            (await client.DeleteAsync($"/api/v1/contexts/{ctxName}/environments/Production/secrets/purge?path=/&key=API_URL")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound,
            (await client.GetAsync($"/api/v1/contexts/{ctxName}/environments/Production/secrets/versions?path=/&key=API_URL")).StatusCode);
    }

    [Fact]
    public async Task IdempotentUpsertAndBulkPush_SkipsUnchangedUnderActiveKek_AndCreatesNewVersionWhenKekExpires()
    {
        await _factory.EnsureDatabaseMigratedAsync();
        using var client = CreateAdminClient();
        var ctxName = "IdempotentPush." + Guid.NewGuid().ToString("N")[..8];
        await client.PostAsJsonAsync("/api/v1/contexts", new CreateContextRequest(ctxName, null));

        // 1. Initial PUT creates v1; identical PUT under active KEK is a no-op (stays v1)
        var createResp = await client.PutAsJsonAsync($"/api/v1/contexts/{ctxName}/environments/Production/secrets",
            new UpsertSecretRequest("/", "API_URL", "https://same.example"));
        Assert.Equal(HttpStatusCode.Created, createResp.StatusCode);
        var created = await createResp.Content.ReadFromJsonAsync<SecretWriteResponse>();
        Assert.Equal(1, created!.Version);
        Assert.Equal(SecretWriteStatuses.Created, created.Status);

        var repeatPut = await client.PutAsJsonAsync($"/api/v1/contexts/{ctxName}/environments/Production/secrets",
            new UpsertSecretRequest("/", "API_URL", "https://same.example"));
        Assert.Equal(HttpStatusCode.OK, repeatPut.StatusCode);
        var unchangedPut = await repeatPut.Content.ReadFromJsonAsync<SecretWriteResponse>();
        Assert.Equal(1, unchangedPut!.Version);
        Assert.Equal(SecretWriteStatuses.Unchanged, unchangedPut.Status);

        var versionsAfterNoop = await client.GetFromJsonAsync<SecretVersionsResponse>(
            $"/api/v1/contexts/{ctxName}/environments/Production/secrets/versions?path=/&key=API_URL");
        Assert.Single(versionsAfterNoop!.Versions);
        var initialKekId = versionsAfterNoop.Versions[0].KekId;

        // 2. Bulk push with 1 unchanged + 1 new secret only writes the new secret
        var bulkMixed = await client.PostAsJsonAsync($"/api/v1/contexts/{ctxName}/environments/Production/secrets/bulk",
            new BulkPushSecretsRequest(new()
            {
                ["/"] = new() { ["API_URL"] = "https://same.example", ["DB_PASS"] = "initial-pass" }
            }));
        Assert.Equal(HttpStatusCode.OK, bulkMixed.StatusCode);
        var mixedDto = await bulkMixed.Content.ReadFromJsonAsync<BulkPushSecretsResponse>();
        Assert.Equal(1, mixedDto!.UpdatedCount);
        Assert.Equal(1, mixedDto.UnchangedCount);
        Assert.Contains(mixedDto.Items, i => i.Key == "API_URL" && i.Version == 1 && i.Status == SecretWriteStatuses.Unchanged);
        Assert.Contains(mixedDto.Items, i => i.Key == "DB_PASS" && i.Version == 1 && i.Status == SecretWriteStatuses.Created);

        // 3. Bulk push with all unchanged secrets writes 0 versions
        var bulkNoop = await client.PostAsJsonAsync($"/api/v1/contexts/{ctxName}/environments/Production/secrets/bulk",
            new BulkPushSecretsRequest(new()
            {
                ["/"] = new() { ["API_URL"] = "https://same.example", ["DB_PASS"] = "initial-pass" }
            }));
        var noopDto = await bulkNoop.Content.ReadFromJsonAsync<BulkPushSecretsResponse>();
        Assert.Equal(0, noopDto!.UpdatedCount);
        Assert.Equal(2, noopDto.UnchangedCount);

        // 4. Bulk push modifying only API_URL bumps API_URL to v2 and leaves DB_PASS at v1
        var bulkPartial = await client.PostAsJsonAsync($"/api/v1/contexts/{ctxName}/environments/Production/secrets/bulk",
            new BulkPushSecretsRequest(new()
            {
                ["/"] = new() { ["API_URL"] = "https://changed.example", ["DB_PASS"] = "initial-pass" }
            }));
        var partialDto = await bulkPartial.Content.ReadFromJsonAsync<BulkPushSecretsResponse>();
        Assert.Equal(1, partialDto!.UpdatedCount);
        Assert.Equal(1, partialDto.UnchangedCount);
        Assert.Contains(partialDto.Items, i => i.Key == "API_URL" && i.Version == 2 && i.Status == SecretWriteStatuses.Updated);
        Assert.Contains(partialDto.Items, i => i.Key == "DB_PASS" && i.Version == 1 && i.Status == SecretWriteStatuses.Unchanged);

        // 5. Advance clock past 90-day KEK lifetime: identical PUT inserts a new version under the new KEK
        _factory.Clock.Advance(TimeSpan.FromDays(91));
        SetBearer(client, _factory.Oidc.MintToken(_factory.Clock, roles: ["dotvault.admin"], azp: "admin-cli"));

        var rotatedPutResp = await client.PutAsJsonAsync($"/api/v1/contexts/{ctxName}/environments/Production/secrets",
            new UpsertSecretRequest("/", "API_URL", "https://changed.example"));
        Assert.Equal(HttpStatusCode.OK, rotatedPutResp.StatusCode);
        var rotatedPut = await rotatedPutResp.Content.ReadFromJsonAsync<SecretWriteResponse>();
        Assert.Equal(3, rotatedPut!.Version);
        Assert.Equal(SecretWriteStatuses.Rotated, rotatedPut.Status);

        var apiVersionsAfterRotation = await client.GetFromJsonAsync<SecretVersionsResponse>(
            $"/api/v1/contexts/{ctxName}/environments/Production/secrets/versions?path=/&key=API_URL");
        Assert.Equal(3, apiVersionsAfterRotation!.Versions.Count);
        var rotatedKekId = apiVersionsAfterRotation.Versions[2].KekId;
        Assert.NotEqual(initialKekId, rotatedKekId);

        // 6. Bulk push with identical values: API_URL is already on the new KEK (Unchanged), DB_PASS is on expired KEK (Rotated -> v2)
        var bulkAfterRotation = await client.PostAsJsonAsync($"/api/v1/contexts/{ctxName}/environments/Production/secrets/bulk",
            new BulkPushSecretsRequest(new()
            {
                ["/"] = new() { ["API_URL"] = "https://changed.example", ["DB_PASS"] = "initial-pass" }
            }));
        var rotatedBulkDto = await bulkAfterRotation.Content.ReadFromJsonAsync<BulkPushSecretsResponse>();
        Assert.Equal(1, rotatedBulkDto!.UpdatedCount);
        Assert.Equal(1, rotatedBulkDto.UnchangedCount);
        Assert.Contains(rotatedBulkDto.Items, i => i.Key == "API_URL" && i.Version == 3 && i.Status == SecretWriteStatuses.Unchanged);
        Assert.Contains(rotatedBulkDto.Items, i => i.Key == "DB_PASS" && i.Version == 2 && i.Status == SecretWriteStatuses.Rotated);

        var dbVersionsAfterRotation = await client.GetFromJsonAsync<SecretVersionsResponse>(
            $"/api/v1/contexts/{ctxName}/environments/Production/secrets/versions?path=/&key=DB_PASS");
        Assert.Equal(2, dbVersionsAfterRotation!.Versions.Count);
        Assert.Equal(rotatedKekId, dbVersionsAfterRotation.Versions[1].KekId);

        var dbValue = await client.GetFromJsonAsync<SecretValueResponse>(
            $"/api/v1/contexts/{ctxName}/environments/Production/secrets?path=/&key=DB_PASS");
        Assert.Equal("initial-pass", dbValue!.Value);
        Assert.Equal(2, dbValue.Version);
    }

    [Fact]
    public async Task DpapiKekRotationAndCaching_LazilyRewrapsDekAfter90DaysAndInvalidatesOnWrite()
    {
        await _factory.EnsureDatabaseMigratedAsync();
        Assert.True(File.Exists(_factory.KeysDatabasePath));
        using var client = CreateAdminClient();
        var ctxName = "KekRotation." + Guid.NewGuid().ToString("N")[..8];
        await client.PostAsJsonAsync("/api/v1/contexts", new CreateContextRequest(ctxName, null));

        // Write v1 & read (warms cache)
        await client.PutAsJsonAsync($"/api/v1/contexts/{ctxName}/environments/Production/secrets",
            new UpsertSecretRequest("/", "TOKEN", "value-v1"));
        var firstRead = await client.GetFromJsonAsync<SecretValueResponse>($"/api/v1/contexts/{ctxName}/environments/Production/secrets?path=/&key=TOKEN");
        Assert.Equal("value-v1", firstRead!.Value);

        // Update to v2 must immediately invalidate cache
        await client.PutAsJsonAsync($"/api/v1/contexts/{ctxName}/environments/Production/secrets",
            new UpsertSecretRequest("/", "TOKEN", "value-v2"));
        var secondRead = await client.GetFromJsonAsync<SecretValueResponse>($"/api/v1/contexts/{ctxName}/environments/Production/secrets?path=/&key=TOKEN");
        Assert.Equal("value-v2", secondRead!.Value);
        Assert.Equal(2, secondRead.Version);

        var versionsBefore = await client.GetFromJsonAsync<SecretVersionsResponse>(
            $"/api/v1/contexts/{ctxName}/environments/Production/secrets/versions?path=/&key=TOKEN");
        var initialKekId = versionsBefore!.Versions[1].KekId;
        Assert.Null(versionsBefore.Versions[1].RewrappedAtUtc);

        // Advance clock by 91 days -> KEK #1 expires; mint fresh admin token at new clock
        _factory.Clock.Advance(TimeSpan.FromDays(91));
        SetBearer(client, _factory.Oidc.MintToken(_factory.Clock, roles: ["dotvault.admin"], azp: "admin-cli"));

        // Reading latest triggers cache miss + KEK #2 creation + synchronous DEK re-wrap before returning value
        var afterRotationRead = await client.GetFromJsonAsync<SecretValueResponse>(
            $"/api/v1/contexts/{ctxName}/environments/Production/secrets?path=/&key=TOKEN");
        Assert.Equal("value-v2", afterRotationRead!.Value);

        var versionsAfter = await client.GetFromJsonAsync<SecretVersionsResponse>(
            $"/api/v1/contexts/{ctxName}/environments/Production/secrets/versions?path=/&key=TOKEN");
        var newKekId = versionsAfter!.Versions[1].KekId;
        Assert.NotEqual(initialKekId, newKekId);
        Assert.NotNull(versionsAfter.Versions[1].RewrappedAtUtc);
        Assert.Equal(initialKekId, versionsAfter.Versions[0].KekId);

        // Reading historical v1 also unwraps via retained KEK #1 and lazily re-wraps to KEK #2
        var historicalRead = await client.GetFromJsonAsync<SecretValueResponse>(
            $"/api/v1/contexts/{ctxName}/environments/Production/secrets?path=/&key=TOKEN&version=1");
        Assert.Equal("value-v1", historicalRead!.Value);

        var versionsFinal = await client.GetFromJsonAsync<SecretVersionsResponse>(
            $"/api/v1/contexts/{ctxName}/environments/Production/secrets/versions?path=/&key=TOKEN");
        Assert.Equal(newKekId, versionsFinal!.Versions[0].KekId);
        Assert.NotNull(versionsFinal.Versions[0].RewrappedAtUtc);
    }

    [Fact]
    public async Task RuntimeSecretReads_EnforceRegisteredClientIdAndIpCidrAllowlist()
    {
        await _factory.EnsureDatabaseMigratedAsync();
        using var admin = CreateAdminClient();
        var ctxName = "ClientAcl." + Guid.NewGuid().ToString("N")[..8];
        await admin.PostAsJsonAsync("/api/v1/contexts", new CreateContextRequest(ctxName, null));
        await admin.PostAsJsonAsync($"/api/v1/contexts/{ctxName}/clients",
            new UpsertClientRequest("ops-backend", "10.0.0.0/24,192.168.50.10"));
        await admin.PutAsJsonAsync($"/api/v1/contexts/{ctxName}/environments/Production/secrets",
            new UpsertSecretRequest("/ConnectionStrings", "MainDb", "Server=prod;"));

        using var appClient = _factory.CreateClient();

        // Allowed client + CIDR match -> 200 (single key and path listing)
        SetBearer(appClient, _factory.Oidc.MintToken(_factory.Clock, azp: "ops-backend"));
        SetRemoteIp(appClient, "10.0.0.42");
        var single = await appClient.GetFromJsonAsync<SecretValueResponse>(
            $"/api/v1/contexts/{ctxName}/environments/Production/secrets?path=/ConnectionStrings&key=MainDb");
        Assert.Equal("Server=prod;", single!.Value);

        var pathList = await appClient.GetFromJsonAsync<PathSecretsResponse>(
            $"/api/v1/contexts/{ctxName}/environments/Production/secrets?path=/ConnectionStrings");
        Assert.Equal("Server=prod;", pathList!.Secrets["MainDb"].Value);

        // Fallback client_id claim + IPv4-mapped IPv6 -> 200
        SetBearer(appClient, _factory.Oidc.MintToken(_factory.Clock, clientId: "ops-backend"));
        SetRemoteIp(appClient, "::ffff:192.168.50.10");
        Assert.Equal(HttpStatusCode.OK,
            (await appClient.GetAsync($"/api/v1/contexts/{ctxName}/environments/Production/secrets?path=/ConnectionStrings&key=MainDb")).StatusCode);

        // Disallowed IP -> 403
        SetRemoteIp(appClient, "172.16.0.5");
        Assert.Equal(HttpStatusCode.Forbidden,
            (await appClient.GetAsync($"/api/v1/contexts/{ctxName}/environments/Production/secrets?path=/ConnectionStrings&key=MainDb")).StatusCode);

        // Unregistered client -> 403
        SetBearer(appClient, _factory.Oidc.MintToken(_factory.Clock, azp: "rogue-service"));
        SetRemoteIp(appClient, "10.0.0.42");
        Assert.Equal(HttpStatusCode.Forbidden,
            (await appClient.GetAsync($"/api/v1/contexts/{ctxName}/environments/Production/secrets?path=/ConnectionStrings&key=MainDb")).StatusCode);

        // Non-existent context for non-admin -> 403 (no context enumeration)
        Assert.Equal(HttpStatusCode.Forbidden,
            (await appClient.GetAsync("/api/v1/contexts/DoesNotExist/environments/Production/secrets?path=/&key=K")).StatusCode);
    }

    private HttpClient CreateAdminClient()
    {
        var client = _factory.CreateClient();
        SetBearer(client, _factory.Oidc.MintToken(_factory.Clock, roles: ["dotvault.admin"], azp: "admin-cli"));
        return client;
    }

    private static void SetBearer(HttpClient client, string token) =>
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

    private static void SetRemoteIp(HttpClient client, string ip)
    {
        client.DefaultRequestHeaders.Remove(DotVaultTestFactory.RemoteIpHeader);
        client.DefaultRequestHeaders.Add(DotVaultTestFactory.RemoteIpHeader, ip);
    }
}
