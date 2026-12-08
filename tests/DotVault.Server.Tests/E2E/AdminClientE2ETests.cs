using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using DotVault.Server.Features.AdminClients;
using DotVault.Server.Features.Contexts;
using DotVault.Server.Features.Secrets;
using Xunit;

namespace DotVault.Server.Tests.E2E;

[Collection("ServerE2E")]
public sealed class AdminClientE2ETests : IClassFixture<DotVaultTestFactory>
{
    private readonly DotVaultTestFactory _factory;

    public AdminClientE2ETests(DotVaultTestFactory factory) => _factory = factory;

    [Fact]
    public async Task AdminClientCrudAndDualAdminAuthorizationWorkEndToEnd()
    {
        await _factory.EnsureDatabaseMigratedAsync();
        using var roleAdmin = CreateClient(_factory.Oidc.MintToken(_factory.Clock, roles: ["dotvault.admin"], azp: "role-admin"), "127.0.0.1");

        // Create first AdminClient via role-admin
        var createResp = await roleAdmin.PostAsJsonAsync(
            "/api/v1/admin-clients",
            new CreateAdminClientRequest("cli-admin-1", "10.90.0.0/16", "Primary CLI"));
        Assert.Equal(HttpStatusCode.Created, createResp.StatusCode);

        // Duplicate returns 409
        var dupResp = await roleAdmin.PostAsJsonAsync(
            "/api/v1/admin-clients",
            new CreateAdminClientRequest("cli-admin-1", "10.90.0.0/16"));
        Assert.Equal(HttpStatusCode.Conflict, dupResp.StatusCode);

        // Authenticate purely via AdminClient (NO AdminRole!) from allowed IP -> can manage contexts & read secrets
        using var adminClientAllowed = CreateClient(_factory.Oidc.MintToken(_factory.Clock, roles: null, azp: "cli-admin-1"), "10.90.1.5");
        var ctxResp = await adminClientAllowed.PostAsJsonAsync("/api/v1/contexts", new CreateContextRequest("AdminClientCtx", "Created by AdminClient"));
        Assert.Equal(HttpStatusCode.Created, ctxResp.StatusCode);

        var putSecret = await adminClientAllowed.PutAsJsonAsync(
            "/api/v1/contexts/AdminClientCtx/environments/Production/secrets",
            new UpsertSecretRequest("/", "TOKEN", "top-secret"));
        Assert.Equal(HttpStatusCode.Created, putSecret.StatusCode);

        var readSecret = await adminClientAllowed.GetFromJsonAsync<SecretValueResponse>(
            "/api/v1/contexts/AdminClientCtx/environments/Production/secrets?path=/&key=TOKEN");
        Assert.Equal("top-secret", readSecret!.Value);

        // Same AdminClient from disallowed IP -> 403 Forbidden on both admin & read endpoints
        using var adminClientBlocked = CreateClient(_factory.Oidc.MintToken(_factory.Clock, roles: null, azp: "cli-admin-1"), "172.16.0.9");
        Assert.Equal(HttpStatusCode.Forbidden, (await adminClientBlocked.GetAsync("/api/v1/admin-clients")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await adminClientBlocked.GetAsync("/api/v1/contexts/AdminClientCtx/environments/Production/secrets?path=/&key=TOKEN")).StatusCode);

        // Self-lockout guard: AdminClient alone cannot delete the last remaining AdminClient (409 Conflict)
        var selfDelete = await adminClientAllowed.DeleteAsync("/api/v1/admin-clients/cli-admin-1");
        Assert.Equal(HttpStatusCode.Conflict, selfDelete.StatusCode);

        // Update AllowedIpRanges + add second AdminClient + delete first
        var updateResp = await adminClientAllowed.PutAsJsonAsync(
            "/api/v1/admin-clients/cli-admin-1",
            new UpdateAdminClientRequest("10.90.0.0/16,127.0.0.1/32", "Updated"));
        Assert.Equal(HttpStatusCode.OK, updateResp.StatusCode);

        Assert.Equal(HttpStatusCode.Created, (await adminClientAllowed.PostAsJsonAsync(
            "/api/v1/admin-clients",
            new CreateAdminClientRequest("cli-admin-2", "127.0.0.1/32"))).StatusCode);

        var list = await adminClientAllowed.GetFromJsonAsync<AdminClientListResponse>("/api/v1/admin-clients");
        Assert.Equal(2, list!.Items.Count);

        Assert.Equal(HttpStatusCode.NoContent, (await adminClientAllowed.DeleteAsync("/api/v1/admin-clients/cli-admin-1")).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await roleAdmin.DeleteAsync("/api/v1/admin-clients/cli-admin-2")).StatusCode);
    }

    private HttpClient CreateClient(string token, string remoteIp)
    {
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        client.DefaultRequestHeaders.Add(DotVaultTestFactory.RemoteIpHeader, remoteIp);
        return client;
    }
}
