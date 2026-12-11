using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DotVault.Server.Crypto;
using DotVault.Server.Features.Contexts;
using DotVault.Server.Features.Secrets;
using Xunit;

namespace DotVault.Server.Tests.E2E;

[Collection("ServerE2E")]
public sealed class TransportEncryptionE2ETests
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    [Fact]
    public async Task OptionalMode_EncryptsReadsAndWritesWhenRequested_AndRejectsMalformedHeader()
    {
        using var factory = new DotVaultTestFactory("Optional");
        await factory.EnsureDatabaseMigratedAsync();
        using var client = factory.CreateClient();

        // Anonymous request to /api/v1/transport-key fails closed with 401
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/v1/transport-key")).StatusCode);

        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue(
            "Bearer", factory.Oidc.MintToken(factory.Clock, ["dotvault.admin"], azp: "admin-cli"));
        Assert.Equal(HttpStatusCode.Created,
            (await client.PostAsJsonAsync("/api/v1/contexts", new CreateContextRequest("WireApp", "Wire encryption test"))).StatusCode);

        // Fetch server public transport key
        var keyResp = await client.GetAsync("/api/v1/transport-key");
        Assert.Equal(HttpStatusCode.OK, keyResp.StatusCode);
        Assert.Contains("no-store", keyResp.Headers.CacheControl?.ToString() ?? string.Empty, StringComparison.OrdinalIgnoreCase);
        var transportKey = await keyResp.Content.ReadFromJsonAsync<TransportKeyResponse>(JsonOptions);
        Assert.NotNull(transportKey);

        // Encrypted PUT: raw wire payload must not contain the plaintext secret
        const string singleSecret = "top-secret-put-value-998877";
        var importedServerKey = WirePayloadCipher.ImportPublicJwk(transportKey!.Jwk);
        Assert.True(importedServerKey.IsSuccess);
        using var serverPublicKey = importedServerKey.Value;
        var putAad = WirePayloadCipher.BuildAad(WireTransportConstants.DirectionUpsertRequest, "WIREAPP", "PRODUCTION");
        var putEnvelope = WirePayloadCipher.EncryptBytes(
            serverPublicKey,
            JsonSerializer.SerializeToUtf8Bytes(new UpsertSecretRequest("/", "SINGLE_KEY", singleSecret), JsonOptions),
            putAad,
            transportKey.KeyId).Value;
        var putBody = JsonSerializer.Serialize(putEnvelope, JsonOptions);
        Assert.DoesNotContain(singleSecret, putBody, StringComparison.Ordinal);

        using var putRequest = new HttpRequestMessage(HttpMethod.Put, "/api/v1/contexts/WireApp/environments/Production/secrets")
        {
            Content = new StringContent(putBody, Encoding.UTF8, WireTransportConstants.EncryptedMediaType)
        };
        var putResp = await client.SendAsync(putRequest);
        Assert.Equal(HttpStatusCode.Created, putResp.StatusCode);

        // Encrypted POST /bulk
        const string bulkSecret = "top-secret-bulk-value-665544";
        var bulkAad = WirePayloadCipher.BuildAad(WireTransportConstants.DirectionBulkRequest, "WIREAPP", "PRODUCTION");
        var bulkEnvelope = WirePayloadCipher.EncryptBytes(
            serverPublicKey,
            JsonSerializer.SerializeToUtf8Bytes(
                new BulkPushSecretsRequest(new Dictionary<string, Dictionary<string, string>>
                {
                    ["/ConnectionStrings"] = new() { ["MainDb"] = bulkSecret }
                }),
                JsonOptions),
            bulkAad,
            transportKey.KeyId).Value;
        var bulkBody = JsonSerializer.Serialize(bulkEnvelope, JsonOptions);
        Assert.DoesNotContain(bulkSecret, bulkBody, StringComparison.Ordinal);

        using var bulkRequest = new HttpRequestMessage(HttpMethod.Post, "/api/v1/contexts/WireApp/environments/Production/secrets/bulk")
        {
            Content = new StringContent(bulkBody, Encoding.UTF8, WireTransportConstants.EncryptedMediaType)
        };
        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(bulkRequest)).StatusCode);

        // Encrypted GET single & path: raw wire response must not contain plaintext secrets
        using var clientRsa = RSA.Create(2048);
        var clientHeader = WirePayloadCipher.EncodePublicJwkHeader(clientRsa);

        using var getSingleReq = new HttpRequestMessage(HttpMethod.Get, "/api/v1/contexts/WireApp/environments/Production/secrets?path=/&key=SINGLE_KEY");
        getSingleReq.Headers.TryAddWithoutValidation(WireTransportConstants.ClientTransportKeyHeader, clientHeader);
        var getSingleResp = await client.SendAsync(getSingleReq);
        Assert.Equal(HttpStatusCode.OK, getSingleResp.StatusCode);
        Assert.Equal(WireTransportConstants.EncryptedMediaType, getSingleResp.Content.Headers.ContentType?.MediaType);
        var rawSingleBody = await getSingleResp.Content.ReadAsStringAsync();
        Assert.DoesNotContain(singleSecret, rawSingleBody, StringComparison.Ordinal);

        var decryptedSingleBytes = WirePayloadCipher.DecryptBytes(
            clientRsa,
            JsonSerializer.Deserialize<EncryptedWireEnvelope>(rawSingleBody, JsonOptions),
            WirePayloadCipher.BuildAad(WireTransportConstants.DirectionGetResponse, "WIREAPP", "PRODUCTION")).Value;
        var singleDto = JsonSerializer.Deserialize<SecretValueResponse>(decryptedSingleBytes, JsonOptions);
        Assert.Equal(singleSecret, singleDto!.Value);

        using var getPathReq = new HttpRequestMessage(HttpMethod.Get, "/api/v1/contexts/WireApp/environments/Production/secrets?path=/ConnectionStrings");
        getPathReq.Headers.TryAddWithoutValidation(WireTransportConstants.ClientTransportKeyHeader, clientHeader);
        var getPathResp = await client.SendAsync(getPathReq);
        Assert.Equal(HttpStatusCode.OK, getPathResp.StatusCode);
        var rawPathBody = await getPathResp.Content.ReadAsStringAsync();
        Assert.DoesNotContain(bulkSecret, rawPathBody, StringComparison.Ordinal);

        var decryptedPathBytes = WirePayloadCipher.DecryptBytes(
            clientRsa,
            JsonSerializer.Deserialize<EncryptedWireEnvelope>(rawPathBody, JsonOptions),
            WirePayloadCipher.BuildAad(WireTransportConstants.DirectionListResponse, "WIREAPP", "PRODUCTION")).Value;
        var pathDto = JsonSerializer.Deserialize<PathSecretsResponse>(decryptedPathBytes, JsonOptions);
        Assert.Equal(bulkSecret, pathDto!.Secrets["MainDb"].Value);

        // Malformed client key header fails closed even in Optional mode
        using var badHeaderReq = new HttpRequestMessage(HttpMethod.Get, "/api/v1/contexts/WireApp/environments/Production/secrets?path=/&key=SINGLE_KEY");
        badHeaderReq.Headers.TryAddWithoutValidation(WireTransportConstants.ClientTransportKeyHeader, "malformed-key");
        Assert.Equal(HttpStatusCode.BadRequest, (await client.SendAsync(badHeaderReq)).StatusCode);
    }

    [Fact]
    public async Task RequiredMode_RejectsPlaintextReadsAndWritesWithTransportEncryptionRequired()
    {
        using var factory = new DotVaultTestFactory("Required");
        await factory.EnsureDatabaseMigratedAsync();
        using var client = factory.CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue(
            "Bearer", factory.Oidc.MintToken(factory.Clock, ["dotvault.admin"], azp: "admin-cli"));

        Assert.Equal(HttpStatusCode.Created,
            (await client.PostAsJsonAsync("/api/v1/contexts", new CreateContextRequest("StrictApp", "Strict wire mode"))).StatusCode);

        // Plaintext PUT rejected
        var plainPut = await client.PutAsJsonAsync(
            "/api/v1/contexts/StrictApp/environments/Production/secrets",
            new UpsertSecretRequest("/", "K1", "V1"));
        Assert.Equal(HttpStatusCode.BadRequest, plainPut.StatusCode);
        Assert.Contains("TransportEncryptionRequired", await plainPut.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        // Plaintext POST /bulk rejected
        var plainBulk = await client.PostAsJsonAsync(
            "/api/v1/contexts/StrictApp/environments/Production/secrets/bulk",
            new BulkPushSecretsRequest(new Dictionary<string, Dictionary<string, string>> { ["/"] = new() { ["K1"] = "V1" } }));
        Assert.Equal(HttpStatusCode.BadRequest, plainBulk.StatusCode);
        Assert.Contains("TransportEncryptionRequired", await plainBulk.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        // Plaintext GET rejected (no X-DotVault-Transport-Key header)
        var plainGet = await client.GetAsync("/api/v1/contexts/StrictApp/environments/Production/secrets?path=/&key=K1");
        Assert.Equal(HttpStatusCode.BadRequest, plainGet.StatusCode);
        Assert.Contains("TransportEncryptionRequired", await plainGet.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        // Encrypted write + encrypted read succeed in Required mode
        var key = await client.GetFromJsonAsync<TransportKeyResponse>("/api/v1/transport-key", JsonOptions);
        var importedPub = WirePayloadCipher.ImportPublicJwk(key!.Jwk);
        Assert.True(importedPub.IsSuccess);
        using var serverPub = importedPub.Value;
        var putEnvelope = WirePayloadCipher.EncryptBytes(
            serverPub,
            JsonSerializer.SerializeToUtf8Bytes(new UpsertSecretRequest("/", "K1", "strict-secret-value"), JsonOptions),
            WirePayloadCipher.BuildAad(WireTransportConstants.DirectionUpsertRequest, "STRICTAPP", "PRODUCTION"),
            key.KeyId).Value;

        using var encPut = new HttpRequestMessage(HttpMethod.Put, "/api/v1/contexts/StrictApp/environments/Production/secrets")
        {
            Content = new StringContent(JsonSerializer.Serialize(putEnvelope, JsonOptions), Encoding.UTF8, WireTransportConstants.EncryptedMediaType)
        };
        Assert.Equal(HttpStatusCode.Created, (await client.SendAsync(encPut)).StatusCode);

        using var clientRsa = RSA.Create(2048);
        using var encGet = new HttpRequestMessage(HttpMethod.Get, "/api/v1/contexts/StrictApp/environments/Production/secrets?path=/&key=K1");
        encGet.Headers.TryAddWithoutValidation(WireTransportConstants.ClientTransportKeyHeader, WirePayloadCipher.EncodePublicJwkHeader(clientRsa));
        var encGetResp = await client.SendAsync(encGet);
        Assert.Equal(HttpStatusCode.OK, encGetResp.StatusCode);
        Assert.Equal(WireTransportConstants.EncryptedMediaType, encGetResp.Content.Headers.ContentType?.MediaType);
    }
}
