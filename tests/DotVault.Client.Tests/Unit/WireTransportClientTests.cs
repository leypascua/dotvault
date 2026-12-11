using System.Net;
using System.Text;
using DotVault.Client.Internal;
using DotVault.Client.Secrets;
using Xunit;

namespace DotVault.Client.Tests.Unit;

public sealed class WireTransportClientTests
{
    [Fact]
    public void WirePayloadCipher_RoundTripsAndRejectsTamperingOnCurrentRuntime()
    {
        using var rsa = WirePayloadCipher.CreateEphemeralRsa();
        var header = WirePayloadCipher.EncodePublicJwkHeader(rsa);
        using var importedPub = WirePayloadCipher.ImportPublicJwkFromHeader(header).GetValueOrThrow();

        var aad = WirePayloadCipher.BuildAad(WireTransportConstants.DirectionGetResponse, "APP", "PRODUCTION");
        var plaintext = Encoding.UTF8.GetBytes("""{"value":"client-wire-secret-42"}""");
        var envelope = WirePayloadCipher.EncryptBytes(importedPub, plaintext, aad).GetValueOrThrow();

        var decrypted = WirePayloadCipher.DecryptBytes(rsa, envelope, aad).GetValueOrThrow();
        Assert.Equal(plaintext, decrypted);

        var wrongAad = WirePayloadCipher.BuildAad(WireTransportConstants.DirectionListResponse, "APP", "PRODUCTION");
        Assert.True(WirePayloadCipher.DecryptBytes(rsa, envelope, wrongAad).IsFailure);

        var tamperedBytes = WirePayloadCipher.TryDecodeBase64Url(envelope.Ciphertext).GetValueOrThrow();
        tamperedBytes[0] ^= 0xFF;
        envelope.Ciphertext = WirePayloadCipher.EncodeBase64Url(tamperedBytes);
        Assert.True(WirePayloadCipher.DecryptBytes(rsa, envelope, aad).IsFailure);
    }

    [Fact]
    public async Task SecretsClient_FailsClosedOnUnencryptedResponseByDefault_AndAllowsOptOut()
    {
        const string plainJson =
            """{"context":"App","environment":"Production","path":"/","key":"API_KEY","value":"plain-secret","version":1,"updatedAtUtc":"2026-12-11T00:00:00Z"}""";

        using var handler = new StubHttpMessageHandler(
            (_, _) => Task.FromResult(StubHttpMessageHandler.JsonResponse(HttpStatusCode.OK, plainJson)),
            autoEncryptSecretResponses: false);

        using var strictClient = new DotVaultClient(new DotVaultClientSettingsBuilder()
            .WithHostUri("https://vault.test")
            .WithContext("App")
            .WithEnvironment("Production")
            .WithAccessToken("jwt-token")
            .WithHttpMessageHandler(handler)
            .Build());

        var ex = await Assert.ThrowsAsync<DotVaultException>(() =>
            strictClient.Secrets().GetAsync(new GetSecretOptions { SecretKey = "API_KEY" }));
        Assert.Equal("TransportEncryptionRequired", ex.ErrorCode);
        Assert.True(handler.Requests[0].Headers.Contains(WireTransportConstants.ClientTransportKeyHeader));

        using var optOutClient = new DotVaultClient(new DotVaultClientSettingsBuilder()
            .WithHostUri("https://vault.test")
            .WithContext("App")
            .WithEnvironment("Production")
            .WithAccessToken("jwt-token")
            .AllowPlaintextTransport()
            .WithHttpMessageHandler(handler)
            .Build());

        var secret = await optOutClient.Secrets().GetAsync(new GetSecretOptions { SecretKey = "API_KEY" });
        Assert.Equal("plain-secret", secret.Value);
    }

    [Fact]
    public async Task SecretsClient_RejectsTamperedEncryptedResponse()
    {
        using var handler = new StubHttpMessageHandler((req, _) =>
        {
            var keyHeader = req.Headers.GetValues(WireTransportConstants.ClientTransportKeyHeader).First();
            using var pub = WirePayloadCipher.ImportPublicJwkFromHeader(keyHeader).GetValueOrThrow();
            var aad = WirePayloadCipher.BuildAad(WireTransportConstants.DirectionGetResponse, "APP", "PRODUCTION");
            var env = WirePayloadCipher.EncryptBytes(pub, Encoding.UTF8.GetBytes("""{"value":"x"}"""), aad).GetValueOrThrow();
            var tagBytes = WirePayloadCipher.TryDecodeBase64Url(env.Tag).GetValueOrThrow();
            tagBytes[0] ^= 0x01;
            env.Tag = WirePayloadCipher.EncodeBase64Url(tagBytes);
            return Task.FromResult(StubHttpMessageHandler.EncryptedResponse(HttpStatusCode.OK, env));
        }, autoEncryptSecretResponses: false);

        using var client = new DotVaultClient(new DotVaultClientSettingsBuilder()
            .WithHostUri("https://vault.test")
            .WithContext("App")
            .WithEnvironment("Production")
            .WithAccessToken("jwt-token")
            .WithHttpMessageHandler(handler)
            .Build());

        var ex = await Assert.ThrowsAsync<DotVaultException>(() =>
            client.Secrets().GetAsync(new GetSecretOptions { SecretKey = "API_KEY" }));
        Assert.Equal("InvalidWireEnvelope", ex.ErrorCode);
    }
}
