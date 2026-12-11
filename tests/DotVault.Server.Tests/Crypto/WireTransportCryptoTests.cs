using System.Security.Cryptography;
using System.Text;
using DotVault.Server.Crypto;
using DotVault.Server.Tests.TestSupport;
using Xunit;

namespace DotVault.Server.Tests.Crypto;

public sealed class WireTransportCryptoTests
{
    [Fact]
    public void EncryptAndDecrypt_RoundTripsWithJwkAndRejectsTampering()
    {
        using var recipient = RSA.Create(2048);
        var header = WirePayloadCipher.EncodePublicJwkHeader(recipient);
        var imported = WirePayloadCipher.ImportPublicJwkFromHeader(header);
        Assert.True(imported.IsSuccess);
        using var publicRsa = imported.Value;

        var aad = WirePayloadCipher.BuildAad(WireTransportConstants.DirectionGetResponse, "APP", "PRODUCTION");
        var plaintext = Encoding.UTF8.GetBytes("""{"value":"super-secret-value-123"}""");
        var encrypted = WirePayloadCipher.EncryptBytes(publicRsa, plaintext, aad, keyId: "tk_1");
        Assert.True(encrypted.IsSuccess);

        var decrypted = WirePayloadCipher.DecryptBytes(recipient, encrypted.Value, aad);
        Assert.True(decrypted.IsSuccess);
        Assert.Equal(plaintext, decrypted.Value);

        var wrongAad = WirePayloadCipher.BuildAad(WireTransportConstants.DirectionGetResponse, "APP", "STAGING");
        Assert.True(WirePayloadCipher.DecryptBytes(recipient, encrypted.Value, wrongAad).IsFailure);

        var tamperedCt = FlipFirstBase64UrlByte(encrypted.Value.Ciphertext);
        Assert.True(WirePayloadCipher.DecryptBytes(recipient, encrypted.Value with { Ciphertext = tamperedCt }, aad).IsFailure);

        var tamperedIv = FlipFirstBase64UrlByte(encrypted.Value.Iv);
        Assert.True(WirePayloadCipher.DecryptBytes(recipient, encrypted.Value with { Iv = tamperedIv }, aad).IsFailure);

        var tamperedTag = FlipFirstBase64UrlByte(encrypted.Value.Tag);
        Assert.True(WirePayloadCipher.DecryptBytes(recipient, encrypted.Value with { Tag = tamperedTag }, aad).IsFailure);

        Assert.True(WirePayloadCipher.DecryptBytes(recipient, encrypted.Value with { KeyId = "tk_other" }, aad).IsFailure);
    }

    [Fact]
    public void ImportPublicJwk_RejectsWeakKeysAndMalformedHeaders()
    {
        Assert.True(WirePayloadCipher.ImportPublicJwkFromHeader(null).IsFailure);
        Assert.True(WirePayloadCipher.ImportPublicJwkFromHeader("not-valid-base64url!").IsFailure);
        Assert.True(WirePayloadCipher.ImportPublicJwkFromHeader(new string('A', WireTransportConstants.MaxTransportKeyHeaderLength + 1)).IsFailure);

        var nonRsa = WirePayloadCipher.EncodeBase64Url(Encoding.UTF8.GetBytes("""{"kty":"EC","n":"AAAA","e":"AQAB"}"""));
        Assert.True(WirePayloadCipher.ImportPublicJwkFromHeader(nonRsa).IsFailure);

        using var weakRsa = RSA.Create(1024);
        var weakHeader = WirePayloadCipher.EncodePublicJwkHeader(weakRsa);
        Assert.True(WirePayloadCipher.ImportPublicJwkFromHeader(weakHeader).IsFailure);
    }

    [Fact]
    public void ServerTransportKeyRing_RotatesAutomaticallyAndHonorsGracePeriod()
    {
        var clock = new MutableTimeProvider(new DateTimeOffset(2026, 12, 11, 0, 0, 0, TimeSpan.Zero));
        using var ring = new ServerTransportKeyRing(TimeSpan.FromHours(24), TimeSpan.FromMinutes(15), clock);

        var firstKey = ring.GetActivePublicKey();
        var aad = WirePayloadCipher.BuildAad(WireTransportConstants.DirectionBulkRequest, "APP", "PRODUCTION");
        var plaintext = Encoding.UTF8.GetBytes("""{"secrets":{"/":{"K":"V"}}}""");

        var firstPublicRes = WirePayloadCipher.ImportPublicJwk(firstKey.Jwk);
        Assert.True(firstPublicRes.IsSuccess);
        using var firstPublic = firstPublicRes.Value;
        var envelopeV1Res = WirePayloadCipher.EncryptBytes(firstPublic, plaintext, aad, firstKey.KeyId);
        Assert.True(envelopeV1Res.IsSuccess);
        var envelopeV1 = envelopeV1Res.Value;
        Assert.True(ring.DecryptForKeyId(firstKey.KeyId, envelopeV1, aad).IsSuccess);

        // Advance past 24h rotation interval: new active key is minted, previous key still works within 15m grace window
        clock.Advance(TimeSpan.FromHours(24).Add(TimeSpan.FromMinutes(1)));
        var secondKey = ring.GetActivePublicKey();
        Assert.NotEqual(firstKey.KeyId, secondKey.KeyId);
        Assert.True(ring.DecryptForKeyId(firstKey.KeyId, envelopeV1, aad).IsSuccess);

        // Advance past 15m grace window: previous key is evicted and returns Conflict UnknownTransportKey
        clock.Advance(TimeSpan.FromMinutes(16));
        var expiredResult = ring.DecryptForKeyId(firstKey.KeyId, envelopeV1, aad);
        Assert.True(expiredResult.IsFailure);
        Assert.Equal("UnknownTransportKey", expiredResult.Error.Code);
    }

    private static string FlipFirstBase64UrlByte(string value)
    {
        var decoded = WirePayloadCipher.TryDecodeBase64Url(value);
        Assert.True(decoded.IsSuccess);
        var bytes = decoded.Value;
        bytes[0] ^= 0xFF;
        return WirePayloadCipher.EncodeBase64Url(bytes);
    }
}
