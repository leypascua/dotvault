using DotVault.KeyManagement;
using DotVault.Server.Common;
using DotVault.Server.Crypto;
using FakeItEasy;
using Xunit;

namespace DotVault.Server.Tests.Crypto;

public sealed class EnvelopeCipherTests
{
    [Theory]
    [InlineData("super-secret-connection-string;Password=P@ss!")]
    [InlineData("")]
    [InlineData("unicode-秘密-🔐")]
    public void EncryptAndDecrypt_RoundTrip_RestoresExactPlaintext(string secretValue)
    {
        var dek = EnvelopeCipher.GenerateDek();
        var aad = EnvelopeCipher.BuildSecretAad(Guid.NewGuid(), "PRODUCTION", "/ConnectionStrings", "Db", 1);

        var encrypted = EnvelopeCipher.EncryptBytes(dek, System.Text.Encoding.UTF8.GetBytes(secretValue), aad);
        var decrypted = EnvelopeCipher.DecryptSecret(dek, encrypted, aad);

        Assert.True(decrypted.IsSuccess);
        Assert.Equal(secretValue, decrypted.Value);
    }

    [Fact]
    public void EncryptBytes_IdenticalPlaintext_UsesUniqueRandomNonces()
    {
        var dek = EnvelopeCipher.GenerateDek();
        var aad = EnvelopeCipher.BuildSecretAad(Guid.NewGuid(), "PRODUCTION", "/", "API_URL", 1);
        var plaintext = "same-value"u8;

        var first = EnvelopeCipher.EncryptBytes(dek, plaintext, aad);
        var second = EnvelopeCipher.EncryptBytes(dek, plaintext, aad);

        Assert.NotEqual(first, second);
    }

    [Fact]
    public void DecryptBytes_TamperedCiphertextOrWrongAad_ReturnsCryptoError()
    {
        var dek = EnvelopeCipher.GenerateDek();
        var contextId = Guid.NewGuid();
        var aadV1 = EnvelopeCipher.BuildSecretAad(contextId, "PRODUCTION", "/", "API_URL", 1);
        var aadV2 = EnvelopeCipher.BuildSecretAad(contextId, "PRODUCTION", "/", "API_URL", 2);
        var encrypted = EnvelopeCipher.EncryptBytes(dek, "top-secret"u8, aadV1);

        var wrongAadResult = EnvelopeCipher.DecryptBytes(dek, encrypted, aadV2);
        Assert.True(wrongAadResult.IsFailure);
        Assert.Equal(ErrorKind.Crypto, wrongAadResult.Error.Kind);

        encrypted[^1] ^= 0xFF;
        var tamperedResult = EnvelopeCipher.DecryptBytes(dek, encrypted, aadV1);
        Assert.True(tamperedResult.IsFailure);
        Assert.Equal(ErrorKind.Crypto, tamperedResult.Error.Kind);
    }

    [Fact]
    public async Task EncryptSecretAsync_WrapsGeneratedDekWithKmsAndProducesDecryptableCiphertext()
    {
        byte[]? capturedDek = null;
        var kms = A.Fake<IKeyManagementProvider>();
        var expiresAt = DateTimeOffset.UtcNow.AddDays(90);
        A.CallTo(() => kms.WrapKeyAsync(A<ReadOnlyMemory<byte>>._, A<CancellationToken>._))
            .ReturnsLazily((ReadOnlyMemory<byte> dek, CancellationToken _) =>
            {
                capturedDek = dek.ToArray();
                return Task.FromResult(Result.Success(new WrappedKeyResult("kek-1", [1, 2, 3], expiresAt)));
            });

        var aad = EnvelopeCipher.BuildSecretAad(Guid.NewGuid(), "STAGING", "/", "KEY", 1);
        var encrypted = await EnvelopeCipher.EncryptSecretAsync("my-secret", aad, kms);

        Assert.True(encrypted.IsSuccess);
        Assert.Equal("kek-1", encrypted.Value.KekId);
        Assert.NotNull(capturedDek);

        var decrypted = EnvelopeCipher.DecryptSecret(capturedDek!, encrypted.Value.Ciphertext, aad);
        Assert.True(decrypted.IsSuccess);
        Assert.Equal("my-secret", decrypted.Value);
    }
}
