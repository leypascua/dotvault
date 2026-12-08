using DotVault.Client.Internal;
using Xunit;

namespace DotVault.Client.Tests.Unit;

public sealed class ClientInputNormalizerTests
{
    [Theory]
    [InlineData("GreeNova.OpsBackend", "GreeNova.OpsBackend", "GREENOVA.OPSBACKEND")]
    [InlineData("  my-app_01  ", "my-app_01", "MY-APP_01")]
    public void NormalizeContextName_ValidatesAndNormalizes(string raw, string expected, string expectedNorm)
    {
        var result = ClientInputNormalizer.NormalizeContextName(raw);
        Assert.True(result.IsSuccess);
        Assert.Equal(expected, result.Value.Value);
        Assert.Equal(expectedNorm, result.Value.Normalized);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("bad context")]
    [InlineData("bad/context")]
    public void NormalizeContextName_RejectsInvalid(string? raw)
    {
        var result = ClientInputNormalizer.NormalizeContextName(raw);
        Assert.True(result.IsFailure);
        Assert.Equal("InvalidContextName", result.Error.Code);
    }

    [Theory]
    [InlineData(null, "/")]
    [InlineData("", "/")]
    [InlineData("/", "/")]
    [InlineData("ConnectionStrings", "/ConnectionStrings")]
    [InlineData("\\ConnectionStrings\\Sub\\", "/ConnectionStrings/Sub")]
    [InlineData("//a///b/", "/a/b")]
    public void NormalizePath_CanonicalizesValidPaths(string? raw, string expected)
    {
        var result = ClientInputNormalizer.NormalizePath(raw);
        Assert.True(result.IsSuccess);
        Assert.Equal(expected, result.Value);
    }

    [Theory]
    [InlineData("/../secret")]
    [InlineData("/a/./b")]
    [InlineData("/bad\u0007path")]
    public void NormalizePath_RejectsUnsafePaths(string raw)
    {
        var result = ClientInputNormalizer.NormalizePath(raw);
        Assert.True(result.IsFailure);
        Assert.Equal("InvalidPath", result.Error.Code);
    }

    [Theory]
    [InlineData("API_URL", "API_URL")]
    [InlineData("Smtp:Host-1.Primary", "Smtp:Host-1.Primary")]
    public void NormalizeKey_AcceptsValidKeys(string raw, string expected)
    {
        var result = ClientInputNormalizer.NormalizeKey(raw);
        Assert.True(result.IsSuccess);
        Assert.Equal(expected, result.Value);
    }

    [Theory]
    [InlineData("")]
    [InlineData("bad key")]
    [InlineData("bad/key")]
    public void NormalizeKey_RejectsInvalidKeys(string raw)
    {
        var result = ClientInputNormalizer.NormalizeKey(raw);
        Assert.True(result.IsFailure);
        Assert.Equal("InvalidKey", result.Error.Code);
    }
}
