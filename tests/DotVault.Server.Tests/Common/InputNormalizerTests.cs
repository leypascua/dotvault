using DotVault.Server.Common;
using Xunit;

namespace DotVault.Server.Tests.Common;

public sealed class InputNormalizerTests
{
    [Theory]
    [InlineData("GreeNova.OpsBackend", "GreeNova.OpsBackend", "GREENOVA.OPSBACKEND")]
    [InlineData("  my_app-01  ", "my_app-01", "MY_APP-01")]
    public void NormalizeContextName_ValidInput_PreservesDisplayAndUppercasesNormalized(
        string input,
        string expectedValue,
        string expectedNormalized)
    {
        var result = InputNormalizer.NormalizeContextName(input);

        Assert.True(result.IsSuccess);
        Assert.Equal(expectedValue, result.Value.Value);
        Assert.Equal(expectedNormalized, result.Value.Normalized);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("has space")]
    [InlineData("bad/slash")]
    public void NormalizeContextName_InvalidInput_ReturnsValidationError(string? input)
    {
        var result = InputNormalizer.NormalizeContextName(input);

        Assert.True(result.IsFailure);
        Assert.Equal(ErrorKind.Validation, result.Error.Kind);
        Assert.Equal("InvalidContextName", result.Error.Code);
    }

    [Fact]
    public void NormalizeEnvironment_ExceedingMaxLength_ReturnsValidationError()
    {
        var tooLong = new string('a', 65);

        var result = InputNormalizer.NormalizeEnvironment(tooLong);

        Assert.True(result.IsFailure);
        Assert.Equal("InvalidEnvironment", result.Error.Code);
    }

    [Theory]
    [InlineData("/", "/")]
    [InlineData("///", "/")]
    [InlineData("ConnectionStrings/", "/ConnectionStrings")]
    [InlineData("  \\ConnectionStrings\\\\Primary\\  ", "/ConnectionStrings/Primary")]
    [InlineData("//a//b/", "/a/b")]
    public void NormalizePath_ValidInputs_ProducesCanonicalPath(string input, string expected)
    {
        var result = InputNormalizer.NormalizePath(input);

        Assert.True(result.IsSuccess);
        Assert.Equal(expected, result.Value);
    }

    [Fact]
    public void NormalizePath_EmptyWithDefaultToRoot_ReturnsRoot()
    {
        var result = InputNormalizer.NormalizePath("   ", defaultToRoot: true);

        Assert.True(result.IsSuccess);
        Assert.Equal("/", result.Value);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("/a/../b")]
    [InlineData("/..")]
    [InlineData("/./secrets")]
    [InlineData("/bad\0path")]
    public void NormalizePath_InvalidOrTraversalInputs_ReturnsValidationError(string? input)
    {
        var result = InputNormalizer.NormalizePath(input, defaultToRoot: false);

        Assert.True(result.IsFailure);
        Assert.Equal(ErrorKind.Validation, result.Error.Kind);
        Assert.Equal("InvalidPath", result.Error.Code);
    }

    [Theory]
    [InlineData("API_URL", "API_URL")]
    [InlineData("  Section:Sub.Key-1  ", "Section:Sub.Key-1")]
    public void NormalizeKey_ValidInputs_ReturnsTrimmedKey(string input, string expected)
    {
        var result = InputNormalizer.NormalizeKey(input);

        Assert.True(result.IsSuccess);
        Assert.Equal(expected, result.Value);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("bad/key")]
    [InlineData("bad key")]
    public void NormalizeKey_InvalidInputs_ReturnsValidationError(string? input)
    {
        var result = InputNormalizer.NormalizeKey(input);

        Assert.True(result.IsFailure);
        Assert.Equal(ErrorKind.Validation, result.Error.Kind);
        Assert.Equal("InvalidKey", result.Error.Code);
    }
}
