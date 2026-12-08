using DotVault.Server.Common;
using DotVault.Server.Http;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Xunit;

namespace DotVault.Server.Tests.Http;

public sealed class ResultHttpExtensionsTests
{
    [Theory]
    [InlineData(ErrorKind.Validation, StatusCodes.Status400BadRequest)]
    [InlineData(ErrorKind.Unauthorized, StatusCodes.Status401Unauthorized)]
    [InlineData(ErrorKind.Forbidden, StatusCodes.Status403Forbidden)]
    [InlineData(ErrorKind.NotFound, StatusCodes.Status404NotFound)]
    [InlineData(ErrorKind.Conflict, StatusCodes.Status409Conflict)]
    [InlineData(ErrorKind.Crypto, StatusCodes.Status500InternalServerError)]
    [InlineData(ErrorKind.Internal, StatusCodes.Status500InternalServerError)]
    public void ToProblemResult_MapsErrorKindToStatusCodeAndErrorCodeExtension(ErrorKind kind, int expectedStatus)
    {
        var error = new Error("TestCode", "Sanitized detail", kind);

        var httpResult = Assert.IsType<ProblemHttpResult>(error.ToProblemResult());

        Assert.Equal(expectedStatus, httpResult.StatusCode);
        Assert.Equal("Sanitized detail", httpResult.ProblemDetails.Detail);
        Assert.Equal("TestCode", httpResult.ProblemDetails.Extensions["errorCode"]);
    }
}
