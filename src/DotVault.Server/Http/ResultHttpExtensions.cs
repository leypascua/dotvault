using DotVault.Server.Common;

namespace DotVault.Server.Http;

public static class ResultHttpExtensions
{
    public static IResult ToProblemResult(this Error error)
    {
        var (statusCode, title) = MapErrorKind(error.Kind);
        var extensions = new Dictionary<string, object?> { ["errorCode"] = error.Code };

        return Results.Problem(
            detail: error.Message,
            statusCode: statusCode,
            title: title,
            extensions: extensions);
    }

    public static IResult ToHttpResult<T>(this Result<T> result) =>
        result.IsSuccess ? Results.Ok(result.Value) : result.Error.ToProblemResult();

    public static IResult ToCreatedHttpResult<T>(
        this Result<T> result,
        HttpContext httpContext,
        Func<T, string> relativeLocationFactory) =>
        result.IsSuccess
            ? Results.Created(BuildLocation(httpContext, relativeLocationFactory(result.Value)), result.Value)
            : result.Error.ToProblemResult();

    public static string BuildLocation(HttpContext httpContext, string relativePathAndQuery) =>
        $"{httpContext.Request.PathBase.ToUriComponent()}{relativePathAndQuery}";

    public static IResult ToNoContentHttpResult(this Result result) =>
        result.IsSuccess ? Results.NoContent() : result.Error.ToProblemResult();

    private static (int StatusCode, string Title) MapErrorKind(ErrorKind kind) => kind switch
    {
        ErrorKind.Validation => (StatusCodes.Status400BadRequest, "Validation Failed"),
        ErrorKind.Unauthorized => (StatusCodes.Status401Unauthorized, "Unauthorized"),
        ErrorKind.Forbidden => (StatusCodes.Status403Forbidden, "Forbidden"),
        ErrorKind.NotFound => (StatusCodes.Status404NotFound, "Not Found"),
        ErrorKind.Conflict => (StatusCodes.Status409Conflict, "Conflict"),
        ErrorKind.TooManyRequests => (StatusCodes.Status429TooManyRequests, "Too Many Requests"),
        ErrorKind.Crypto => (StatusCodes.Status500InternalServerError, "Cryptographic Error"),
        _ => (StatusCodes.Status500InternalServerError, "Internal Server Error")
    };
}
