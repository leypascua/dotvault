namespace DotVault.Server.Common;

public enum ErrorKind
{
    Validation,
    Unauthorized,
    Forbidden,
    NotFound,
    Conflict,
    TooManyRequests,
    Crypto,
    Internal
}

public sealed record Error(string Code, string Message, ErrorKind Kind)
{
    public static Error Validation(string code, string message) => new(code, message, ErrorKind.Validation);

    public static Error Unauthorized(string code, string message) => new(code, message, ErrorKind.Unauthorized);

    public static Error Forbidden(string code, string message) => new(code, message, ErrorKind.Forbidden);

    public static Error NotFound(string code, string message) => new(code, message, ErrorKind.NotFound);

    public static Error Conflict(string code, string message) => new(code, message, ErrorKind.Conflict);

    public static Error TooManyRequests(string code, string message) => new(code, message, ErrorKind.TooManyRequests);

    public static Error Crypto(string code, string message) => new(code, message, ErrorKind.Crypto);

    public static Error Internal(string code, string message) => new(code, message, ErrorKind.Internal);
}
