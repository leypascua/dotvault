using System.Net;

namespace DotVault.Cli.Common;

public enum CliErrorKind
{
    Validation,
    Configuration,
    Authentication,
    Authorization,
    NotFound,
    Conflict,
    Network,
    Server,
    Io
}

public sealed record CliError(
    string Code,
    string Message,
    CliErrorKind Kind,
    HttpStatusCode? StatusCode = null)
{
    public static CliError Validation(string code, string message) => new(code, message, CliErrorKind.Validation);
    public static CliError Configuration(string code, string message) => new(code, message, CliErrorKind.Configuration);
    public static CliError Auth(string code, string message, HttpStatusCode? status = null) => new(code, message, CliErrorKind.Authentication, status);
    public static CliError Forbidden(string code, string message) => new(code, message, CliErrorKind.Authorization, HttpStatusCode.Forbidden);
    public static CliError NotFound(string code, string message) => new(code, message, CliErrorKind.NotFound, HttpStatusCode.NotFound);
    public static CliError Conflict(string code, string message) => new(code, message, CliErrorKind.Conflict, HttpStatusCode.Conflict);
    public static CliError Network(string code, string message) => new(code, message, CliErrorKind.Network);
    public static CliError Server(string code, string message, HttpStatusCode? status = null) => new(code, message, CliErrorKind.Server, status);
    public static CliError Io(string code, string message) => new(code, message, CliErrorKind.Io);
}

public readonly struct Result
{
    private readonly CliError? _error;

    private Result(CliError? error) => _error = error;

    public bool IsSuccess => _error is null;
    public bool IsFailure => _error is not null;
    public CliError Error => _error ?? throw new InvalidOperationException("Cannot access Error on a successful Result.");

    public static Result Success() => new(null);
    public static Result<T> Success<T>(T value) => Result<T>.Success(value);
    public static Result Failure(CliError error) => new(error);
    public static implicit operator Result(CliError error) => Failure(error);
}

public readonly struct Result<T>
{
    private readonly T? _value;
    private readonly CliError? _error;

    private Result(T value)
    {
        _value = value;
        _error = null;
    }

    private Result(CliError error)
    {
        _value = default;
        _error = error;
    }

    public bool IsSuccess => _error is null;
    public bool IsFailure => _error is not null;
    public T Value => IsSuccess ? _value! : throw new InvalidOperationException($"Cannot access Value on a failed Result: {_error!.Code}.");
    public CliError Error => _error ?? throw new InvalidOperationException("Cannot access Error on a successful Result.");

    public static Result<T> Success(T value) => new(value);
    public static Result<T> Failure(CliError error) => new(error);
    public static implicit operator Result<T>(T value) => Success(value);
    public static implicit operator Result<T>(CliError error) => Failure(error);
}
