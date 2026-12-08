using System.Net;

namespace DotVault.Client.Internal;

internal sealed record ClientError(
    string Code,
    string Message,
    HttpStatusCode? StatusCode = null,
    string? Detail = null,
    bool IsTransient = false,
    Exception? Cause = null)
{
    public DotVaultException ToException() =>
        new(Message, Code, StatusCode, Detail, IsTransient, Cause);
}

internal readonly struct ClientResult<T>
{
    private readonly T? _value;
    private readonly ClientError? _error;

    private ClientResult(T value)
    {
        _value = value;
        _error = null;
        IsSuccess = true;
    }

    private ClientResult(ClientError error)
    {
        _value = default;
        _error = error;
        IsSuccess = false;
    }

    public bool IsSuccess { get; }

    public bool IsFailure => !IsSuccess;

    public T Value => IsSuccess
        ? _value!
        : throw new InvalidOperationException("Cannot access Value on a failed ClientResult.");

    public ClientError Error => IsFailure
        ? _error!
        : throw new InvalidOperationException("Cannot access Error on a successful ClientResult.");

    public static ClientResult<T> Success(T value) => new(value);

    public static ClientResult<T> Failure(ClientError error) => new(error);

    public T GetValueOrThrow() => IsSuccess ? _value! : throw _error!.ToException();

    public static implicit operator ClientResult<T>(T value) => Success(value);

    public static implicit operator ClientResult<T>(ClientError error) => Failure(error);
}
