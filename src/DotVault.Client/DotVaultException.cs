using System.Net;

namespace DotVault.Client;

public sealed class DotVaultException : Exception
{
    public DotVaultException(
        string message,
        string? errorCode = null,
        HttpStatusCode? statusCode = null,
        string? detail = null,
        bool isTransient = false,
        Exception? innerException = null)
        : base(message, innerException)
    {
        ErrorCode = errorCode;
        StatusCode = statusCode;
        Detail = detail;
        IsTransient = isTransient;
    }

    public HttpStatusCode? StatusCode { get; }

    public string? ErrorCode { get; }

    public string? Detail { get; }

    public bool IsTransient { get; }
}
