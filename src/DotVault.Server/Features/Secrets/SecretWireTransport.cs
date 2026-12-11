using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using DotVault.Server.Common;
using DotVault.Server.Configuration;
using DotVault.Server.Crypto;
using DotVault.Server.Http;

namespace DotVault.Server.Features.Secrets;

internal static class SecretWireTransport
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    public static Result<RSA?> ResolveClientReadKey(HttpContext httpContext, TransportEncryptionOptions options)
    {
        if (!httpContext.Request.Headers.TryGetValue(WireTransportConstants.ClientTransportKeyHeader, out var values) ||
            string.IsNullOrWhiteSpace(values.ToString()))
        {
            return options.IsRequired
                ? Error.Validation("TransportEncryptionRequired", $"Header '{WireTransportConstants.ClientTransportKeyHeader}' is required.")
                : Result.Success<RSA?>(null);
        }

        if (values.Count > 1)
            return Error.Validation("InvalidTransportKey", $"Multiple '{WireTransportConstants.ClientTransportKeyHeader}' headers are not allowed.");

        var imported = WirePayloadCipher.ImportPublicJwkFromHeader(values[0]);
        return imported.IsSuccess ? Result.Success<RSA?>(imported.Value) : imported.Error;
    }

    public static IResult FormatReadResponse<T>(
        Result<T> result,
        RSA? clientKey,
        string direction,
        string context,
        string environment,
        HttpContext httpContext)
    {
        if (result.IsFailure)
            return result.Error.ToProblemResult();

        httpContext.Response.Headers.CacheControl = "no-store";
        if (clientKey is null)
            return Results.Ok(result.Value);

        var aad = BuildNormalizedAad(direction, context, environment);
        if (aad.IsFailure)
            return aad.Error.ToProblemResult();

        return EncryptJsonResponse(clientKey, result.Value, aad.Value);
    }

    public static async Task<Result<TRequest>> ReadWriteRequestAsync<TRequest>(
        HttpContext httpContext,
        string direction,
        string context,
        string environment,
        ServerTransportKeyRing keyRing,
        TransportEncryptionOptions options,
        CancellationToken ct)
    {
        if (IsEncryptedMediaType(httpContext.Request.ContentType))
            return await ReadEncryptedRequestAsync<TRequest>(httpContext, direction, context, environment, keyRing, ct);

        if (options.IsRequired)
            return Error.Validation(
                "TransportEncryptionRequired",
                $"Content-Type '{WireTransportConstants.EncryptedMediaType}' is required for secret writes.");

        return await ReadPlaintextJsonAsync<TRequest>(httpContext.Request, ct);
    }

    private static IResult EncryptJsonResponse<T>(RSA clientKey, T payload, byte[] aad)
    {
        var jsonBytes = JsonSerializer.SerializeToUtf8Bytes(payload, JsonOptions);
        try
        {
            var encrypted = WirePayloadCipher.EncryptBytes(clientKey, jsonBytes, aad);
            return encrypted.IsSuccess
                ? Results.Json(encrypted.Value, JsonOptions, WireTransportConstants.EncryptedMediaType)
                : encrypted.Error.ToProblemResult();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(jsonBytes);
        }
    }

    private static async Task<Result<TRequest>> ReadEncryptedRequestAsync<TRequest>(
        HttpContext httpContext,
        string direction,
        string context,
        string environment,
        ServerTransportKeyRing keyRing,
        CancellationToken ct)
    {
        var aad = BuildNormalizedAad(direction, context, environment);
        if (aad.IsFailure)
            return aad.Error;

        var envelope = await ReadPlaintextJsonAsync<EncryptedWireEnvelope>(httpContext.Request, ct);
        if (envelope.IsFailure)
            return envelope.Error;

        var decrypted = keyRing.DecryptForKeyId(envelope.Value.KeyId, envelope.Value, aad.Value);
        if (decrypted.IsFailure)
            return decrypted.Error;

        return DeserializeAndZeroPlaintext<TRequest>(decrypted.Value);
    }

    private static Result<TRequest> DeserializeAndZeroPlaintext<TRequest>(byte[] plaintextBytes)
    {
        try
        {
            var payload = JsonSerializer.Deserialize<TRequest>(plaintextBytes, JsonOptions);
            return payload is not null
                ? payload
                : Error.Validation("InvalidRequestBody", "Decrypted request body is empty.");
        }
        catch (JsonException)
        {
            return Error.Validation("InvalidRequestBody", "Decrypted request body is not valid JSON.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintextBytes);
        }
    }

    private static async Task<Result<T>> ReadPlaintextJsonAsync<T>(HttpRequest request, CancellationToken ct)
    {
        try
        {
            var payload = await JsonSerializer.DeserializeAsync<T>(request.Body, JsonOptions, ct);
            return payload is not null
                ? payload
                : Error.Validation("InvalidRequestBody", "Request body is required.");
        }
        catch (JsonException)
        {
            return Error.Validation("InvalidRequestBody", "Request body is not valid JSON.");
        }
    }

    private static Result<byte[]> BuildNormalizedAad(string direction, string context, string environment)
    {
        var normCtx = InputNormalizer.NormalizeContextName(context);
        if (normCtx.IsFailure)
            return normCtx.Error;

        var normEnv = InputNormalizer.NormalizeEnvironment(environment);
        if (normEnv.IsFailure)
            return normEnv.Error;

        return WirePayloadCipher.BuildAad(direction, normCtx.Value.Normalized, normEnv.Value.Normalized);
    }

    private static bool IsEncryptedMediaType(string? contentType) =>
        !string.IsNullOrWhiteSpace(contentType) &&
        MediaTypeHeaderValue.TryParse(contentType, out var parsed) &&
        string.Equals(parsed.MediaType, WireTransportConstants.EncryptedMediaType, StringComparison.OrdinalIgnoreCase);
}
