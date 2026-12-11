using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DotVault.Cli.Common;
using DotVault.Cli.Configuration;
using DotVault.Cli.Crypto;

namespace DotVault.Cli.Http;

public sealed class DotVaultApiClient(HttpClient httpClient, OAuthTokenClient tokenClient)
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };
    private readonly Dictionary<string, TransportKeyResponseDto> _transportKeys = new(StringComparer.OrdinalIgnoreCase);

    public static string CombineUrl(string baseEndpoint, string relativePath) =>
        $"{baseEndpoint.TrimEnd('/')}/{relativePath.TrimStart('/')}";

    public async Task<Result<HealthResponseDto>> CheckHealthAsync(string endpointUrl, CancellationToken ct = default)
    {
        var url = CombineUrl(endpointUrl, "/health");
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        return await SendForJsonAsync<HealthResponseDto>(request, ct);
    }

    public Task<Result<ContextSummaryDto>> CreateContextAsync(
        ResolvedConnectionConfig config,
        CreateContextRequestDto payload,
        CancellationToken ct = default) =>
        SendAuthenticatedJsonAsync<ContextSummaryDto>(config, HttpMethod.Post, "/api/v1/contexts", payload, ct);

    public Task<Result<ContextListResponseDto>> ListContextsAsync(
        ResolvedConnectionConfig config,
        CancellationToken ct = default) =>
        SendAuthenticatedJsonAsync<ContextListResponseDto>(config, HttpMethod.Get, "/api/v1/contexts", body: null, ct);

    public Task<Result<ContextDetailDto>> GetContextAsync(
        ResolvedConnectionConfig config,
        string contextName,
        CancellationToken ct = default) =>
        SendAuthenticatedJsonAsync<ContextDetailDto>(
            config, HttpMethod.Get, $"/api/v1/contexts/{Uri.EscapeDataString(contextName)}", body: null, ct);

    public Task<Result> DeleteContextAsync(
        ResolvedConnectionConfig config,
        string contextName,
        CancellationToken ct = default) =>
        SendAuthenticatedNoContentAsync(config, HttpMethod.Delete, $"/api/v1/contexts/{Uri.EscapeDataString(contextName)}", ct);

    public async Task<Result<UpsertClientResultDto>> UpsertClientAsync(
        ResolvedConnectionConfig config,
        string contextName,
        UpsertClientRequestDto payload,
        CancellationToken ct = default)
    {
        var token = await tokenClient.AcquireAccessTokenAsync(config, ct);
        if (token.IsFailure)
            return token.Error;

        var path = $"/api/v1/contexts/{Uri.EscapeDataString(contextName)}/clients";
        using var request = BuildAuthenticatedRequest(config, HttpMethod.Post, path, token.Value.AccessToken, payload);
        return await SendForUpsertClientAsync(request, ct);
    }

    public Task<Result<ContextClientListResponseDto>> ListClientsAsync(
        ResolvedConnectionConfig config,
        string contextName,
        CancellationToken ct = default) =>
        SendAuthenticatedJsonAsync<ContextClientListResponseDto>(
            config, HttpMethod.Get, $"/api/v1/contexts/{Uri.EscapeDataString(contextName)}/clients", body: null, ct);

    public Task<Result> DeleteClientAsync(
        ResolvedConnectionConfig config,
        string contextName,
        string clientId,
        CancellationToken ct = default) =>
        SendAuthenticatedNoContentAsync(
            config, HttpMethod.Delete,
            $"/api/v1/contexts/{Uri.EscapeDataString(contextName)}/clients/{Uri.EscapeDataString(clientId)}", ct);

    public Task<Result<RotatedBearerTokenResponseDto>> RotateClientTokenAsync(
        ResolvedConnectionConfig config,
        string contextName,
        string clientId,
        RotateClientTokenRequestDto payload,
        CancellationToken ct = default) =>
        SendAuthenticatedJsonAsync<RotatedBearerTokenResponseDto>(
            config, HttpMethod.Post,
            $"/api/v1/contexts/{Uri.EscapeDataString(contextName)}/clients/{Uri.EscapeDataString(clientId)}/rotate-token",
            payload, ct);

    public Task<Result<AdminClientDto>> CreateAdminClientAsync(
        ResolvedConnectionConfig config,
        CreateAdminClientRequestDto payload,
        CancellationToken ct = default) =>
        SendAuthenticatedJsonAsync<AdminClientDto>(config, HttpMethod.Post, "/api/v1/admin-clients", payload, ct);

    public Task<Result<AdminClientListResponseDto>> ListAdminClientsAsync(
        ResolvedConnectionConfig config,
        CancellationToken ct = default) =>
        SendAuthenticatedJsonAsync<AdminClientListResponseDto>(config, HttpMethod.Get, "/api/v1/admin-clients", body: null, ct);

    public Task<Result> DeleteAdminClientAsync(
        ResolvedConnectionConfig config,
        string clientId,
        CancellationToken ct = default) =>
        SendAuthenticatedNoContentAsync(
            config, HttpMethod.Delete, $"/api/v1/admin-clients/{Uri.EscapeDataString(clientId)}", ct);

    public Task<Result<RotatedBearerTokenResponseDto>> RotateAdminClientTokenAsync(
        ResolvedConnectionConfig config,
        string clientId,
        RotateClientTokenRequestDto payload,
        CancellationToken ct = default) =>
        SendAuthenticatedJsonAsync<RotatedBearerTokenResponseDto>(
            config, HttpMethod.Post, $"/api/v1/admin-clients/{Uri.EscapeDataString(clientId)}/rotate-token", payload, ct);

    public async Task<Result<RotatedBearerTokenResponseDto>> SelfRotateTokenAsync(
        string endpointUrl,
        string bearerToken,
        string? authHeader,
        RotateClientTokenRequestDto payload,
        CancellationToken ct = default)
    {
        var header = string.IsNullOrWhiteSpace(authHeader) ? "Authorization" : authHeader.Trim();
        var config = new ResolvedConnectionConfig(null, "conf-file", endpointUrl, bearerToken, null, null, null, null, header);
        using var request = BuildAuthenticatedRequest(config, HttpMethod.Post, "/api/v1/auth/rotate-token", bearerToken, payload);
        return await SendForJsonAsync<RotatedBearerTokenResponseDto>(request, ct);
    }

    public async Task<Result<BulkPushSecretsResponseDto>> BulkPushSecretsAsync(
        ResolvedConnectionConfig config,
        string contextName,
        string environment,
        BulkPushSecretsRequestDto payload,
        CancellationToken ct = default)
    {
        var token = await tokenClient.AcquireAccessTokenAsync(config, ct);
        if (token.IsFailure)
            return token.Error;

        var relativePath = $"/api/v1/contexts/{Uri.EscapeDataString(contextName)}/environments/{Uri.EscapeDataString(environment)}/secrets/bulk";
        var aad = WirePayloadCipher.BuildAad(WireTransportConstants.DirectionBulkRequest, contextName, environment);
        var attempt = await SendEncryptedBulkPushAsync(config, relativePath, token.Value.AccessToken, payload, aad, forceKeyRefresh: false, ct);
        if (attempt.IsSuccess || !string.Equals(attempt.Error.Code, WireTransportConstants.UnknownTransportKeyErrorCode, StringComparison.Ordinal))
            return attempt;

        return await SendEncryptedBulkPushAsync(config, relativePath, token.Value.AccessToken, payload, aad, forceKeyRefresh: true, ct);
    }

    private async Task<Result<BulkPushSecretsResponseDto>> SendEncryptedBulkPushAsync(
        ResolvedConnectionConfig config,
        string relativePath,
        string accessToken,
        BulkPushSecretsRequestDto payload,
        byte[] aad,
        bool forceKeyRefresh,
        CancellationToken ct)
    {
        var transportKey = await ResolveTransportKeyAsync(config, accessToken, forceKeyRefresh, ct);
        if (transportKey.IsFailure)
            return transportKey.Error;

        var envelope = EncryptRequestPayload(transportKey.Value, payload, aad);
        if (envelope.IsFailure)
            return envelope.Error;

        using var request = BuildAuthenticatedRequest(
            config, HttpMethod.Post, relativePath, accessToken, envelope.Value, WireTransportConstants.EncryptedMediaType);
        return await SendForJsonAsync<BulkPushSecretsResponseDto>(request, ct);
    }

    private async Task<Result<TransportKeyResponseDto>> ResolveTransportKeyAsync(
        ResolvedConnectionConfig config,
        string accessToken,
        bool forceRefresh,
        CancellationToken ct)
    {
        var cacheKey = config.EndpointUrl.TrimEnd('/');
        if (!forceRefresh && _transportKeys.TryGetValue(cacheKey, out var cached) && cached.ExpiresAtUtc > DateTimeOffset.UtcNow)
            return cached;

        using var request = BuildAuthenticatedRequest(config, HttpMethod.Get, "/api/v1/transport-key", accessToken, body: null);
        var fetched = await SendForJsonAsync<TransportKeyResponseDto>(request, ct);
        if (fetched.IsSuccess)
            _transportKeys[cacheKey] = fetched.Value;

        return fetched;
    }

    private static Result<EncryptedWireEnvelopeDto> EncryptRequestPayload<T>(
        TransportKeyResponseDto transportKey,
        T payload,
        byte[] aad)
    {
        var rsa = WirePayloadCipher.ImportTransportKey(transportKey);
        if (rsa.IsFailure)
            return rsa.Error;

        using var key = rsa.Value;
        var plaintextBytes = JsonSerializer.SerializeToUtf8Bytes(payload, JsonOptions);
        try
        {
            return WirePayloadCipher.EncryptBytes(key, plaintextBytes, aad, transportKey.KeyId);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintextBytes);
        }
    }

    private async Task<Result<T>> SendAuthenticatedJsonAsync<T>(
        ResolvedConnectionConfig config,
        HttpMethod method,
        string relativePath,
        object? body,
        CancellationToken ct)
    {
        var token = await tokenClient.AcquireAccessTokenAsync(config, ct);
        if (token.IsFailure)
            return token.Error;

        using var request = BuildAuthenticatedRequest(config, method, relativePath, token.Value.AccessToken, body);
        return await SendForJsonAsync<T>(request, ct);
    }

    private async Task<Result> SendAuthenticatedNoContentAsync(
        ResolvedConnectionConfig config,
        HttpMethod method,
        string relativePath,
        CancellationToken ct)
    {
        var token = await tokenClient.AcquireAccessTokenAsync(config, ct);
        if (token.IsFailure)
            return token.Error;

        using var request = BuildAuthenticatedRequest(config, method, relativePath, token.Value.AccessToken, body: null);
        return await SendForNoContentAsync(request, ct);
    }

    private static HttpRequestMessage BuildAuthenticatedRequest(
        ResolvedConnectionConfig config,
        HttpMethod method,
        string relativePath,
        string accessToken,
        object? body,
        string mediaType = "application/json")
    {
        var request = new HttpRequestMessage(method, CombineUrl(config.EndpointUrl, relativePath));
        ApplyAuthHeader(request, config.AuthHeader, accessToken);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

        if (body is not null)
            request.Content = new StringContent(JsonSerializer.Serialize(body, JsonOptions), Encoding.UTF8, mediaType);

        return request;
    }

    private static void ApplyAuthHeader(HttpRequestMessage request, string? authHeader, string accessToken)
    {
        if (string.IsNullOrWhiteSpace(authHeader) || string.Equals(authHeader, "Authorization", StringComparison.OrdinalIgnoreCase))
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        else
            request.Headers.TryAddWithoutValidation(authHeader, "Bearer " + accessToken);
    }

    private async Task<Result<T>> SendForJsonAsync<T>(HttpRequestMessage request, CancellationToken ct)
    {
        try
        {
            using var response = await httpClient.SendAsync(request, ct);
            var body = await response.Content.ReadAsStringAsync(ct);
            return response.IsSuccessStatusCode
                ? DeserializePayload<T>(body)
                : ParseProblemError(response.StatusCode, body);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            return CliError.Network("ServerUnreachable", $"Failed to reach DotVault server: {ex.Message}");
        }
    }

    private async Task<Result<UpsertClientResultDto>> SendForUpsertClientAsync(HttpRequestMessage request, CancellationToken ct)
    {
        try
        {
            using var response = await httpClient.SendAsync(request, ct);
            var body = await response.Content.ReadAsStringAsync(ct);
            if (!response.IsSuccessStatusCode)
                return ParseProblemError(response.StatusCode, body);

            var parsed = DeserializePayload<ContextClientDto>(body);
            return parsed.IsSuccess
                ? new UpsertClientResultDto(parsed.Value, response.StatusCode == HttpStatusCode.Created)
                : parsed.Error;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            return CliError.Network("ServerUnreachable", $"Failed to reach DotVault server: {ex.Message}");
        }
    }

    private async Task<Result> SendForNoContentAsync(HttpRequestMessage request, CancellationToken ct)
    {
        try
        {
            using var response = await httpClient.SendAsync(request, ct);
            if (response.IsSuccessStatusCode)
                return Result.Success();

            var body = await response.Content.ReadAsStringAsync(ct);
            return ParseProblemError(response.StatusCode, body);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            return CliError.Network("ServerUnreachable", $"Failed to reach DotVault server: {ex.Message}");
        }
    }

    private static Result<T> DeserializePayload<T>(string body)
    {
        try
        {
            var payload = JsonSerializer.Deserialize<T>(body, JsonOptions);
            return payload is not null
                ? payload
                : CliError.Server("EmptyServerResponse", "DotVault server returned an empty JSON response.");
        }
        catch (JsonException)
        {
            return CliError.Server("InvalidServerResponse", "DotVault server returned invalid JSON.");
        }
    }

    private static CliError ParseProblemError(HttpStatusCode statusCode, string body)
    {
        var (code, message) = ExtractProblemDetails(statusCode, body);
        return statusCode switch
        {
            HttpStatusCode.BadRequest => CliError.Validation(code, message),
            HttpStatusCode.Unauthorized => CliError.Auth(code, message, statusCode),
            HttpStatusCode.Forbidden => CliError.Forbidden(code, message),
            HttpStatusCode.NotFound => CliError.NotFound(code, message),
            HttpStatusCode.Conflict => CliError.Conflict(code, message),
            _ => CliError.Server(code, message, statusCode)
        };
    }

    private static (string Code, string Message) ExtractProblemDetails(HttpStatusCode statusCode, string body)
    {
        var defaultCode = $"Http{(int)statusCode}";
        var defaultMsg = $"Server returned HTTP {(int)statusCode} ({statusCode}).";
        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
                return (defaultCode, defaultMsg);

            var code = ReadString(doc.RootElement, "errorCode") ?? defaultCode;
            var detail = ReadString(doc.RootElement, "detail") ?? ReadString(doc.RootElement, "title") ?? defaultMsg;
            return (code, detail);
        }
        catch (JsonException)
        {
            return (defaultCode, defaultMsg);
        }
    }

    private static string? ReadString(JsonElement root, string name) =>
        root.TryGetProperty(name, out var prop) && prop.ValueKind == JsonValueKind.String ? prop.GetString() : null;
}
