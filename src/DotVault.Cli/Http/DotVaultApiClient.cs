using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using DotVault.Cli.Common;
using DotVault.Cli.Configuration;

namespace DotVault.Cli.Http;

public sealed class DotVaultApiClient(HttpClient httpClient, OAuthTokenClient tokenClient)
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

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

    public Task<Result<BulkPushSecretsResponseDto>> BulkPushSecretsAsync(
        ResolvedConnectionConfig config,
        string contextName,
        string environment,
        BulkPushSecretsRequestDto payload,
        CancellationToken ct = default) =>
        SendAuthenticatedJsonAsync<BulkPushSecretsResponseDto>(
            config, HttpMethod.Post,
            $"/api/v1/contexts/{Uri.EscapeDataString(contextName)}/environments/{Uri.EscapeDataString(environment)}/secrets/bulk",
            payload, ct);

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
        object? body)
    {
        var request = new HttpRequestMessage(method, CombineUrl(config.EndpointUrl, relativePath));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

        if (body is not null)
            request.Content = new StringContent(JsonSerializer.Serialize(body, JsonOptions), Encoding.UTF8, "application/json");

        return request;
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
