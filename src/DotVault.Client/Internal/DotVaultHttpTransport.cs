using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using DotVault.Client.Auth;

namespace DotVault.Client.Internal;

internal sealed record RetryPolicyOptions(int MaxRetries, TimeSpan InitialDelay);

internal sealed class DotVaultHttpTransport
{
    private static readonly TimeSpan MaxRetryAfter = TimeSpan.FromSeconds(30);
#if NETFRAMEWORK
    private static readonly object JitterLock = new();
    private static readonly Random JitterRandom = new();
#endif

    private readonly HttpClient _httpClient;
    private readonly RetryPolicyOptions _retryPolicy;
    private readonly Func<DateTimeOffset> _utcNow;
    private readonly Func<TimeSpan, CancellationToken, Task> _delay;
    private readonly string _authHeaderName;

    public DotVaultHttpTransport(
        HttpClient httpClient,
        RetryPolicyOptions retryPolicy,
        Func<DateTimeOffset>? utcNow = null,
        Func<TimeSpan, CancellationToken, Task>? delay = null,
        string? authHeaderName = null)
    {
        _httpClient = httpClient;
        _retryPolicy = retryPolicy;
        _utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);
        _delay = delay ?? Task.Delay;
        _authHeaderName = string.IsNullOrWhiteSpace(authHeaderName) ? "Authorization" : authHeaderName!.Trim();
    }

    public async Task<T> GetEncryptedAuthorizedJsonAsync<T>(
        string requestUri,
        byte[] aad,
        TokenManager tokenManager,
        bool requireWireEncryption,
        string operationDescription,
        CancellationToken ct)
    {
        using var ephemeralKey = WirePayloadCipher.CreateEphemeralRsa();
        var publicKeyHeader = WirePayloadCipher.EncodePublicJwkHeader(ephemeralKey);
        var token = await tokenManager.GetAccessTokenAsync(ct).ConfigureAwait(false);
        using var firstResponse = await SendWithRetryAsync(
            () => BuildAuthorizedGet(requestUri, token, publicKeyHeader), operationDescription, ct).ConfigureAwait(false);

        if (firstResponse.StatusCode == HttpStatusCode.Unauthorized && tokenManager.CanRefresh)
        {
            return await RetryEncryptedAfterTokenRefreshAsync<T>(
                requestUri, publicKeyHeader, ephemeralKey, aad, tokenManager, token,
                requireWireEncryption, operationDescription, ct).ConfigureAwait(false);
        }

        return await ParsePossiblyEncryptedJsonOrThrowAsync<T>(
            firstResponse, ephemeralKey, aad, requireWireEncryption, operationDescription, ct).ConfigureAwait(false);
    }

    public async Task<T> GetAuthorizedJsonAsync<T>(
        string requestUri,
        TokenManager tokenManager,
        string operationDescription,
        CancellationToken ct)
    {
        var token = await tokenManager.GetAccessTokenAsync(ct).ConfigureAwait(false);
        using var firstResponse = await SendWithRetryAsync(
            () => BuildAuthorizedGet(requestUri, token), operationDescription, ct).ConfigureAwait(false);

        if (firstResponse.StatusCode == HttpStatusCode.Unauthorized && tokenManager.CanRefresh)
            return await RetryAfterTokenRefreshAsync<T>(requestUri, tokenManager, token, operationDescription, ct).ConfigureAwait(false);

        return await ParseJsonOrThrowAsync<T>(firstResponse, operationDescription, ct).ConfigureAwait(false);
    }

    public async Task<string> PostFormForJsonAsync(
        string url,
        IReadOnlyCollection<KeyValuePair<string, string>> formFields,
        string operationDescription,
        CancellationToken ct)
    {
        using var response = await SendWithRetryAsync(
            () => BuildFormPost(url, formFields), operationDescription, ct).ConfigureAwait(false);

        var body = await ReadContentAsync(response.Content, ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
            throw BuildOAuthErrorException(response.StatusCode, body, operationDescription);

        return body;
    }

    private async Task<T> RetryEncryptedAfterTokenRefreshAsync<T>(
        string requestUri,
        string publicKeyHeader,
        RSA ephemeralKey,
        byte[] aad,
        TokenManager tokenManager,
        string rejectedToken,
        bool requireWireEncryption,
        string operationDescription,
        CancellationToken ct)
    {
        var refreshedToken = await tokenManager.RefreshAfterUnauthorizedAsync(rejectedToken, ct).ConfigureAwait(false);
        using var retryResponse = await SendWithRetryAsync(
            () => BuildAuthorizedGet(requestUri, refreshedToken, publicKeyHeader), operationDescription, ct).ConfigureAwait(false);

        return await ParsePossiblyEncryptedJsonOrThrowAsync<T>(
            retryResponse, ephemeralKey, aad, requireWireEncryption, operationDescription, ct).ConfigureAwait(false);
    }

    private async Task<T> RetryAfterTokenRefreshAsync<T>(
        string requestUri,
        TokenManager tokenManager,
        string rejectedToken,
        string operationDescription,
        CancellationToken ct)
    {
        var refreshedToken = await tokenManager.RefreshAfterUnauthorizedAsync(rejectedToken, ct).ConfigureAwait(false);
        using var retryResponse = await SendWithRetryAsync(
            () => BuildAuthorizedGet(requestUri, refreshedToken), operationDescription, ct).ConfigureAwait(false);

        return await ParseJsonOrThrowAsync<T>(retryResponse, operationDescription, ct).ConfigureAwait(false);
    }

    private async Task<HttpResponseMessage> SendWithRetryAsync(
        Func<HttpRequestMessage> requestFactory,
        string operationDescription,
        CancellationToken ct)
    {
        for (var attempt = 0; ; attempt++)
        {
            var outcome = await TrySendOnceAsync(requestFactory, operationDescription, ct).ConfigureAwait(false);
            if (outcome.Response is not null && !IsRetryableStatus(outcome.Response.StatusCode))
                return outcome.Response;

            if (attempt >= _retryPolicy.MaxRetries)
                return FinishExhaustedAttempt(outcome, operationDescription);

            var delay = ComputeRetryDelay(attempt + 1, outcome.Response);
            outcome.Response?.Dispose();
            await _delay(delay, ct).ConfigureAwait(false);
        }
    }

    private async Task<(HttpResponseMessage? Response, DotVaultException? Error)> TrySendOnceAsync(
        Func<HttpRequestMessage> requestFactory,
        string operationDescription,
        CancellationToken ct)
    {
        using var request = requestFactory();
        try
        {
            var response = await _httpClient.SendAsync(request, HttpCompletionOption.ResponseContentRead, ct).ConfigureAwait(false);
            return (response, null);
        }
        catch (HttpRequestException ex)
        {
            return (null, new DotVaultException(
                $"{operationDescription} failed due to a network error.", "NetworkError", isTransient: true, innerException: ex));
        }
        catch (TaskCanceledException ex) when (!ct.IsCancellationRequested)
        {
            return (null, new DotVaultException(
                $"{operationDescription} timed out.", "RequestTimeout", HttpStatusCode.RequestTimeout, isTransient: true, innerException: ex));
        }
    }

    private static HttpResponseMessage FinishExhaustedAttempt(
        (HttpResponseMessage? Response, DotVaultException? Error) outcome,
        string operationDescription)
    {
        if (outcome.Response is not null)
            return outcome.Response;

        throw outcome.Error ?? new DotVaultException($"{operationDescription} failed.", "TransportError", isTransient: true);
    }

    private TimeSpan ComputeRetryDelay(int attemptNumber, HttpResponseMessage? response)
    {
        var retryAfter = TryGetRetryAfterDelay(response);
        if (retryAfter.HasValue)
            return retryAfter.Value;

        var backoffMs = _retryPolicy.InitialDelay.TotalMilliseconds * Math.Pow(2, attemptNumber - 1);
        var jitterFactor = 1.0 + (NextJitterDouble() * 0.25);
        return TimeSpan.FromMilliseconds(backoffMs * jitterFactor);
    }

    private TimeSpan? TryGetRetryAfterDelay(HttpResponseMessage? response)
    {
        var header = response?.Headers.RetryAfter;
        if (header is null)
            return null;

        TimeSpan? raw = header.Delta ?? (header.Date.HasValue ? header.Date.Value - _utcNow() : null);
        if (!raw.HasValue || raw.Value < TimeSpan.Zero)
            return null;

        return raw.Value > MaxRetryAfter ? MaxRetryAfter : raw.Value;
    }

    private static bool IsRetryableStatus(HttpStatusCode status) => status switch
    {
        HttpStatusCode.RequestTimeout => true,
        (HttpStatusCode)429 => true,
        HttpStatusCode.InternalServerError => true,
        HttpStatusCode.BadGateway => true,
        HttpStatusCode.ServiceUnavailable => true,
        HttpStatusCode.GatewayTimeout => true,
        _ => false
    };

    private static async Task<T> ParsePossiblyEncryptedJsonOrThrowAsync<T>(
        HttpResponseMessage response,
        RSA ephemeralKey,
        byte[] aad,
        bool requireWireEncryption,
        string operationDescription,
        CancellationToken ct)
    {
        var body = await ReadContentAsync(response.Content, ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
            throw BuildProblemException(response.StatusCode, body, operationDescription);

        var mediaType = response.Content.Headers.ContentType?.MediaType;
        if (string.Equals(mediaType, WireTransportConstants.EncryptedMediaType, StringComparison.OrdinalIgnoreCase))
            return DecryptAndDeserializeEnvelope<T>(body, ephemeralKey, aad, response.StatusCode, operationDescription);

        if (requireWireEncryption)
            throw new DotVaultException(
                $"{operationDescription} returned an unencrypted response, but encrypted wire transport is required.",
                "TransportEncryptionRequired", response.StatusCode);

        return DeserializeJsonPayload<T>(body, response.StatusCode, operationDescription);
    }

    private static T DecryptAndDeserializeEnvelope<T>(
        string body,
        RSA ephemeralKey,
        byte[] aad,
        HttpStatusCode statusCode,
        string operationDescription)
    {
        var envelope = DeserializeJsonPayload<EncryptedWireEnvelopeDto>(body, statusCode, operationDescription);
        var decrypted = WirePayloadCipher.DecryptBytes(ephemeralKey, envelope, aad);
        if (decrypted.IsFailure)
            throw new DotVaultException($"{operationDescription} failed: {decrypted.Error.Message}", decrypted.Error.Code, statusCode);

        var plaintextBytes = decrypted.Value;
        try
        {
            var dto = JsonSerializer.Deserialize<T>(plaintextBytes, DotVaultJson.Options);
            return dto ?? throw new DotVaultException($"{operationDescription} returned an empty decrypted payload.", "InvalidResponse", statusCode);
        }
        catch (JsonException ex)
        {
            throw new DotVaultException($"{operationDescription} returned invalid decrypted JSON.", "InvalidResponse", statusCode, innerException: ex);
        }
        finally
        {
            WirePayloadCipher.ZeroMemory(plaintextBytes);
        }
    }

    private static async Task<T> ParseJsonOrThrowAsync<T>(
        HttpResponseMessage response,
        string operationDescription,
        CancellationToken ct)
    {
        var body = await ReadContentAsync(response.Content, ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
            throw BuildProblemException(response.StatusCode, body, operationDescription);

        return DeserializeJsonPayload<T>(body, response.StatusCode, operationDescription);
    }

    private static T DeserializeJsonPayload<T>(string body, HttpStatusCode statusCode, string operationDescription)
    {
        try
        {
            var dto = JsonSerializer.Deserialize<T>(body, DotVaultJson.Options);
            return dto ?? throw new DotVaultException($"{operationDescription} returned an empty response payload.", "InvalidResponse", statusCode);
        }
        catch (JsonException ex)
        {
            throw new DotVaultException($"{operationDescription} returned invalid JSON.", "InvalidResponse", statusCode, innerException: ex);
        }
    }

    private static DotVaultException BuildProblemException(HttpStatusCode status, string body, string operationDescription)
    {
        var problem = TryDeserialize<ProblemDetailsDto>(body);
        var errorCode = problem?.ErrorCode ?? status.ToString();
        var detail = problem?.Detail ?? problem?.Title;
        var suffix = string.IsNullOrWhiteSpace(detail) ? string.Empty : $": {detail}";
        var message = $"{operationDescription} failed (HTTP {(int)status} {status}, ErrorCode: {errorCode}){suffix}";
        return new DotVaultException(message, errorCode, status, detail, IsRetryableStatus(status));
    }

    private static DotVaultException BuildOAuthErrorException(HttpStatusCode status, string body, string operationDescription)
    {
        var oauthError = TryDeserialize<OAuthTokenResponseDto>(body);
        var errorCode = oauthError?.Error ?? status.ToString();
        var detail = oauthError?.ErrorDescription;
        var suffix = string.IsNullOrWhiteSpace(detail) ? string.Empty : $": {detail}";
        var message = $"{operationDescription} failed (HTTP {(int)status} {status}, ErrorCode: {errorCode}){suffix}";
        return new DotVaultException(message, errorCode, status, detail, IsRetryableStatus(status));
    }

    private static T? TryDeserialize<T>(string body) where T : class
    {
        if (string.IsNullOrWhiteSpace(body))
            return null;

        try
        {
            return JsonSerializer.Deserialize<T>(body, DotVaultJson.Options);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private HttpRequestMessage BuildAuthorizedGet(string requestUri, string accessToken, string? clientTransportKeyHeader = null)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, requestUri);
        if (!string.IsNullOrWhiteSpace(clientTransportKeyHeader))
        {
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(WireTransportConstants.EncryptedMediaType));
            request.Headers.TryAddWithoutValidation(WireTransportConstants.ClientTransportKeyHeader, clientTransportKeyHeader);
        }

        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        ApplyAuthHeader(request, accessToken);
        return request;
    }

    private void ApplyAuthHeader(HttpRequestMessage request, string accessToken)
    {
        if (string.Equals(_authHeaderName, "Authorization", StringComparison.OrdinalIgnoreCase))
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        else
            request.Headers.TryAddWithoutValidation(_authHeaderName, "Bearer " + accessToken);
    }

    private static HttpRequestMessage BuildFormPost(string url, IReadOnlyCollection<KeyValuePair<string, string>> formFields)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, url)
        {
            Content = new FormUrlEncodedContent(formFields)
        };
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        return request;
    }

    private static Task<string> ReadContentAsync(HttpContent content, CancellationToken ct) =>
#if NET8_0_OR_GREATER
        content.ReadAsStringAsync(ct);
#else
        content.ReadAsStringAsync();
#endif

    private static double NextJitterDouble()
    {
#if NET8_0_OR_GREATER
        return Random.Shared.NextDouble();
#else
        lock (JitterLock)
        {
            return JitterRandom.NextDouble();
        }
#endif
    }
}
