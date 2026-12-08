using System.Text.Json;
using DotVault.Server.Common;

namespace DotVault.Server.Features.Onboarding;

public sealed class OnboardingOidcValidator(IHttpClientFactory httpClientFactory)
{
    public const string HttpClientName = "DotVaultOnboardingOidc";
    private const int MaxResponseBytes = 1024 * 1024;
    private static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(10);

    public async Task<Result<TestOAuthResponse>> TestAsync(TestOAuthRequest request, CancellationToken ct)
    {
        var uriResult = ValidateMetadataUri(request.MetadataAddress, request.RequireHttpsMetadata);
        if (uriResult.IsFailure)
            return uriResult.Error;

        var bodyResult = await FetchDiscoveryDocumentAsync(uriResult.Value, ct);
        if (bodyResult.IsFailure)
            return bodyResult.Error;

        return ParseDiscoveryDocument(bodyResult.Value);
    }

    public static Result<Uri> ValidateMetadataUri(string? rawAddress, bool requireHttps)
    {
        var trimmed = rawAddress?.Trim();
        if (string.IsNullOrWhiteSpace(trimmed) || !Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
            return Error.Validation("InvalidOAuthMetadataUrl", "MetadataAddress must be a valid absolute URL.");

        var isHttps = string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
        var isHttp = string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase);
        if (!isHttps && (!isHttp || requireHttps))
            return Error.Validation(
                "InvalidOAuthMetadataUrl",
                requireHttps
                    ? "MetadataAddress must use https:// when RequireHttpsMetadata is enabled."
                    : "MetadataAddress must use http:// or https://.");

        return Result.Success(uri);
    }

    private async Task<Result<string>> FetchDiscoveryDocumentAsync(Uri uri, CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(RequestTimeout);

        try
        {
            var client = httpClientFactory.CreateClient(HttpClientName);
            using var response = await client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, cts.Token);
            if (!response.IsSuccessStatusCode)
                return Error.Validation(
                    "OAuthDiscoveryFailed",
                    $"OIDC metadata endpoint returned HTTP {(int)response.StatusCode}.");

            return await ReadBoundedBodyAsync(response.Content, cts.Token);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            return Error.Validation(
                "OAuthDiscoveryFailed",
                "Could not reach the OIDC metadata endpoint within the timeout.");
        }
    }

    private static async Task<Result<string>> ReadBoundedBodyAsync(HttpContent content, CancellationToken ct)
    {
        if (content.Headers.ContentLength is > MaxResponseBytes)
            return Error.Validation("OAuthDiscoveryInvalidDocument", "OIDC discovery document exceeds maximum allowed size.");

        var raw = await content.ReadAsStringAsync(ct);
        if (raw.Length > MaxResponseBytes)
            return Error.Validation("OAuthDiscoveryInvalidDocument", "OIDC discovery document exceeds maximum allowed size.");

        return Result.Success(raw);
    }

    private static Result<TestOAuthResponse> ParseDiscoveryDocument(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                return Error.Validation("OAuthDiscoveryInvalidDocument", "OIDC discovery response must be a JSON object.");

            var issuer = ReadString(root, "issuer");
            var jwksUri = ReadString(root, "jwks_uri");
            if (string.IsNullOrWhiteSpace(issuer) || string.IsNullOrWhiteSpace(jwksUri))
                return Error.Validation(
                    "OAuthDiscoveryInvalidDocument",
                    "OIDC discovery document is missing required 'issuer' or 'jwks_uri' fields.");

            return new TestOAuthResponse(true, issuer, jwksUri, ReadString(root, "token_endpoint"));
        }
        catch (JsonException)
        {
            return Error.Validation("OAuthDiscoveryInvalidDocument", "OIDC discovery response was not valid JSON.");
        }
    }

    private static string? ReadString(JsonElement root, string name) =>
        root.TryGetProperty(name, out var prop) && prop.ValueKind == JsonValueKind.String
            ? prop.GetString()?.Trim()
            : null;
}
