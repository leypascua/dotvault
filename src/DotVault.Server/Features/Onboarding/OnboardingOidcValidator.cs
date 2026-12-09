using System.Net;
using System.Security.Authentication;
using System.Text.Json;
using DotVault.Server.Common;
using Microsoft.IdentityModel.Tokens;

namespace DotVault.Server.Features.Onboarding;

public sealed record OidcDiscoveryBundle(
    string Issuer,
    string JwksUri,
    string? TokenEndpoint,
    JsonWebKeySet Jwks,
    IReadOnlyList<OnboardingDiagnostic> Diagnostics);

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

        var diagnostics = new List<OnboardingDiagnostic>();
        AddTransportPolicyDiagnostic(diagnostics, uriResult.Value, request.RequireHttpsMetadata);

        var discovery = await FetchDiscoveryAsync(uriResult.Value, diagnostics, ct);
        if (discovery is null)
            return new TestOAuthResponse(false, false, 0, string.Empty, string.Empty, null, diagnostics);

        AddExpectedIssuerDiagnostic(diagnostics, discovery.Issuer, request.ExpectedIssuer);
        var jwks = await FetchAndValidateJwksAsync(discovery.JwksUri, request.RequireHttpsMetadata, diagnostics, ct);

        return new TestOAuthResponse(
            Reachable: true,
            JwksReachable: jwks is not null && jwks.Keys.Count > 0,
            SigningKeyCount: jwks?.Keys.Count ?? 0,
            Issuer: discovery.Issuer,
            JwksUri: discovery.JwksUri,
            TokenEndpoint: discovery.TokenEndpoint,
            Diagnostics: diagnostics);
    }

    public async Task<Result<OidcDiscoveryBundle>> FetchDiscoveryAndJwksAsync(
        Uri metadataUri,
        bool requireHttps,
        CancellationToken ct)
    {
        var diagnostics = new List<OnboardingDiagnostic>();
        var discovery = await FetchDiscoveryAsync(metadataUri, diagnostics, ct);
        if (discovery is null)
            return Result.Failure<OidcDiscoveryBundle>(Error.Validation(
                "OAuthDiscoveryFailed", diagnostics.LastOrDefault()?.Detail ?? "OIDC discovery failed."));

        var jwks = await FetchAndValidateJwksAsync(discovery.JwksUri, requireHttps, diagnostics, ct);
        if (jwks is null || jwks.Keys.Count == 0)
            return Result.Failure<OidcDiscoveryBundle>(Error.Validation(
                "OAuthJwksFailed", diagnostics.LastOrDefault()?.Detail ?? "JWKS signing keys could not be loaded."));

        return new OidcDiscoveryBundle(discovery.Issuer, discovery.JwksUri, discovery.TokenEndpoint, jwks, diagnostics);
    }

    public static Result<Uri> ValidateMetadataUri(string? rawAddress, bool requireHttps) =>
        ValidateEndpointUri(rawAddress, requireHttps, "InvalidOAuthMetadataUrl", "MetadataAddress");

    public static Result<Uri> ValidateEndpointUri(string? rawAddress, bool requireHttps, string errorCode, string label)
    {
        var trimmed = rawAddress?.Trim();
        if (string.IsNullOrWhiteSpace(trimmed) || !Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
            return Error.Validation(errorCode, $"{label} must be a valid absolute URL.");

        var isHttps = string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
        var isHttp = string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase);
        if (!isHttps && (!isHttp || requireHttps))
            return Error.Validation(
                errorCode,
                requireHttps
                    ? $"{label} must use https:// when RequireHttpsMetadata is enabled."
                    : $"{label} must use http:// or https://.");

        return Result.Success(uri);
    }

    public static OnboardingDiagnostic ClassifyHttpException(Exception ex, string endpointLabel)
    {
        if (ex is TaskCanceledException)
        {
            return new OnboardingDiagnostic(
                DiagnosticSeverity.Error, "OAuthRequestTimeout", $"{endpointLabel} timed out",
                $"Did not receive a response within {(int)RequestTimeout.TotalSeconds} seconds.",
                "Verify network connectivity, DNS resolution, proxy settings, and firewall rules from the DotVault server.");
        }

        if (ContainsTlsException(ex))
        {
            return new OnboardingDiagnostic(
                DiagnosticSeverity.Error, "OAuthTlsError", $"{endpointLabel} TLS certificate validation failed",
                "The DotVault host could not verify the IdP's HTTPS certificate.",
                "Install the IdP's root/intermediate CA certificate into this server's trusted certificate store.");
        }

        return new OnboardingDiagnostic(
            DiagnosticSeverity.Error, "OAuthNetworkError", $"Could not reach {endpointLabel}",
            "The HTTP request failed before receiving a response from the identity provider.",
            "Confirm the URL hostname and port are reachable from the DotVault server itself (not just your browser).");
    }

    private async Task<ParsedDiscovery?> FetchDiscoveryAsync(
        Uri uri,
        List<OnboardingDiagnostic> diagnostics,
        CancellationToken ct)
    {
        var fetched = await FetchJsonBodyAsync(uri, "OIDC metadata endpoint", diagnostics, ct);
        if (fetched is null)
            return null;

        return ParseDiscoveryDocument(fetched, diagnostics);
    }

    private async Task<JsonWebKeySet?> FetchAndValidateJwksAsync(
        string jwksUriRaw,
        bool requireHttps,
        List<OnboardingDiagnostic> diagnostics,
        CancellationToken ct)
    {
        var jwksUri = ValidateEndpointUri(jwksUriRaw, requireHttps, "OAuthJwksInvalidUrl", "jwks_uri");
        if (jwksUri.IsFailure)
        {
            diagnostics.Add(new OnboardingDiagnostic(
                DiagnosticSeverity.Error, jwksUri.Error.Code, "Invalid JWKS URL in discovery document",
                jwksUri.Error.Message,
                "Ensure your IdP publishes a valid HTTPS jwks_uri (or disable RequireHttpsMetadata only for local testing)."));
            return null;
        }

        var body = await FetchJsonBodyAsync(jwksUri.Value, "JWKS endpoint", diagnostics, ct);
        return body is null ? null : ParseJwks(body, diagnostics);
    }

    private async Task<string?> FetchJsonBodyAsync(
        Uri uri,
        string endpointLabel,
        List<OnboardingDiagnostic> diagnostics,
        CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(RequestTimeout);

        try
        {
            var client = httpClientFactory.CreateClient(HttpClientName);
            using var response = await client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, cts.Token);
            if (!response.IsSuccessStatusCode)
            {
                diagnostics.Add(ClassifyHttpStatus(response.StatusCode, endpointLabel));
                return null;
            }

            return await ReadBoundedBodyAsync(response.Content, endpointLabel, diagnostics, cts.Token);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            diagnostics.Add(ClassifyHttpException(ex, endpointLabel));
            return null;
        }
    }

    private static async Task<string?> ReadBoundedBodyAsync(
        HttpContent content,
        string endpointLabel,
        List<OnboardingDiagnostic> diagnostics,
        CancellationToken ct)
    {
        if (content.Headers.ContentLength is > MaxResponseBytes)
        {
            diagnostics.Add(new OnboardingDiagnostic(
                DiagnosticSeverity.Error, "OAuthResponseTooLarge", $"{endpointLabel} response too large",
                $"Response exceeded the {MaxResponseBytes / 1024} KB safety limit.",
                "Verify the URL points directly to the OIDC discovery or JWKS JSON endpoint."));
            return null;
        }

        var raw = await content.ReadAsStringAsync(ct);
        if (raw.Length <= MaxResponseBytes)
            return raw;

        diagnostics.Add(new OnboardingDiagnostic(
            DiagnosticSeverity.Error, "OAuthResponseTooLarge", $"{endpointLabel} response too large",
            $"Response exceeded the {MaxResponseBytes / 1024} KB safety limit.",
            "Verify the URL points directly to the OIDC discovery or JWKS JSON endpoint."));
        return null;
    }

    private static ParsedDiscovery? ParseDiscoveryDocument(string json, List<OnboardingDiagnostic> diagnostics)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
                return AddInvalidJsonError(diagnostics, "OIDC discovery response must be a JSON object.");

            var issuer = ReadString(doc.RootElement, "issuer");
            var jwksUri = ReadString(doc.RootElement, "jwks_uri");
            if (string.IsNullOrWhiteSpace(issuer) || string.IsNullOrWhiteSpace(jwksUri))
                return AddInvalidJsonError(diagnostics, "OIDC discovery document is missing required 'issuer' or 'jwks_uri' fields.");

            var tokenEndpoint = ReadString(doc.RootElement, "token_endpoint");
            AddDiscoveryDiagnostics(diagnostics, issuer, tokenEndpoint);
            return new ParsedDiscovery(issuer, jwksUri, tokenEndpoint);
        }
        catch (JsonException)
        {
            return AddInvalidJsonError(diagnostics, "OIDC discovery response was not valid JSON (did the URL return an HTML login page?).");
        }
    }

    private static void AddDiscoveryDiagnostics(
        List<OnboardingDiagnostic> diagnostics,
        string issuer,
        string? tokenEndpoint)
    {
        diagnostics.Add(new OnboardingDiagnostic(
            DiagnosticSeverity.Success, "OAuthDiscoverySucceeded", "OIDC discovery document verified",
            $"Discovered issuer '{issuer}'."));

        if (string.IsNullOrWhiteSpace(tokenEndpoint))
        {
            diagnostics.Add(new OnboardingDiagnostic(
                DiagnosticSeverity.Warning, "OAuthTokenEndpointMissing", "No token_endpoint advertised",
                "The discovery document did not include a token_endpoint.",
                "JWT validation will still work, but live credential testing and DotVault.Client OAuth auto-refresh require a token endpoint URL."));
        }
    }

    private static JsonWebKeySet? ParseJwks(string json, List<OnboardingDiagnostic> diagnostics)
    {
        try
        {
            var jwks = new JsonWebKeySet(json);
            if (jwks.Keys.Count == 0)
            {
                diagnostics.Add(new OnboardingDiagnostic(
                    DiagnosticSeverity.Error, "OAuthJwksEmpty", "JWKS contains no signing keys",
                    "The JWKS endpoint responded, but the 'keys' array is empty.",
                    "Confirm your identity provider has an active signing key published at its jwks_uri."));
                return null;
            }

            diagnostics.Add(new OnboardingDiagnostic(
                DiagnosticSeverity.Success, "OAuthJwksVerified", "JWKS signing keys verified",
                $"Fetched and parsed {jwks.Keys.Count} public signing key(s) from jwks_uri."));
            return jwks;
        }
        catch (Exception ex) when (ex is ArgumentException or JsonException)
        {
            diagnostics.Add(new OnboardingDiagnostic(
                DiagnosticSeverity.Error, "OAuthJwksInvalid", "Invalid JWKS JSON document",
                "The JWKS endpoint did not return a valid JWK Set.",
                "Inspect the jwks_uri returned by your IdP to ensure it serves valid RFC 7517 JSON."));
            return null;
        }
    }

    private static void AddTransportPolicyDiagnostic(
        List<OnboardingDiagnostic> diagnostics,
        Uri uri,
        bool requireHttps)
    {
        if (requireHttps || uri.IsLoopback)
            return;

        diagnostics.Add(new OnboardingDiagnostic(
            DiagnosticSeverity.Warning, "OAuthHttpsDisabled", "RequireHttpsMetadata is disabled",
            "Non-HTTPS metadata endpoints are permitted for a non-localhost address.",
            "Enable 'Require HTTPS for OIDC metadata discovery' before running DotVault in production."));
    }

    private static void AddExpectedIssuerDiagnostic(
        List<OnboardingDiagnostic> diagnostics,
        string discoveredIssuer,
        string? expectedIssuer)
    {
        var trimmed = expectedIssuer?.Trim();
        if (string.IsNullOrEmpty(trimmed) || string.Equals(trimmed, discoveredIssuer, StringComparison.Ordinal))
            return;

        diagnostics.Add(new OnboardingDiagnostic(
            DiagnosticSeverity.Warning, "OAuthIssuerAdjusted", "Issuer updated to match discovery document",
            $"Entered issuer '{trimmed}' differed from discovered issuer '{discoveredIssuer}'.",
            "Keep the exact issuer string (including or omitting any trailing slash) emitted in your IdP's JWT 'iss' claim."));
    }

    private static OnboardingDiagnostic ClassifyHttpStatus(HttpStatusCode statusCode, string endpointLabel)
    {
        var code = (int)statusCode;
        return code switch
        {
            >= 300 and < 400 => new(
                DiagnosticSeverity.Error, "OAuthRedirectBlocked", $"{endpointLabel} returned HTTP {code} redirect",
                "DotVault blocks automatic HTTP redirects during OIDC discovery to prevent SSRF.",
                "Update the URL to the final canonical address (for example, check http:// vs https:// or trailing path)."),
            404 => new(
                DiagnosticSeverity.Error, "OAuthEndpointNotFound", $"{endpointLabel} returned HTTP 404",
                "The identity provider did not recognize this URL.",
                "Verify the discovery path (typically ends with '/.well-known/openid-configuration')."),
            401 or 403 => new(
                DiagnosticSeverity.Error, "OAuthEndpointForbidden", $"{endpointLabel} returned HTTP {code}",
                "The endpoint refused unauthenticated access.",
                "OIDC discovery and JWKS endpoints must be publicly reachable by DotVault without bearer auth."),
            _ => new(
                DiagnosticSeverity.Error, "OAuthHttpError", $"{endpointLabel} returned HTTP {code}",
                "The identity provider returned an unexpected HTTP error status.",
                "Check the identity provider's health and logs, then click Discover OIDC again.")
        };
    }

    private static ParsedDiscovery? AddInvalidJsonError(List<OnboardingDiagnostic> diagnostics, string detail)
    {
        diagnostics.Add(new OnboardingDiagnostic(
            DiagnosticSeverity.Error, "OAuthDiscoveryInvalidDocument", "Invalid OIDC discovery document",
            detail,
            "Ensure the Metadata Address points directly to '/.well-known/openid-configuration'."));
        return null;
    }

    private static bool ContainsTlsException(Exception ex)
    {
        for (var cur = ex; cur is not null; cur = cur.InnerException)
        {
            if (cur is AuthenticationException)
                return true;
        }

        return false;
    }

    private static string? ReadString(JsonElement root, string name) =>
        root.TryGetProperty(name, out var prop) && prop.ValueKind == JsonValueKind.String
            ? prop.GetString()?.Trim()
            : null;

    private sealed record ParsedDiscovery(string Issuer, string JwksUri, string? TokenEndpoint);
}
