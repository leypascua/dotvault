using System.Net;
using System.Security.Claims;
using System.Text.Json;
using DotVault.Server.Auth;
using DotVault.Server.Common;
using DotVault.Server.Features.Clients;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace DotVault.Server.Features.Onboarding;

public sealed class OnboardingClientCredentialTester(
    IHttpClientFactory httpClientFactory,
    OnboardingOidcValidator oidcValidator,
    TimeProvider clock)
{
    private const int MaxTokenBodyBytes = 256 * 1024;
    private static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(10);
    private static readonly string[] CandidateClientIdClaims = ["azp", "client_id", "appid", "sub"];

    public async Task<Result<TestClientCredentialsResponse>> TestAsync(
        TestClientCredentialsRequest request,
        IPAddress? callerIp,
        CancellationToken ct)
    {
        var validated = ValidateInputs(request);
        if (validated.IsFailure)
            return validated.Error;

        var diagnostics = new List<OnboardingDiagnostic>();
        var ipAllowed = EvaluateCallerIp(callerIp, validated.Value.AllowedIpRanges, diagnostics);

        var bundleResult = await oidcValidator.FetchDiscoveryAndJwksAsync(
            validated.Value.MetadataUri, validated.Value.RequireHttpsMetadata, ct);
        if (bundleResult.IsFailure)
            return BuildEarlyFailure(diagnostics, ipAllowed, bundleResult.Error.Code, "OIDC discovery / JWKS failed",
                bundleResult.Error.Message, "Return to Step 3 (OAuth / OIDC) and click Discover OIDC to resolve connectivity first.");

        var tokenUriResult = ResolveTokenEndpoint(request.TokenEndpoint, bundleResult.Value.TokenEndpoint, validated.Value.RequireHttpsMetadata);
        if (tokenUriResult.IsFailure)
            return BuildEarlyFailure(diagnostics, ipAllowed, tokenUriResult.Error.Code, "Token endpoint unavailable",
                tokenUriResult.Error.Message, "Provide a valid OAuth token endpoint URL or ensure your IdP advertises 'token_endpoint' in discovery.");

        var accessToken = await AcquireAccessTokenAsync(tokenUriResult.Value, validated.Value, request.ClientSecret, diagnostics, ct);
        if (accessToken is null)
            return BuildTokenFailedResponse(diagnostics, ipAllowed);

        return await EvaluateJwtAsync(accessToken, validated.Value, bundleResult.Value, ipAllowed, diagnostics);
    }

    private static Result<ValidatedCredentialTest> ValidateInputs(TestClientCredentialsRequest req)
    {
        var meta = OnboardingOidcValidator.ValidateMetadataUri(req.OAuth.MetadataAddress, req.OAuth.RequireHttpsMetadata);
        if (meta.IsFailure)
            return meta.Error;

        var clientId = ClientHandlers.ValidateClientId(req.ClientId);
        if (clientId.IsFailure)
            return clientId.Error;

        if (string.IsNullOrWhiteSpace(req.ClientSecret))
            return Error.Validation("InvalidClientSecret", "Client Secret is required to run a live credential test.");

        var ips = IpAllowlistMatcher.ValidateAndNormalize(req.AllowedIpRanges);
        if (ips.IsFailure)
            return ips.Error;

        var issuer = string.IsNullOrWhiteSpace(req.OAuth.Issuer) ? string.Empty : req.OAuth.Issuer.Trim();
        var audience = string.IsNullOrWhiteSpace(req.OAuth.Audience) ? "dotvault-server" : req.OAuth.Audience.Trim();
        var rolesClaim = string.IsNullOrWhiteSpace(req.OAuth.RolesClaim) ? "roles" : req.OAuth.RolesClaim.Trim();
        var adminRole = string.IsNullOrWhiteSpace(req.OAuth.AdminRole) ? "dotvault.Admin" : req.OAuth.AdminRole.Trim();
        var clientIdClaim = req.OAuth.ClientIdClaim?.Trim() ?? string.Empty;
        var isAdmin = !string.Equals(req.TargetRole?.Trim(), "ContextClient", StringComparison.OrdinalIgnoreCase);

        return new ValidatedCredentialTest(
            meta.Value, issuer, audience, rolesClaim, adminRole, clientIdClaim,
            req.OAuth.RequireHttpsMetadata, clientId.Value, ips.Value, req.Scope?.Trim(), isAdmin);
    }

    private static Result<Uri> ResolveTokenEndpoint(string? explicitEndpoint, string? discoveredEndpoint, bool requireHttps)
    {
        var candidate = !string.IsNullOrWhiteSpace(explicitEndpoint) ? explicitEndpoint : discoveredEndpoint;
        if (string.IsNullOrWhiteSpace(candidate))
            return Error.Validation("TokenEndpointMissing", "No OAuth token endpoint was provided or discovered.");

        return OnboardingOidcValidator.ValidateEndpointUri(candidate, requireHttps, "InvalidTokenEndpoint", "TokenEndpoint");
    }

    private static bool EvaluateCallerIp(
        IPAddress? callerIp,
        string allowedIpRanges,
        List<OnboardingDiagnostic> diagnostics)
    {
        var normalized = callerIp is not null ? IpAllowlistMatcher.NormalizeIp(callerIp) : IPAddress.Loopback;
        var allowed = IpAllowlistMatcher.IsAllowed(normalized, allowedIpRanges);
        if (allowed)
        {
            diagnostics.Add(new OnboardingDiagnostic(
                DiagnosticSeverity.Success, "CallerIpAllowed", "IP allowlist matches current host",
                $"Current request IP ({normalized}) is permitted by '{allowedIpRanges}'."));
            return true;
        }

        diagnostics.Add(new OnboardingDiagnostic(
            DiagnosticSeverity.Warning, "CallerIpNotInAllowlist", "Current IP is outside Allowed IP Ranges",
            $"Your current IP ({normalized}) is not matched by '{allowedIpRanges}'.",
            $"This is expected if the client runs on another server; otherwise include '{normalized}/32' in Allowed IP Ranges to avoid 403 Forbidden."));
        return false;
    }

    private async Task<string?> AcquireAccessTokenAsync(
        Uri tokenEndpoint,
        ValidatedCredentialTest input,
        string clientSecret,
        List<OnboardingDiagnostic> diagnostics,
        CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(RequestTimeout);

        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = input.ClientId,
            ["client_secret"] = clientSecret
        };
        if (!string.IsNullOrEmpty(input.Scope))
            form["scope"] = input.Scope;

        try
        {
            var client = httpClientFactory.CreateClient(OnboardingOidcValidator.HttpClientName);
            using var content = new FormUrlEncodedContent(form);
            using var response = await client.PostAsync(tokenEndpoint, content, cts.Token);
            var body = await ReadBoundedAsync(response.Content, cts.Token);
            return response.IsSuccessStatusCode
                ? ParseAccessToken(body, diagnostics)
                : AddTokenHttpError(response.StatusCode, body, diagnostics);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            diagnostics.Add(OnboardingOidcValidator.ClassifyHttpException(ex, "OAuth token endpoint"));
            return null;
        }
    }

    private static async Task<string> ReadBoundedAsync(HttpContent content, CancellationToken ct)
    {
        var raw = await content.ReadAsStringAsync(ct);
        return raw.Length > MaxTokenBodyBytes ? raw[..MaxTokenBodyBytes] : raw;
    }

    private static string? ParseAccessToken(string body, List<OnboardingDiagnostic> diagnostics)
    {
        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.ValueKind == JsonValueKind.Object &&
                doc.RootElement.TryGetProperty("access_token", out var prop) &&
                prop.ValueKind == JsonValueKind.String &&
                !string.IsNullOrWhiteSpace(prop.GetString()))
            {
                diagnostics.Add(new OnboardingDiagnostic(
                    DiagnosticSeverity.Success, "TokenAcquired", "OAuth token acquired",
                    "Identity provider accepted client_credentials and issued an access token."));
                return prop.GetString()!.Trim();
            }
        }
        catch (JsonException) { }

        diagnostics.Add(new OnboardingDiagnostic(
            DiagnosticSeverity.Error, "TokenMissingInResponse", "Token response missing access_token",
            "The token endpoint returned HTTP 200 but did not contain a valid JSON 'access_token' field.",
            "Verify the Token Endpoint URL points to your IdP's OAuth 2.0 token endpoint."));
        return null;
    }

    private static string? AddTokenHttpError(
        HttpStatusCode statusCode,
        string body,
        List<OnboardingDiagnostic> diagnostics)
    {
        var (oauthError, _) = TryReadOAuthError(body);
        diagnostics.Add(BuildTokenErrorDiagnostic((int)statusCode, oauthError));
        return null;
    }

    private static OnboardingDiagnostic BuildTokenErrorDiagnostic(int statusCode, string? oauthError) => oauthError switch
    {
        "invalid_client" => new(
            DiagnosticSeverity.Error, "OAuthInvalidClient", "Client authentication rejected (invalid_client)",
            $"Token endpoint returned HTTP {statusCode} with error 'invalid_client'.",
            "Verify Client ID and Client Secret in your IdP, and confirm client_secret_post authentication is enabled."),
        "invalid_scope" => new(
            DiagnosticSeverity.Error, "OAuthInvalidScope", "Requested scope rejected (invalid_scope)",
            $"Token endpoint returned HTTP {statusCode} with error 'invalid_scope'.",
            "Check the Scope value against the scopes allowed for this client in your identity provider."),
        "unauthorized_client" => new(
            DiagnosticSeverity.Error, "OAuthUnauthorizedClient", "Client not permitted for client_credentials",
            $"Token endpoint returned HTTP {statusCode} with error 'unauthorized_client'.",
            "Enable the 'client_credentials' grant type for this OAuth client in your identity provider."),
        _ => new(
            DiagnosticSeverity.Error, "OAuthTokenRequestFailed", $"Token request failed (HTTP {statusCode})",
            string.IsNullOrEmpty(oauthError)
                ? "The token endpoint rejected the client_credentials request."
                : $"The token endpoint returned error '{oauthError}'.",
            "Verify Client ID, Client Secret, Scope, and Token Endpoint URL in your identity provider.")
    };

    private static (string? Error, string? Description) TryReadOAuthError(string body)
    {
        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
                return (null, null);

            var err = doc.RootElement.TryGetProperty("error", out var e) && e.ValueKind == JsonValueKind.String ? e.GetString() : null;
            var desc = doc.RootElement.TryGetProperty("error_description", out var d) && d.ValueKind == JsonValueKind.String ? d.GetString() : null;
            return (err, desc);
        }
        catch (JsonException)
        {
            return (null, null);
        }
    }

    private async Task<TestClientCredentialsResponse> EvaluateJwtAsync(
        string accessToken,
        ValidatedCredentialTest input,
        OidcDiscoveryBundle bundle,
        bool ipAllowed,
        List<OnboardingDiagnostic> diagnostics)
    {
        var expectedIssuer = string.IsNullOrEmpty(input.Issuer) ? bundle.Issuer : input.Issuer;
        var handler = new JsonWebTokenHandler { MapInboundClaims = false };
        if (!handler.CanReadToken(accessToken))
            return BuildOpaqueTokenFailure(ipAllowed, diagnostics);

        var validation = await handler.ValidateTokenAsync(accessToken, BuildValidationParameters(expectedIssuer, bundle.Jwks));
        if (!validation.IsValid)
            return HandleInvalidSignatureOrIssuer(handler, accessToken, expectedIssuer, validation.Exception, ipAllowed, diagnostics);

        diagnostics.Add(new OnboardingDiagnostic(
            DiagnosticSeverity.Success, "JwtSignatureValid", "JWT signature, issuer & lifetime valid",
            $"Verified token signature against JWKS and confirmed issuer '{expectedIssuer}'."));

        return EvaluateClaims(new ClaimsPrincipal(validation.ClaimsIdentity), input, ipAllowed, diagnostics);
    }

    private static TestClientCredentialsResponse BuildOpaqueTokenFailure(
        bool ipAllowed,
        List<OnboardingDiagnostic> diagnostics)
    {
        diagnostics.Add(new OnboardingDiagnostic(
            DiagnosticSeverity.Error, "TokenNotJwt", "Access token is not a JWT",
            "The issued access token is opaque rather than a signed JWT.",
            "Configure your identity provider to issue JWT access tokens for this client / audience (DotVault validates JWTs via JWKS)."));
        return new TestClientCredentialsResponse(false, true, false, false, false, ipAllowed, false, null, diagnostics);
    }

    private static TestClientCredentialsResponse EvaluateClaims(
        ClaimsPrincipal principal,
        ValidatedCredentialTest input,
        bool ipAllowed,
        List<OnboardingDiagnostic> diagnostics)
    {
        var audOk = EvaluateAudience(principal, input.Audience, diagnostics);
        var (clientOk, resolvedId) = EvaluateClientId(principal, input, diagnostics);
        var hasAdminRole = EvaluateAdminRole(principal, input, diagnostics);

        return new TestClientCredentialsResponse(
            audOk && clientOk, true, true, audOk, clientOk, ipAllowed, hasAdminRole, resolvedId, diagnostics);
    }

    private TokenValidationParameters BuildValidationParameters(string expectedIssuer, JsonWebKeySet jwks) => new()
    {
        ValidateIssuerSigningKey = true,
        IssuerSigningKeys = jwks.GetSigningKeys(),
        ValidateIssuer = true,
        ValidIssuer = expectedIssuer,
        ValidateAudience = false,
        ValidateLifetime = true,
        ClockSkew = TimeSpan.FromMinutes(2),
        LifetimeValidator = (notBefore, expires, _, _) =>
        {
            var now = clock.GetUtcNow().UtcDateTime;
            return (notBefore is null || notBefore <= now.AddMinutes(2)) && (expires is null || expires > now.AddMinutes(-2));
        }
    };

    private static TestClientCredentialsResponse HandleInvalidSignatureOrIssuer(
        JsonWebTokenHandler handler,
        string accessToken,
        string expectedIssuer,
        Exception? exception,
        bool ipAllowed,
        List<OnboardingDiagnostic> diagnostics)
    {
        var token = handler.ReadJsonWebToken(accessToken);
        if (exception is SecurityTokenInvalidIssuerException)
        {
            diagnostics.Add(new OnboardingDiagnostic(
                DiagnosticSeverity.Error, "JwtIssuerMismatch", "JWT issuer ('iss') mismatch",
                $"Token 'iss' is '{token.Issuer}', but Step 3 is configured with '{expectedIssuer}'.",
                "Update Step 3's Issuer field to match the exact 'iss' value emitted by your IdP (check trailing slashes)."));
        }
        else if (exception is SecurityTokenExpiredException or SecurityTokenNotYetValidException)
        {
            diagnostics.Add(new OnboardingDiagnostic(
                DiagnosticSeverity.Error, "JwtLifetimeInvalid", "JWT lifetime check failed",
                "The issued token is expired or not yet valid according to this server's clock.",
                "Verify NTP / system clock synchronization between the DotVault host and your identity provider."));
        }
        else
        {
            diagnostics.Add(new OnboardingDiagnostic(
                DiagnosticSeverity.Error, "JwtSignatureInvalid", "JWT signature verification failed",
                "Could not verify the token signature using the public keys published at jwks_uri.",
                "Confirm the IdP signs this client's access tokens using keys published at its OIDC jwks_uri."));
        }

        return new TestClientCredentialsResponse(false, true, false, false, false, ipAllowed, false, null, diagnostics);
    }

    private static bool EvaluateAudience(
        ClaimsPrincipal principal,
        string expectedAudience,
        List<OnboardingDiagnostic> diagnostics)
    {
        var audiences = principal.FindAll("aud").Select(c => c.Value).Distinct(StringComparer.Ordinal).ToList();
        if (audiences.Contains(expectedAudience, StringComparer.Ordinal))
        {
            diagnostics.Add(new OnboardingDiagnostic(
                DiagnosticSeverity.Success, "JwtAudienceValid", "JWT audience matches",
                $"Token 'aud' includes configured audience '{expectedAudience}'."));
            return true;
        }

        var actualDisplay = audiences.Count > 0 ? string.Join(", ", audiences) : "(none)";
        diagnostics.Add(new OnboardingDiagnostic(
            DiagnosticSeverity.Error, "JwtAudienceMismatch", "JWT audience ('aud') mismatch",
            $"Expected audience '{expectedAudience}', but token contained: {actualDisplay}.",
            "Either update Step 3's Audience field to match your token's 'aud', or configure your IdP/Scope to issue tokens for this audience."));
        return false;
    }

    private static (bool Matched, string? ResolvedClientId) EvaluateClientId(
        ClaimsPrincipal principal,
        ValidatedCredentialTest input,
        List<OnboardingDiagnostic> diagnostics)
    {
        var resolved = SecretReadAccessFilter.ResolveClientId(principal, input.ClientIdClaim);
        if (string.Equals(resolved, input.ClientId, StringComparison.Ordinal))
        {
            diagnostics.Add(new OnboardingDiagnostic(
                DiagnosticSeverity.Success, "JwtClientIdMatched", "Client ID claim matched",
                $"Extracted client ID '{resolved}' matches '{input.ClientId}'."));
            return (true, resolved);
        }

        var presentCandidates = CandidateClientIdClaims
            .Select(name => (Name: name, Value: principal.FindFirst(name)?.Value))
            .Where(x => !string.IsNullOrWhiteSpace(x.Value))
            .Select(x => $"{x.Name}='{x.Value}'")
            .ToList();

        var foundHint = presentCandidates.Count > 0
            ? $"Found candidate claims: {string.Join(", ", presentCandidates)}."
            : "None of azp, client_id, appid, or sub were present in the token.";

        diagnostics.Add(new OnboardingDiagnostic(
            DiagnosticSeverity.Error, "JwtClientIdMismatch", "Client ID claim did not match",
            $"DotVault extracted '{resolved ?? "(none)"}' using Client ID Claim '{(string.IsNullOrEmpty(input.ClientIdClaim) ? "azp -> client_id" : input.ClientIdClaim)}', expected '{input.ClientId}'. {foundHint}",
            "Set Step 3's 'Client ID Claim' field to the claim holding your client ID, or update the Client ID field to match."));
        return (false, resolved);
    }

    private static bool EvaluateAdminRole(
        ClaimsPrincipal principal,
        ValidatedCredentialTest input,
        List<OnboardingDiagnostic> diagnostics)
    {
        var roles = principal.FindAll(input.RolesClaim).Select(c => c.Value).ToList();
        var hasRole = roles.Contains(input.AdminRole, StringComparer.Ordinal);
        if (!input.IsAdminTarget)
            return hasRole;

        diagnostics.Add(hasRole
            ? new OnboardingDiagnostic(
                DiagnosticSeverity.Info, "JwtHasAdminRole", "Token also carries Admin Role",
                $"Claim '{input.RolesClaim}' includes '{input.AdminRole}'. This client will have admin access via both Admin Role and AdminClient + IP.")
            : new OnboardingDiagnostic(
                DiagnosticSeverity.Info, "JwtNoAdminRole", "Admin access relies on AdminClient + IP",
                $"Claim '{input.RolesClaim}' does not include '{input.AdminRole}'. This is fine because DotVault authorizes registered AdminClients by Client ID + Allowed IP Ranges."));
        return hasRole;
    }

    private static TestClientCredentialsResponse BuildEarlyFailure(
        List<OnboardingDiagnostic> diagnostics,
        bool ipAllowed,
        string code,
        string title,
        string detail,
        string remediation)
    {
        diagnostics.Add(new OnboardingDiagnostic(DiagnosticSeverity.Error, code, title, detail, remediation));
        return BuildTokenFailedResponse(diagnostics, ipAllowed);
    }

    private static TestClientCredentialsResponse BuildTokenFailedResponse(
        List<OnboardingDiagnostic> diagnostics,
        bool ipAllowed) =>
        new(false, false, false, false, false, ipAllowed, false, null, diagnostics);

    private sealed record ValidatedCredentialTest(
        Uri MetadataUri,
        string Issuer,
        string Audience,
        string RolesClaim,
        string AdminRole,
        string ClientIdClaim,
        bool RequireHttpsMetadata,
        string ClientId,
        string AllowedIpRanges,
        string? Scope,
        bool IsAdminTarget);
}
