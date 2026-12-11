using System.Security.Claims;
using System.Text.Encodings.Web;
using DotVault.Server.Configuration;
using DotVault.Server.Data.Persistence;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;

namespace DotVault.Server.Auth;

public sealed class DotVaultBearerAuthenticationOptions : AuthenticationSchemeOptions;

public static class DotVaultAuthClaims
{
    public const string SchemeName = "DotVaultBearer";
    public const string TokenKindClaim = "dotvault_token_kind";
    public const string TokenKindAdmin = "admin";
    public const string TokenKindContext = "context";
    public const string ClientIdClaim = "client_id";
    public const string ClientEntityIdClaim = "dotvault_client_entity_id";
    public const string ContextIdClaim = "dotvault_context_id";
    public const string TokenIdClaim = "dotvault_token_id";
}

public sealed class DotVaultBearerAuthenticationHandler(
    IOptionsMonitor<DotVaultBearerAuthenticationOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder,
    DotVaultDbContext db,
    IOptions<DotVaultServerOptions> serverOptions,
    TimeProvider clock)
    : AuthenticationHandler<DotVaultBearerAuthenticationOptions>(options, logger, encoder)
{
    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var customHeader = serverOptions.Value.Auth.RequestHeader;
        if (!AuthHeaderExtractor.TryExtractBearerToken(Request.Headers, customHeader, out var rawToken, out var headerPresent))
            return headerPresent ? AuthenticateResult.Fail("Malformed bearer authorization header.") : AuthenticateResult.NoResult();

        if (!BearerTokenService.TryParse(rawToken, out var parsed) || parsed is null)
            return AuthenticateResult.Fail("Invalid DotVault bearer token format.");

        var now = clock.GetUtcNow().ToUniversalTime();
        var ct = Request.HttpContext.RequestAborted;
        return parsed.Kind == BearerTokenKind.Admin
            ? await AuthenticateAdminAsync(parsed, now, ct)
            : await AuthenticateContextClientAsync(parsed, now, ct);
    }

    private async Task<AuthenticateResult> AuthenticateAdminAsync(
        ParsedBearerToken parsed,
        DateTimeOffset now,
        CancellationToken ct)
    {
        var admin = await db.FindAdminClientByTokenIdAsync(parsed.TokenId, ct);
        if (admin is null || !BearerTokenService.VerifyHolderToken(admin, parsed, now))
            return AuthenticateResult.Fail("Invalid or expired bearer token.");

        var claims = new[]
        {
            new Claim(DotVaultAuthClaims.TokenKindClaim, DotVaultAuthClaims.TokenKindAdmin),
            new Claim(DotVaultAuthClaims.ClientIdClaim, admin.OAuthClientId),
            new Claim(DotVaultAuthClaims.ClientEntityIdClaim, admin.Id.ToString("N")),
            new Claim(DotVaultAuthClaims.TokenIdClaim, parsed.TokenId)
        };
        return BuildSuccessTicket(claims);
    }

    private async Task<AuthenticateResult> AuthenticateContextClientAsync(
        ParsedBearerToken parsed,
        DateTimeOffset now,
        CancellationToken ct)
    {
        var client = await db.FindContextClientByTokenIdAsync(parsed.TokenId, ct);
        if (client is null || !BearerTokenService.VerifyHolderToken(client, parsed, now))
            return AuthenticateResult.Fail("Invalid or expired bearer token.");

        var claims = new[]
        {
            new Claim(DotVaultAuthClaims.TokenKindClaim, DotVaultAuthClaims.TokenKindContext),
            new Claim(DotVaultAuthClaims.ClientIdClaim, client.OAuthClientId),
            new Claim(DotVaultAuthClaims.ClientEntityIdClaim, client.Id.ToString("N")),
            new Claim(DotVaultAuthClaims.ContextIdClaim, client.ContextId.ToString("N")),
            new Claim(DotVaultAuthClaims.TokenIdClaim, parsed.TokenId)
        };
        return BuildSuccessTicket(claims);
    }

    private AuthenticateResult BuildSuccessTicket(IEnumerable<Claim> claims)
    {
        var identity = new ClaimsIdentity(claims, Scheme.Name);
        var principal = new ClaimsPrincipal(identity);
        return AuthenticateResult.Success(new AuthenticationTicket(principal, Scheme.Name));
    }
}
