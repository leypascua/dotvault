using System.Security.Claims;
using DotVault.Server.Auth;
using DotVault.Server.Common;
using DotVault.Server.Configuration;
using DotVault.Server.Data.Persistence;
using DotVault.Server.Features.Clients;
using DotVault.Server.Http;
using Microsoft.Extensions.Options;

namespace DotVault.Server.Features.Auth;

public static class AuthEndpoints
{
    public static IEndpointRouteBuilder MapAuthEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapPost("/api/v1/auth/rotate-token", async (
            RotateClientTokenRequest? req,
            HttpContext httpContext,
            IOptions<DotVaultServerOptions> serverOptions,
            DotVaultDbContext db,
            TimeProvider clock,
            ILoggerFactory loggerFactory,
            CancellationToken ct) =>
            (await SelfRotateAsync(
                req, httpContext, serverOptions.Value.Auth, db, clock,
                loggerFactory.CreateLogger("DotVault.Server.Auth"), ct)).ToHttpResult())
            .RequireAuthorization(OAuthSetup.AuthenticatedPolicyName);

        return app;
    }

    public static async Task<Result<RotatedBearerTokenResponse>> SelfRotateAsync(
        RotateClientTokenRequest? request,
        HttpContext httpContext,
        AuthOptions authOptions,
        DotVaultDbContext db,
        TimeProvider clock,
        ILogger logger,
        CancellationToken ct)
    {
        if (!authOptions.IsBearerMode)
            return Error.Validation("BearerAuthDisabled", "Self-rotation is only available when Auth:Mode is 'Bearer'.");

        var lifetime = BearerTokenService.ResolveLifetimeDays(request?.TokenLifetimeDays, authOptions.Bearer);
        if (lifetime.IsFailure) return lifetime.Error;

        var grace = BearerTokenService.ResolveGraceMinutes(request?.GraceMinutes, authOptions.Bearer);
        if (grace.IsFailure) return grace.Error;

        var principal = httpContext.User;
        var kind = principal.FindFirst(DotVaultAuthClaims.TokenKindClaim)?.Value;
        if (!TryGetEntityId(principal, out var entityId))
            return Error.Unauthorized("InvalidTokenClaims", "Authenticated principal does not carry a rotatable bearer token.");

        var remoteIp = httpContext.Connection.RemoteIpAddress;
        var now = clock.GetUtcNow().ToUniversalTime();
        return kind switch
        {
            DotVaultAuthClaims.TokenKindAdmin => await RotateSelfAdminAsync(entityId, remoteIp, lifetime.Value, grace.Value, now, db, logger, ct),
            DotVaultAuthClaims.TokenKindContext => await RotateSelfContextAsync(entityId, remoteIp, authOptions.Bearer, lifetime.Value, grace.Value, now, db, logger, ct),
            _ => Error.Unauthorized("InvalidTokenClaims", "Authenticated principal does not carry a rotatable bearer token.")
        };
    }

    private static async Task<Result<RotatedBearerTokenResponse>> RotateSelfAdminAsync(
        Guid entityId,
        System.Net.IPAddress? remoteIp,
        int lifetimeDays,
        int graceMinutes,
        DateTimeOffset now,
        DotVaultDbContext db,
        ILogger logger,
        CancellationToken ct)
    {
        var admin = await db.FindAdminClientByIdForUpdateAsync(entityId, ct);
        if (admin is null || !IpAllowlistMatcher.IsAllowed(remoteIp, admin.AllowedIpRanges))
            return Error.Forbidden("TokenRotationDenied", "Caller is not authorized to rotate this token from the current IP address.");

        var issued = BearerTokenService.RotateToken(admin, BearerTokenKind.Admin, lifetimeDays, graceMinutes, now);
        admin.UpdatedAtUtc = now;
        await db.SaveChangesAsync(ct);

        logger.LogInformation("Admin client {ClientId} self-rotated bearer token {TokenId} from {RemoteIp}, expiring {ExpiresAtUtc:O}.",
            admin.OAuthClientId, issued.TokenId, remoteIp, issued.ExpiresAtUtc);
        return new RotatedBearerTokenResponse(admin.OAuthClientId, issued.Token, issued.ExpiresAtUtc, issued.PreviousTokenExpiresAtUtc);
    }

    private static async Task<Result<RotatedBearerTokenResponse>> RotateSelfContextAsync(
        Guid entityId,
        System.Net.IPAddress? remoteIp,
        BearerAuthOptions bearerOptions,
        int lifetimeDays,
        int graceMinutes,
        DateTimeOffset now,
        DotVaultDbContext db,
        ILogger logger,
        CancellationToken ct)
    {
        if (!bearerOptions.AllowSelfRotation)
            return Error.Forbidden("SelfRotationDisabled", "Context client self-rotation is disabled by server configuration.");

        var client = await db.FindContextClientByIdForUpdateAsync(entityId, ct);
        if (client is null || !IpAllowlistMatcher.IsAllowed(remoteIp, client.AllowedIpRanges))
            return Error.Forbidden("TokenRotationDenied", "Caller is not authorized to rotate this token from the current IP address.");

        var issued = BearerTokenService.RotateToken(client, BearerTokenKind.Context, lifetimeDays, graceMinutes, now);
        client.UpdatedAtUtc = now;
        await db.SaveChangesAsync(ct);

        logger.LogInformation("Context client {ClientId} (ContextId={ContextId}) self-rotated bearer token {TokenId} from {RemoteIp}, expiring {ExpiresAtUtc:O}.",
            client.OAuthClientId, client.ContextId, issued.TokenId, remoteIp, issued.ExpiresAtUtc);
        return new RotatedBearerTokenResponse(client.OAuthClientId, issued.Token, issued.ExpiresAtUtc, issued.PreviousTokenExpiresAtUtc);
    }

    private static bool TryGetEntityId(ClaimsPrincipal principal, out Guid id) =>
        Guid.TryParseExact(principal.FindFirst(DotVaultAuthClaims.ClientEntityIdClaim)?.Value, "N", out id);
}
