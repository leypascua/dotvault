using System.Security.Claims;
using DotVault.Server.Common;
using DotVault.Server.Configuration;
using DotVault.Server.Data.Persistence;
using DotVault.Server.Http;
using Microsoft.Extensions.Options;

namespace DotVault.Server.Auth;

public sealed class SecretReadAccessFilter(
    DotVaultDbContext db,
    AdminAccessEvaluator adminEvaluator,
    IOptions<DotVaultServerOptions> serverOptions) : IEndpointFilter
{
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var httpContext = context.HttpContext;
        if (httpContext.User.Identity?.IsAuthenticated != true)
            return Error.Unauthorized("Unauthenticated", "A valid OAuth bearer token is required.").ToProblemResult();

        var adminAccess = await adminEvaluator.EvaluateAsync(
            httpContext.User, httpContext.Connection.RemoteIpAddress, httpContext.RequestAborted);
        if (adminAccess != AdminAccessKind.None)
            return await next(context);

        var auth = serverOptions.Value.Auth;
        var isAllowed = await IsClientAuthorizedForContextAsync(httpContext, auth, httpContext.RequestAborted);
        return isAllowed
            ? await next(context)
            : Error.Forbidden("SecretReadDenied", "Client is not authorized to read secrets for this context.").ToProblemResult();
    }

    public static string? ResolveClientId(ClaimsPrincipal principal, string? primaryClaim)
    {
        if (!string.IsNullOrWhiteSpace(primaryClaim))
        {
            var primary = principal.FindFirst(primaryClaim)?.Value;
            if (!string.IsNullOrWhiteSpace(primary))
                return primary.Trim();
        }

        var azp = principal.FindFirst("azp")?.Value;
        if (!string.IsNullOrWhiteSpace(azp))
            return azp.Trim();

        var fallback = principal.FindFirst("client_id")?.Value;
        return string.IsNullOrWhiteSpace(fallback) ? null : fallback.Trim();
    }

    private async Task<bool> IsClientAuthorizedForContextAsync(
        HttpContext httpContext,
        AuthOptions auth,
        CancellationToken ct)
    {
        if (auth.IsBearerMode && !IsContextBearerToken(httpContext.User))
            return false;

        var clientId = ResolveClientId(httpContext.User, auth.OAuth.ClientIdClaim);
        var contextRoute = httpContext.Request.RouteValues["context"]?.ToString();
        var normalizedContext = InputNormalizer.NormalizeContextName(contextRoute);
        if (clientId is null || normalizedContext.IsFailure)
            return false;

        var vaultContext = await db.FindContextByNormalizedNameAsync(normalizedContext.Value.Normalized, ct);
        if (vaultContext is null || (auth.IsBearerMode && !MatchesTokenContext(httpContext.User, vaultContext.Id)))
            return false;

        var registeredClient = await db.FindContextClientAsync(vaultContext.Id, clientId, ct);
        return registeredClient is not null &&
               IpAllowlistMatcher.IsAllowed(httpContext.Connection.RemoteIpAddress, registeredClient.AllowedIpRanges);
    }

    private static bool IsContextBearerToken(ClaimsPrincipal principal) =>
        string.Equals(principal.FindFirst(DotVaultAuthClaims.TokenKindClaim)?.Value, DotVaultAuthClaims.TokenKindContext, StringComparison.Ordinal);

    private static bool MatchesTokenContext(ClaimsPrincipal principal, Guid contextId) =>
        string.Equals(principal.FindFirst(DotVaultAuthClaims.ContextIdClaim)?.Value, contextId.ToString("N"), StringComparison.Ordinal);
}
