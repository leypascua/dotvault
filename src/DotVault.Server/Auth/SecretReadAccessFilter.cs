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

        var oauth = serverOptions.Value.Auth.OAuth;
        var isAllowed = await IsClientAuthorizedForContextAsync(httpContext, oauth, httpContext.RequestAborted);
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
        OAuthOptions oauth,
        CancellationToken ct)
    {
        var clientId = ResolveClientId(httpContext.User, oauth.ClientIdClaim);
        var contextRoute = httpContext.Request.RouteValues["context"]?.ToString();
        var normalizedContext = InputNormalizer.NormalizeContextName(contextRoute);
        if (clientId is null || normalizedContext.IsFailure)
            return false;

        var vaultContext = await db.FindContextByNormalizedNameAsync(normalizedContext.Value.Normalized, ct);
        if (vaultContext is null)
            return false;

        var registeredClient = await db.FindContextClientAsync(vaultContext.Id, clientId, ct);
        if (registeredClient is null)
            return false;

        return IpAllowlistMatcher.IsAllowed(httpContext.Connection.RemoteIpAddress, registeredClient.AllowedIpRanges);
    }
}
