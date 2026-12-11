using System.Net;
using System.Security.Claims;
using DotVault.Server.Configuration;
using DotVault.Server.Data.Persistence;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Options;

namespace DotVault.Server.Auth;

public enum AdminAccessKind
{
    None,
    Role,
    Client
}

public sealed class AdminAccessEvaluator(
    DotVaultDbContext db,
    IOptions<DotVaultServerOptions> serverOptions)
{
    public async Task<AdminAccessKind> EvaluateAsync(
        ClaimsPrincipal principal,
        IPAddress? remoteIp,
        CancellationToken ct)
    {
        if (principal.Identity?.IsAuthenticated != true)
            return AdminAccessKind.None;

        var auth = serverOptions.Value.Auth;
        if (auth.IsBearerMode)
            return await EvaluateBearerAdminAsync(principal, remoteIp, ct);

        if (principal.IsInRole(auth.OAuth.AdminRole))
            return AdminAccessKind.Role;

        var clientId = SecretReadAccessFilter.ResolveClientId(principal, auth.OAuth.ClientIdClaim);
        if (clientId is null)
            return AdminAccessKind.None;

        var adminClient = await db.FindAdminClientByClientIdAsync(clientId, ct);
        return adminClient is not null && IpAllowlistMatcher.IsAllowed(remoteIp, adminClient.AllowedIpRanges)
            ? AdminAccessKind.Client
            : AdminAccessKind.None;
    }

    private async Task<AdminAccessKind> EvaluateBearerAdminAsync(
        ClaimsPrincipal principal,
        IPAddress? remoteIp,
        CancellationToken ct)
    {
        if (!string.Equals(principal.FindFirst(DotVaultAuthClaims.TokenKindClaim)?.Value, DotVaultAuthClaims.TokenKindAdmin, StringComparison.Ordinal))
            return AdminAccessKind.None;

        var clientId = principal.FindFirst(DotVaultAuthClaims.ClientIdClaim)?.Value;
        if (string.IsNullOrWhiteSpace(clientId))
            return AdminAccessKind.None;

        var adminClient = await db.FindAdminClientByClientIdAsync(clientId, ct);
        return adminClient is not null && IpAllowlistMatcher.IsAllowed(remoteIp, adminClient.AllowedIpRanges)
            ? AdminAccessKind.Client
            : AdminAccessKind.None;
    }
}

public sealed class DotVaultAdminRequirement : IAuthorizationRequirement;

public sealed class DotVaultAdminAuthorizationHandler(
    IHttpContextAccessor httpContextAccessor,
    AdminAccessEvaluator evaluator) : AuthorizationHandler<DotVaultAdminRequirement>
{
    protected override async Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        DotVaultAdminRequirement requirement)
    {
        var httpContext = context.Resource as HttpContext ?? httpContextAccessor.HttpContext;
        var remoteIp = httpContext?.Connection.RemoteIpAddress;
        var ct = httpContext?.RequestAborted ?? CancellationToken.None;

        var access = await evaluator.EvaluateAsync(context.User, remoteIp, ct);
        if (access != AdminAccessKind.None)
            context.Succeed(requirement);
    }
}
