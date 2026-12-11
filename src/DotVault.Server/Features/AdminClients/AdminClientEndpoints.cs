using DotVault.Server.Auth;
using DotVault.Server.Configuration;
using DotVault.Server.Data.Persistence;
using DotVault.Server.Features.Clients;
using DotVault.Server.Http;
using Microsoft.Extensions.Options;

namespace DotVault.Server.Features.AdminClients;

public static class AdminClientEndpoints
{
    public static IEndpointRouteBuilder MapAdminClientEndpoints(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/api/v1/admin-clients")
            .RequireAuthorization(OAuthSetup.AdminPolicyName);

        group.MapGet("/", async (DotVaultDbContext db, CancellationToken ct) =>
            (await AdminClientHandlers.ListAsync(db, ct)).ToHttpResult());

        group.MapPost("/", async (
            CreateAdminClientRequest req,
            HttpContext httpContext,
            IOptions<DotVaultServerOptions> serverOptions,
            DotVaultDbContext db,
            TimeProvider clock,
            ILoggerFactory loggerFactory,
            CancellationToken ct) =>
            (await AdminClientHandlers.CreateAsync(
                req, serverOptions.Value.Auth, db, clock,
                loggerFactory.CreateLogger("DotVault.Server.AdminClients"), ct))
                .ToCreatedHttpResult(httpContext, dto => $"/api/v1/admin-clients/{Uri.EscapeDataString(dto.ClientId)}"));

        group.MapPut("/{clientId}", async (string clientId, UpdateAdminClientRequest req, DotVaultDbContext db, TimeProvider clock, CancellationToken ct) =>
            (await AdminClientHandlers.UpdateAsync(clientId, req, db, clock, ct)).ToHttpResult());

        group.MapPost("/{clientId}/rotate-token", async (
            string clientId,
            RotateClientTokenRequest? req,
            IOptions<DotVaultServerOptions> serverOptions,
            DotVaultDbContext db,
            TimeProvider clock,
            ILoggerFactory loggerFactory,
            CancellationToken ct) =>
            (await AdminClientHandlers.RotateTokenAsync(
                clientId, req, serverOptions.Value.Auth, db, clock,
                loggerFactory.CreateLogger("DotVault.Server.AdminClients"), ct)).ToHttpResult());

        group.MapDelete("/{clientId}", async (
            string clientId,
            HttpContext httpContext,
            IOptions<DotVaultServerOptions> serverOptions,
            DotVaultDbContext db,
            CancellationToken ct) =>
        {
            var auth = serverOptions.Value.Auth;
            var isRoleAdmin = auth.IsOAuthMode && httpContext.User.IsInRole(auth.OAuth.AdminRole);
            return (await AdminClientHandlers.DeleteAsync(clientId, isRoleAdmin, db, ct)).ToNoContentHttpResult();
        });

        return app;
    }
}
