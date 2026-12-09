using DotVault.Server.Auth;
using DotVault.Server.Configuration;
using DotVault.Server.Data.Persistence;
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

        group.MapPost("/", async (CreateAdminClientRequest req, HttpContext httpContext, DotVaultDbContext db, TimeProvider clock, CancellationToken ct) =>
            (await AdminClientHandlers.CreateAsync(req, db, clock, ct))
                .ToCreatedHttpResult(httpContext, dto => $"/api/v1/admin-clients/{Uri.EscapeDataString(dto.ClientId)}"));

        group.MapPut("/{clientId}", async (string clientId, UpdateAdminClientRequest req, DotVaultDbContext db, TimeProvider clock, CancellationToken ct) =>
            (await AdminClientHandlers.UpdateAsync(clientId, req, db, clock, ct)).ToHttpResult());

        group.MapDelete("/{clientId}", async (
            string clientId,
            HttpContext httpContext,
            IOptions<DotVaultServerOptions> serverOptions,
            DotVaultDbContext db,
            CancellationToken ct) =>
        {
            var isRoleAdmin = httpContext.User.IsInRole(serverOptions.Value.Auth.OAuth.AdminRole);
            return (await AdminClientHandlers.DeleteAsync(clientId, isRoleAdmin, db, ct)).ToNoContentHttpResult();
        });

        return app;
    }
}
