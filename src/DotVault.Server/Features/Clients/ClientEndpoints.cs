using DotVault.Server.Auth;
using DotVault.Server.Configuration;
using DotVault.Server.Data.Persistence;
using DotVault.Server.Http;
using Microsoft.Extensions.Options;

namespace DotVault.Server.Features.Clients;

public static class ClientEndpoints
{
    public static IEndpointRouteBuilder MapClientEndpoints(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/api/v1/contexts/{context}/clients")
            .RequireAuthorization(OAuthSetup.AdminPolicyName);

        group.MapPost("/", async (
            string context,
            UpsertClientRequest req,
            HttpContext httpContext,
            IOptions<DotVaultServerOptions> serverOptions,
            DotVaultDbContext db,
            TimeProvider clock,
            ILoggerFactory loggerFactory,
            CancellationToken ct) =>
        {
            var result = await ClientHandlers.UpsertClientAsync(
                context, req, serverOptions.Value.Auth, db, clock, loggerFactory.CreateLogger("DotVault.Server.Clients"), ct);
            if (result.IsFailure)
                return result.Error.ToProblemResult();

            var dto = result.Value.Client;
            return result.Value.Created
                ? Results.Created(
                    ResultHttpExtensions.BuildLocation(httpContext, $"/api/v1/contexts/{Uri.EscapeDataString(context)}/clients/{Uri.EscapeDataString(dto.ClientId)}"),
                    dto)
                : Results.Ok(dto);
        });

        group.MapPost("/{clientId}/rotate-token", async (
            string context,
            string clientId,
            RotateClientTokenRequest? req,
            IOptions<DotVaultServerOptions> serverOptions,
            DotVaultDbContext db,
            TimeProvider clock,
            ILoggerFactory loggerFactory,
            CancellationToken ct) =>
            (await ClientHandlers.RotateTokenAsync(
                context, clientId, req, serverOptions.Value.Auth, db, clock,
                loggerFactory.CreateLogger("DotVault.Server.Clients"), ct)).ToHttpResult());

        group.MapGet("/", async (string context, DotVaultDbContext db, CancellationToken ct) =>
            (await ClientHandlers.ListClientsAsync(context, db, ct)).ToHttpResult());

        group.MapDelete("/{clientId}", async (string context, string clientId, DotVaultDbContext db, CancellationToken ct) =>
            (await ClientHandlers.DeleteClientAsync(context, clientId, db, ct)).ToNoContentHttpResult());

        return app;
    }
}
