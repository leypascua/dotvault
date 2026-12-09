using DotVault.Server.Auth;
using DotVault.Server.Data.Persistence;
using DotVault.Server.Http;

namespace DotVault.Server.Features.Clients;

public static class ClientEndpoints
{
    public static IEndpointRouteBuilder MapClientEndpoints(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/api/v1/contexts/{context}/clients")
            .RequireAuthorization(OAuthSetup.AdminPolicyName);

        group.MapPost("/", async (string context, UpsertClientRequest req, HttpContext httpContext, DotVaultDbContext db, TimeProvider clock, CancellationToken ct) =>
        {
            var result = await ClientHandlers.UpsertClientAsync(context, req, db, clock, ct);
            if (result.IsFailure)
                return result.Error.ToProblemResult();

            var dto = result.Value.Client;
            return result.Value.Created
                ? Results.Created(
                    ResultHttpExtensions.BuildLocation(httpContext, $"/api/v1/contexts/{Uri.EscapeDataString(context)}/clients/{Uri.EscapeDataString(dto.ClientId)}"),
                    dto)
                : Results.Ok(dto);
        });

        group.MapGet("/", async (string context, DotVaultDbContext db, CancellationToken ct) =>
            (await ClientHandlers.ListClientsAsync(context, db, ct)).ToHttpResult());

        group.MapDelete("/{clientId}", async (string context, string clientId, DotVaultDbContext db, CancellationToken ct) =>
            (await ClientHandlers.DeleteClientAsync(context, clientId, db, ct)).ToNoContentHttpResult());

        return app;
    }
}
