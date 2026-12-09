using DotVault.Server.Auth;
using DotVault.Server.Caching;
using DotVault.Server.Data.Persistence;
using DotVault.Server.Http;

namespace DotVault.Server.Features.Contexts;

public static class ContextEndpoints
{
    public static IEndpointRouteBuilder MapContextEndpoints(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/api/v1/contexts")
            .RequireAuthorization(OAuthSetup.AdminPolicyName);

        group.MapPost("/", async (CreateContextRequest req, HttpContext httpContext, DotVaultDbContext db, TimeProvider clock, CancellationToken ct) =>
            (await ContextHandlers.CreateContextAsync(req, db, clock, ct))
                .ToCreatedHttpResult(httpContext, dto => $"/api/v1/contexts/{Uri.EscapeDataString(dto.Name)}"));

        group.MapGet("/", async (DotVaultDbContext db, CancellationToken ct) =>
            Results.Ok(await ContextHandlers.ListContextsAsync(db, ct)));

        group.MapGet("/{context}", async (string context, DotVaultDbContext db, CancellationToken ct) =>
            (await ContextHandlers.GetContextAsync(context, db, ct)).ToHttpResult());

        group.MapDelete("/{context}", async (string context, DotVaultDbContext db, SecretMemoryCache cache, CancellationToken ct) =>
            (await ContextHandlers.DeleteContextAsync(context, db, cache, ct)).ToNoContentHttpResult());

        return app;
    }
}
