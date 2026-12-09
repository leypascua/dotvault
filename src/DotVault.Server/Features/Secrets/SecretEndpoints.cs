using DotVault.KeyManagement;
using DotVault.Server.Auth;
using DotVault.Server.Caching;
using DotVault.Server.Common;
using DotVault.Server.Data.Persistence;
using DotVault.Server.Http;

namespace DotVault.Server.Features.Secrets;

public static class SecretEndpoints
{
    public static IEndpointRouteBuilder MapSecretEndpoints(this IEndpointRouteBuilder app)
    {
        MapAdminSecretEndpoints(app);
        MapReadSecretEndpoint(app);
        return app;
    }

    private static void MapAdminSecretEndpoints(IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/api/v1/contexts/{context}/environments/{environment}/secrets")
            .RequireAuthorization(OAuthSetup.AdminPolicyName);

        group.MapPut("/", HandleUpsertAsync);
        group.MapPost("/bulk", async (string context, string environment, BulkPushSecretsRequest req,
            DotVaultDbContext db, IKeyManagementProvider kms, SecretMemoryCache cache, TimeProvider clock, CancellationToken ct) =>
            (await SecretCommandHandlers.BulkPushAsync(context, environment, req, db, kms, cache, clock, ct)).ToHttpResult());

        group.MapDelete("/", async (string context, string environment, string? path, string? key,
            DotVaultDbContext db, SecretMemoryCache cache, TimeProvider clock, CancellationToken ct) =>
            (await SecretCommandHandlers.SoftDeleteSecretAsync(context, environment, path, key, db, cache, clock, ct)).ToNoContentHttpResult());

        group.MapPost("/recover", async (string context, string environment, RecoverSecretRequest req,
            DotVaultDbContext db, SecretMemoryCache cache, TimeProvider clock, CancellationToken ct) =>
            (await SecretCommandHandlers.RecoverSecretAsync(context, environment, req, db, cache, clock, ct)).ToHttpResult());

        group.MapDelete("/purge", async (string context, string environment, string? path, string? key,
            DotVaultDbContext db, SecretMemoryCache cache, CancellationToken ct) =>
            (await SecretCommandHandlers.PurgeSecretAsync(context, environment, path, key, db, cache, ct)).ToNoContentHttpResult());

        group.MapGet("/versions", async (string context, string environment, string? path, string? key,
            DotVaultDbContext db, CancellationToken ct) =>
            (await SecretQueryHandlers.ListSecretVersionsAsync(context, environment, path, key, db, ct)).ToHttpResult());
    }

    private static void MapReadSecretEndpoint(IEndpointRouteBuilder app)
    {
        app.MapGet("/api/v1/contexts/{context}/environments/{environment}/secrets", HandleReadAsync)
            .RequireAuthorization(OAuthSetup.AuthenticatedPolicyName)
            .AddEndpointFilter<SecretReadAccessFilter>();
    }

    private static async Task<IResult> HandleUpsertAsync(
        string context,
        string environment,
        UpsertSecretRequest req,
        HttpContext httpContext,
        DotVaultDbContext db,
        IKeyManagementProvider kms,
        SecretMemoryCache cache,
        TimeProvider clock,
        CancellationToken ct)
    {
        var result = await SecretCommandHandlers.UpsertSecretAsync(context, environment, req, db, kms, cache, clock, ct);
        if (result.IsFailure)
            return result.Error.ToProblemResult();

        var dto = result.Value.Response;
        var relativeLocation =
            $"/api/v1/contexts/{Uri.EscapeDataString(dto.Context)}/environments/{Uri.EscapeDataString(dto.Environment)}/secrets?path={Uri.EscapeDataString(dto.Path)}&key={Uri.EscapeDataString(dto.Key)}";
        return result.Value.Created
            ? Results.Created(ResultHttpExtensions.BuildLocation(httpContext, relativeLocation), dto)
            : Results.Ok(dto);
    }

    private static async Task<IResult> HandleReadAsync(
        string context,
        string environment,
        string? path,
        string? key,
        int? version,
        DotVaultDbContext db,
        IKeyManagementProvider kms,
        SecretMemoryCache cache,
        TimeProvider clock,
        CancellationToken ct)
    {
        if (!string.IsNullOrWhiteSpace(key))
            return (await SecretQueryHandlers.GetSecretAsync(context, environment, path, key, version, db, kms, cache, clock, ct)).ToHttpResult();

        if (version.HasValue)
            return Error.Validation("InvalidQuery", "The 'version' query parameter requires 'key'.").ToProblemResult();

        return (await SecretQueryHandlers.GetPathSecretsAsync(context, environment, path, db, kms, cache, clock, ct)).ToHttpResult();
    }
}
