using System.Globalization;
using DotVault.Server.Auth;
using DotVault.Server.Configuration;
using DotVault.Server.Http;
using Microsoft.Extensions.FileProviders;

namespace DotVault.Server.Features.Onboarding;

public sealed class OnboardingTokenFilter(OnboardingTokenStore tokenStore) : IEndpointFilter
{
    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var httpContext = context.HttpContext;
        var provided = httpContext.Request.Headers[OnboardingTokenStore.TokenHeaderName].FirstOrDefault();
        var outcome = tokenStore.Verify(provided, httpContext.Connection.RemoteIpAddress);

        if (outcome.IsSuccess)
            return await next(context);

        if (outcome.RetryAfterSeconds is > 0)
            httpContext.Response.Headers.RetryAfter = outcome.RetryAfterSeconds.Value.ToString(CultureInfo.InvariantCulture);

        return outcome.Error!.ToProblemResult();
    }
}

public static class OnboardingHostSetup
{
    private const string OnboardingCsp =
        "default-src 'self'; style-src 'self'; img-src 'self' data:; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'";

    public static IServiceCollection AddDotVaultOnboarding(
        this IServiceCollection services,
        DotVaultBootstrapContext bootstrapContext,
        OnboardingHostingConfig? hosting = null)
    {
        services.AddSingleton(bootstrapContext);
        services.AddSingleton(TimeProvider.System);
        services.AddSingleton(sp => new OnboardingTokenStore(
            bootstrapContext.ConfigurationDirectory,
            sp.GetRequiredService<TimeProvider>()));
        services.AddSingleton(new OnboardingShutdownTrigger());
        services.AddHttpClient(OnboardingOidcValidator.HttpClientName)
            .ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false });
        services.AddScoped<OnboardingOidcValidator>();
        services.AddScoped<OnboardingClientCredentialTester>();
        services.AddScoped<OnboardingCompletionService>();
        services.AddProblemDetails();

        if (hosting?.ForwardedHeaders.Enabled == true)
        {
            services.AddOptions<ForwardedHeadersOptions>()
                .Configure(opts => OAuthSetup.ConfigureForwardedHeaders(opts, hosting.ForwardedHeaders));
        }

        return services;
    }

    public static WebApplication MapDotVaultOnboarding(this WebApplication app, string? configuredPathBase = null)
    {
        LogOnboardingStartupBanner(app, configuredPathBase);
        ConfigureOnboardingStaticFiles(app);
        app.UseRouting();
        MapOnboardingRoutes(app);
        return app;
    }

    private static void LogOnboardingStartupBanner(WebApplication app, string? configuredPathBase)
    {
        var tokenStore = app.Services.GetRequiredService<OnboardingTokenStore>();
        var logger = app.Services.GetRequiredService<ILoggerFactory>().CreateLogger("DotVault.Onboarding");
        var onboardingPath = $"{configuredPathBase ?? string.Empty}/onboarding/";

        if (tokenStore.TokenFilePath is not null)
        {
            logger.LogWarning(
                "DotVault.Server started in ONBOARDING mode. Open {OnboardingPath} and provide the one-time setup token stored at: {TokenFilePath}",
                onboardingPath,
                tokenStore.TokenFilePath);
            return;
        }

        logger.LogWarning(
            "DotVault.Server started in ONBOARDING mode ({OnboardingPath}) using setup token from environment variable {EnvVarName}.",
            onboardingPath,
            OnboardingTokenStore.TokenEnvVarName);
    }

    private static void ConfigureOnboardingStaticFiles(WebApplication app)
    {
        var webRoot = app.Environment.WebRootPath ?? Path.Combine(app.Environment.ContentRootPath, "wwwroot");
        var onboardingDir = Path.Combine(webRoot, "onboarding");
        if (!File.Exists(Path.Combine(onboardingDir, "index.html")))
        {
            MapMissingUiFallback(app);
            return;
        }

        var provider = new PhysicalFileProvider(onboardingDir);
        app.UseDefaultFiles(new DefaultFilesOptions { FileProvider = provider, RequestPath = "/onboarding" });
        app.UseStaticFiles(new StaticFileOptions
        {
            FileProvider = provider,
            RequestPath = "/onboarding",
            OnPrepareResponse = ctx => ApplySecurityHeaders(ctx.Context.Response.Headers)
        });
    }

    private static void MapMissingUiFallback(WebApplication app)
    {
        static IResult MissingUiResult() => Results.Text(
            "DotVault onboarding UI assets are not built yet. Run 'npm run build' in src/DotVault.UI.OnBoarding or build DotVault.Server in Release mode.",
            "text/plain",
            statusCode: StatusCodes.Status503ServiceUnavailable);

        app.MapGet("/onboarding", MissingUiResult);
        app.MapGet("/onboarding/", MissingUiResult);
    }

    private static void MapOnboardingRoutes(WebApplication app)
    {
        app.MapGet("/", (HttpContext ctx) => Results.Redirect($"{ctx.Request.PathBase.ToUriComponent()}/onboarding/"));
        app.MapGet("/health", () => Results.Ok(new { status = "Onboarding" }));
        app.MapGet("/api/onboarding/status", BuildStatusResult);

        var guarded = app.MapGroup("/api/onboarding").AddEndpointFilter<OnboardingTokenFilter>();
        guarded.MapPost("/verify-token", () => Results.Ok(new { valid = true }));
        guarded.MapPost("/test-database", async (
            TestDatabaseRequest req,
            DotVaultBootstrapContext bootstrapContext,
            CancellationToken ct) =>
            (await HandleTestDatabaseAsync(req, bootstrapContext, ct)).ToHttpResult());
        guarded.MapPost("/test-oauth", async (TestOAuthRequest req, OnboardingOidcValidator validator, CancellationToken ct) =>
            (await validator.TestAsync(req, ct)).ToHttpResult());
        guarded.MapPost("/test-client-credentials", async (
            TestClientCredentialsRequest req,
            HttpContext httpContext,
            OnboardingClientCredentialTester tester,
            CancellationToken ct) =>
            (await tester.TestAsync(req, httpContext.Connection.RemoteIpAddress, ct)).ToHttpResult());
        guarded.MapPost("/complete", HandleCompleteAsync);
    }

    private static async Task<Common.Result<TestDatabaseResponse>> HandleTestDatabaseAsync(
        TestDatabaseRequest req,
        DotVaultBootstrapContext bootstrapContext,
        CancellationToken ct)
    {
        var preparation = InstallationPreparationStore.TryReadForEnvironment(
            bootstrapContext.ConfigurationDirectory, bootstrapContext.EnvironmentName);
        var allowed = OnboardingDatabaseValidator.ValidateAllowedProvider(req.Provider, preparation);
        if (allowed.IsFailure)
            return allowed.Error;

        return await OnboardingDatabaseValidator.TestAsync(req with { Provider = allowed.Value }, ct);
    }

    private static IResult BuildStatusResult(
        HttpContext httpContext,
        DotVaultBootstrapContext bootstrapContext,
        OnboardingTokenStore tokenStore,
        IConfiguration configuration)
    {
        var callerIp = httpContext.Connection.RemoteIpAddress is { } ip
            ? IpAllowlistMatcher.NormalizeIp(ip).ToString()
            : "127.0.0.1";

        var preparation = InstallationPreparationStore.TryReadForEnvironment(
            bootstrapContext.ConfigurationDirectory, bootstrapContext.EnvironmentName);
        var defaultProvider = preparation?.DatabaseProvider ?? "Sqlite";
        string[] allowedProviders = [defaultProvider];
        var defaultSqliteConn = ResolveDefaultSqliteConnectionString(defaultProvider, bootstrapContext, configuration);
        var defaults = new OnboardingDefaultsDto(
            defaultProvider, defaultSqliteConn, "dotvault-server", "roles", "dotvault.Admin", "", true, 15, 90);
        var response = new OnboardingStatusResponse(
            bootstrapContext.EnvironmentName,
            bootstrapContext.ConfigurationDirectory,
            tokenStore.TokenSource,
            tokenStore.TokenFilePath,
            callerIp,
            defaults,
            allowedProviders,
            preparation is not null,
            ToPreparationDto(preparation));

        return Results.Ok(response);
    }

    private static string ResolveDefaultSqliteConnectionString(
        string defaultProvider,
        DotVaultBootstrapContext bootstrapContext,
        IConfiguration configuration)
    {
        if (string.Equals(defaultProvider, "Sqlite", StringComparison.OrdinalIgnoreCase))
        {
            var configured = configuration[ServerEnvVars.DbConnectionString]?.Trim();
            if (!string.IsNullOrWhiteSpace(configured) &&
                OnboardingDatabaseValidator.ResolvePersistentSqlitePath(configured).IsSuccess)
            {
                return configured;
            }
        }

        return $"Data Source={Path.Combine(bootstrapContext.ConfigurationDirectory, "dotvault.db")}";
    }

    private static OnboardingPreparationDto ToPreparationDto(InstallationPreparationMarker? marker)
    {
        if (marker is null)
            return new OnboardingPreparationDto(false, null, null, null);

        var d = marker.Defaults;
        var defaultsDto = d is null
            ? null
            : new OnboardingPreparationDefaultsDto(
                d.OAuthMetadataAddress, d.OAuthIssuer, d.OAuthRequireHttpsMetadata,
                d.KmsPath, d.PathBase, d.ForwardedHeadersEnabled,
                d.AuthMode, d.AuthRequestHeader);

        return new OnboardingPreparationDto(true, marker.DatabaseProvider, marker.PreparedAtUtc, defaultsDto);
    }

    private static async Task<IResult> HandleCompleteAsync(
        CompleteOnboardingRequest req,
        HttpContext httpContext,
        OnboardingCompletionService service,
        OnboardingShutdownTrigger shutdownTrigger,
        IHostApplicationLifetime lifetime,
        CancellationToken ct)
    {
        var result = await service.CompleteAsync(req, ct);
        if (result.IsFailure)
            return result.Error.ToProblemResult();

        httpContext.Response.OnCompleted(() =>
        {
            shutdownTrigger.ScheduleShutdown(lifetime);
            return Task.CompletedTask;
        });

        return Results.Ok(result.Value);
    }

    private static void ApplySecurityHeaders(IHeaderDictionary headers)
    {
        headers["Content-Security-Policy"] = OnboardingCsp;
        headers["X-Content-Type-Options"] = "nosniff";
        headers["X-Frame-Options"] = "DENY";
        headers["Referrer-Policy"] = "no-referrer";
        headers["Cache-Control"] = "no-store";
    }
}
