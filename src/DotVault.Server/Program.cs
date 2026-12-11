using DotVault.Cli.Core;
using DotVault.KeyManagement;
using DotVault.Server.Auth;
using DotVault.Server.Caching;
using DotVault.Server.Cli;
using DotVault.Server.Configuration;
using DotVault.Server.Crypto;
using DotVault.Server.Data.Persistence;
using DotVault.Server.Features.AdminClients;
using DotVault.Server.Features.Auth;
using DotVault.Server.Features.Clients;
using DotVault.Server.Features.Contexts;
using DotVault.Server.Features.Onboarding;
using DotVault.Server.Features.Secrets;
using Microsoft.Extensions.Options;

DevelopmentDotEnvBootstrap.LoadIfDebugDevelopment("DOTVAULT_SERVER_DEVELOPMENT_CONFIGURATION");

if (ServerCliHost.IsCliInvocation(args))
    return await ServerCliHost.RunAsync(args);

var builder = WebApplication.CreateBuilder(args);

var envName = ConfigurationBootstrap.ResolveEnvironmentName();
var configDir = ConfigurationBootstrap.ResolveConfigurationDirectory(
    envName, fallbackDirectory: builder.Environment.ContentRootPath);
var startupMode = StartupModeResolver.DetermineMode(
    configDir, envName, fallbackDirectory: builder.Environment.ContentRootPath);

var app = startupMode == DotVaultStartupMode.Onboarding
    ? BuildOnboardingApp(builder, new DotVaultBootstrapContext(envName, configDir))
    : BuildNormalApp(builder, configDir);

app.Run();
return 0;

static WebApplication BuildOnboardingApp(WebApplicationBuilder builder, DotVaultBootstrapContext bootstrapContext)
{
    var hosting = SubPathHostingHelper.ResolveForOnboarding(builder.Configuration);
    builder.Services.AddDotVaultOnboarding(bootstrapContext, hosting);
    var app = builder.Build();
    app.UseDotVaultProxyAndPathBase(hosting.ForwardedHeaders, hosting.PathBase);
    return app.MapDotVaultOnboarding(hosting.PathBase);
}

static WebApplication BuildNormalApp(WebApplicationBuilder builder, string configDir)
{
    OnboardingTokenStore.CleanupStaleTokenFile(configDir);
    InstallationPreparationStore.TryDelete(configDir);

    var bootstrapContext = builder.Configuration.ConfigureDotVaultConfiguration(
        fallbackDirectory: builder.Environment.ContentRootPath);

    builder.Services
        .AddDotVaultOptions(builder.Configuration, bootstrapContext)
        .AddDotVaultPersistence(builder.Configuration)
        .AddDotVaultKeyManagement(builder.Configuration)
        .AddDotVaultAuth(builder.Configuration)
        .AddMemoryCache()
        .AddSingleton<SecretMemoryCache>()
        .AddSingleton<ServerTransportKeyRing>()
        .AddProblemDetails();

    var app = builder.Build();
    var serverOptions = app.Services.GetRequiredService<IOptions<DotVaultServerOptions>>().Value;
    var pathBase = SubPathHostingHelper.ResolveNormalPathBase(serverOptions, builder.Configuration);
    app.UseDotVaultProxyAndPathBase(serverOptions.Auth.ForwardedHeaders, pathBase);
    app.UseRouting();

    app.UseAuthentication();
    app.UseAuthorization();

    app.MapGet("/health", () => Results.Ok(new { status = "Healthy" })).AllowAnonymous();
    app.MapAuthEndpoints();
    app.MapContextEndpoints();
    app.MapClientEndpoints();
    app.MapAdminClientEndpoints();
    app.MapSecretEndpoints();
    return app;
}

public partial class Program;
