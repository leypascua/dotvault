using DotVault.KeyManagement;
using DotVault.Server.Auth;
using DotVault.Server.Caching;
using DotVault.Server.Configuration;
using DotVault.Server.Data.Persistence;
using DotVault.Server.Features.AdminClients;
using DotVault.Server.Features.Clients;
using DotVault.Server.Features.Contexts;
using DotVault.Server.Features.Onboarding;
using DotVault.Server.Features.Secrets;
using Microsoft.Extensions.Options;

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

static WebApplication BuildOnboardingApp(WebApplicationBuilder builder, DotVaultBootstrapContext bootstrapContext)
{
    builder.Services.AddDotVaultOnboarding(bootstrapContext);
    var app = builder.Build();
    return app.MapDotVaultOnboarding();
}

static WebApplication BuildNormalApp(WebApplicationBuilder builder, string configDir)
{
    OnboardingTokenStore.CleanupStaleTokenFile(configDir);

    var bootstrapContext = builder.Configuration.ConfigureDotVaultConfiguration(
        fallbackDirectory: builder.Environment.ContentRootPath);

    builder.Services
        .AddDotVaultOptions(builder.Configuration, bootstrapContext)
        .AddDotVaultPersistence(builder.Configuration)
        .AddDotVaultKeyManagement(builder.Configuration)
        .AddDotVaultAuth()
        .AddMemoryCache()
        .AddSingleton<SecretMemoryCache>()
        .AddProblemDetails();

    var app = builder.Build();
    var forwardedConfig = app.Services.GetRequiredService<IOptions<DotVaultServerOptions>>().Value.Auth.ForwardedHeaders;
    if (forwardedConfig.Enabled)
        app.UseForwardedHeaders();

    app.UseAuthentication();
    app.UseAuthorization();

    app.MapGet("/health", () => Results.Ok(new { status = "Healthy" })).AllowAnonymous();
    app.MapContextEndpoints();
    app.MapClientEndpoints();
    app.MapAdminClientEndpoints();
    app.MapSecretEndpoints();
    return app;
}

public partial class Program;
