using DotVault.KeyManagement;
using DotVault.Server.Auth;
using DotVault.Server.Caching;
using DotVault.Server.Configuration;
using DotVault.Server.Data.Persistence;
using DotVault.Server.Features.Clients;
using DotVault.Server.Features.Contexts;
using DotVault.Server.Features.Secrets;
using Microsoft.Extensions.Options;

var builder = WebApplication.CreateBuilder(args);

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
app.MapSecretEndpoints();

app.Run();

public partial class Program;
