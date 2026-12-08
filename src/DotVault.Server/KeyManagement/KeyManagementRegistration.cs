using DotVault.Server.Configuration;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace DotVault.KeyManagement;

public static class KeyManagementRegistration
{
    public static Type ResolveProviderType(string? typeName)
    {
        if (string.IsNullOrWhiteSpace(typeName))
            throw new InvalidOperationException("DotVault:Server:KeyManagement:Type is required.");

        var resolved = Type.GetType(typeName, throwOnError: false);
        if (resolved is null || resolved.IsAbstract || resolved.IsInterface || !typeof(IKeyManagementProvider).IsAssignableFrom(resolved))
            throw new InvalidOperationException(
                $"Configured KeyManagement type '{typeName}' could not be resolved to a concrete IKeyManagementProvider.");

        return resolved;
    }

    public static IServiceCollection AddDotVaultKeyManagement(
        this IServiceCollection services,
        IConfiguration configuration)
    {
        var typeName = configuration[$"{DotVaultServerOptions.SectionName}:KeyManagement:Type"];
        var providerType = ResolveProviderType(typeName);

        services.TryAddSingleton(TimeProvider.System);
        services.AddSingleton(typeof(IKeyManagementProvider), sp => ActivatorUtilities.CreateInstance(sp, providerType));
        services.AddHostedService<KeyManagementWarmupHostedService>();
        return services;
    }
}

public sealed class KeyManagementWarmupHostedService(IKeyManagementProvider kms) : IHostedService
{
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        var result = await kms.GetActiveKekMetadataAsync(cancellationToken);
        if (result.IsFailure)
            throw new InvalidOperationException($"Failed to initialize Key Management Service: {result.Error.Message}");
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
