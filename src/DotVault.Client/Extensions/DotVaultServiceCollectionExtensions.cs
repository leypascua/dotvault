#if NET8_0_OR_GREATER
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace DotVault.Client;

public static class DotVaultServiceCollectionExtensions
{
    public static IServiceCollection AddDotVaultClient(
        this IServiceCollection services,
        Action<DotVaultClientSettingsBuilder> configure)
    {
        if (services is null)
            throw new ArgumentNullException(nameof(services));
        if (configure is null)
            throw new ArgumentNullException(nameof(configure));

        return services.AddDotVaultClient((_, builder) => configure(builder));
    }

    public static IServiceCollection AddDotVaultClient(
        this IServiceCollection services,
        Action<IServiceProvider, DotVaultClientSettingsBuilder> configure)
    {
        if (services is null)
            throw new ArgumentNullException(nameof(services));
        if (configure is null)
            throw new ArgumentNullException(nameof(configure));

        services.TryAddSingleton(sp =>
        {
            var builder = new DotVaultClientSettingsBuilder();
            configure(sp, builder);
            return new DotVaultClient(builder.Build());
        });

        return services;
    }
}
#endif
