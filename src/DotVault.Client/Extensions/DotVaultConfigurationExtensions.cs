#if NET8_0_OR_GREATER
using Microsoft.Extensions.Configuration;

namespace DotVault.Client;

public static class DotVaultConfigurationExtensions
{
    public static IConfigurationBuilder AddDotVault(
        this IConfigurationBuilder builder,
        Action<DotVaultConfigurationOptions> configure)
    {
        if (builder is null)
            throw new ArgumentNullException(nameof(builder));
        if (configure is null)
            throw new ArgumentNullException(nameof(configure));

        var options = new DotVaultConfigurationOptions();
        configure(options);
        return builder.Add(new DotVaultConfigurationSource(options));
    }

    public static IConfigurationBuilder AddDotVault(
        this IConfigurationBuilder builder,
        DotVaultClient client,
        Action<DotVaultConfigurationOptions> configure)
    {
        if (client is null)
            throw new ArgumentNullException(nameof(client));

        return builder.AddDotVault(options =>
        {
            options.Client = client;
            configure(options);
        });
    }
}
#endif
