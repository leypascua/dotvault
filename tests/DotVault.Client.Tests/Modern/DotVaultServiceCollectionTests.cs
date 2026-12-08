#if NET8_0_OR_GREATER
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace DotVault.Client.Tests.Modern;

public sealed class DotVaultServiceCollectionTests
{
    [Fact]
    public void AddDotVaultClient_RegistersSingletonAndReadsFromServiceProvider()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["DotVault:HostUri"] = "https://vault.di.test"
            })
            .Build();

        var services = new ServiceCollection();
        services.AddSingleton<IConfiguration>(config);
        services.AddDotVaultClient((sp, builder) =>
        {
            var cfg = sp.GetRequiredService<IConfiguration>();
            builder
                .WithHostUri(cfg["DotVault:HostUri"]!)
                .WithContext("DiApp")
                .WithEnvironment("Production")
                .WithAccessToken("jwt-di");
        });

        using var provider = services.BuildServiceProvider();
        var client1 = provider.GetRequiredService<DotVaultClient>();
        var client2 = provider.GetRequiredService<DotVaultClient>();

        Assert.Same(client1, client2);
    }
}
#endif
