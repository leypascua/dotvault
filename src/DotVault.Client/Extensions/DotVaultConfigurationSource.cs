#if NET8_0_OR_GREATER
using Microsoft.Extensions.Configuration;

namespace DotVault.Client;

public sealed class DotVaultConfigurationSource(DotVaultConfigurationOptions options) : IConfigurationSource
{
    private readonly DotVaultConfigurationOptions _options = options
        ?? throw new DotVaultException("DotVaultConfigurationOptions is required.", "InvalidConfiguration");

    public IConfigurationProvider Build(IConfigurationBuilder builder)
    {
        _options.Validate();
        return new DotVaultConfigurationProvider(_options);
    }
}
#endif
