#if NET8_0_OR_GREATER
using DotVault.Client.Auth;

namespace DotVault.Client;

public sealed class DotVaultLoadExceptionContext(Exception exception, bool isInitialLoad)
{
    public Exception Exception { get; } = exception;

    public bool IsInitialLoad { get; } = isInitialLoad;

    public bool Ignore { get; set; }
}

public sealed class DotVaultConfigurationOptions
{
    public string Context { get; set; } = string.Empty;

    public string? Environment { get; set; }

    public IReadOnlyList<string> Paths { get; set; } = ["/"];

    public string? HostUri { get; set; }

    public OAuthClientCredentialsOptions? OAuth { get; set; }

    public string? AccessToken { get; set; }

    public Func<CancellationToken, Task<string>>? TokenProvider { get; set; }

    public DotVaultClient? Client { get; set; }

    public HttpMessageHandler? HttpMessageHandler { get; set; }

    public bool Optional { get; set; }

    public TimeSpan? ReloadInterval { get; set; }

    public Action<DotVaultLoadExceptionContext>? OnLoadException { get; set; }

    internal Func<string, string?>? EnvironmentReaderOverride { get; set; }

    internal TimeSpan MinimumReloadInterval { get; set; } = TimeSpan.FromSeconds(5);

    internal void Validate()
    {
        if (string.IsNullOrWhiteSpace(Context))
            throw new DotVaultException("DotVaultConfigurationOptions.Context is required.", "InvalidConfiguration");

        if (Paths is null || Paths.Count == 0)
            throw new DotVaultException("DotVaultConfigurationOptions.Paths must include at least one path.", "InvalidConfiguration");

        if (ReloadInterval.HasValue && ReloadInterval.Value < MinimumReloadInterval)
            throw new DotVaultException(
                $"DotVaultConfigurationOptions.ReloadInterval must be at least {MinimumReloadInterval.TotalSeconds} seconds.",
                "InvalidConfiguration");
    }
}
#endif
