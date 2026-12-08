#if NET8_0_OR_GREATER
using DotVault.Client.Internal;
using DotVault.Client.Secrets;
using Microsoft.Extensions.Configuration;

namespace DotVault.Client;

public sealed class DotVaultConfigurationProvider : ConfigurationProvider, IDisposable
{
    private readonly DotVaultConfigurationOptions _options;
    private readonly IReadOnlyList<string> _normalizedPaths;
    private readonly DotVaultClient _client;
    private readonly bool _ownsClient;
    private CancellationTokenSource? _pollingCts;
    private Task? _pollingTask;
    private bool _disposed;

    public DotVaultConfigurationProvider(DotVaultConfigurationOptions options)
    {
        _options = options ?? throw new DotVaultException("DotVaultConfigurationOptions is required.", "InvalidConfiguration");
        _options.Validate();
        _normalizedPaths = _options.Paths
            .Select(p => ClientInputNormalizer.NormalizePath(p, defaultToRoot: true).GetValueOrThrow())
            .ToArray();
        (_client, _ownsClient) = ResolveOrCreateClient(_options);
    }

    public override void Load()
    {
        try
        {
            var snapshot = Task.Run(() => FetchAllPathsAsync(CancellationToken.None)).GetAwaiter().GetResult();
            Data = snapshot;
        }
        catch (Exception ex) when (ex is DotVaultException or OperationCanceledException)
        {
            HandleInitialLoadException(ex);
        }

        EnsurePollingStarted();
    }

    public void Dispose()
    {
        if (_disposed)
            return;

        _disposed = true;
        _pollingCts?.Cancel();
        _pollingCts?.Dispose();
        if (_ownsClient)
            _client.Dispose();
    }

    internal static string MapConfigurationKey(string canonicalPath, string secretKey)
    {
        var normalizedKey = secretKey.Replace("__", ":");
        var trimmedPath = canonicalPath.Trim('/');
        if (string.IsNullOrEmpty(trimmedPath))
            return normalizedKey;

        var prefix = trimmedPath.Replace('/', ':');
        return $"{prefix}:{normalizedKey}";
    }

    private async Task<Dictionary<string, string?>> FetchAllPathsAsync(CancellationToken ct)
    {
        var snapshot = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        foreach (var path in _normalizedPaths)
        {
            var secrets = await _client.Secrets().ListAsync(new ListSecretsOptions
            {
                Context = _options.Context,
                Environment = _options.Environment,
                SecretPath = path,
                BypassCache = true
            }, ct).ConfigureAwait(false);

            foreach (var secret in secrets)
                snapshot[MapConfigurationKey(path, secret.Key)] = secret.Value;
        }

        return snapshot;
    }

    private void HandleInitialLoadException(Exception ex)
    {
        var ctx = new DotVaultLoadExceptionContext(ex, isInitialLoad: true) { Ignore = _options.Optional };
        _options.OnLoadException?.Invoke(ctx);
        if (!ctx.Ignore)
            throw ex;
    }

    private void EnsurePollingStarted()
    {
        if (_pollingTask is not null || !_options.ReloadInterval.HasValue || _disposed)
            return;

        _pollingCts = new CancellationTokenSource();
        _pollingTask = PollLoopAsync(_options.ReloadInterval.Value, _pollingCts.Token);
    }

    private async Task PollLoopAsync(TimeSpan interval, CancellationToken ct)
    {
        using var timer = new PeriodicTimer(interval);
        try
        {
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
                await TryReloadOnceAsync(ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // Clean shutdown
        }
    }

    private async Task TryReloadOnceAsync(CancellationToken ct)
    {
        try
        {
            var candidate = await FetchAllPathsAsync(ct).ConfigureAwait(false);
            if (!SnapshotsEqual(Data, candidate))
            {
                Data = candidate;
                OnReload();
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // Clean shutdown
        }
        catch (Exception ex)
        {
            var ctx = new DotVaultLoadExceptionContext(ex, isInitialLoad: false) { Ignore = true };
            _options.OnLoadException?.Invoke(ctx);
        }
    }

    private static bool SnapshotsEqual(
        IDictionary<string, string?> current,
        Dictionary<string, string?> candidate)
    {
        if (current.Count != candidate.Count)
            return false;

        foreach (var kv in candidate)
        {
            if (!current.TryGetValue(kv.Key, out var existing) ||
                !string.Equals(existing, kv.Value, StringComparison.Ordinal))
                return false;
        }

        return true;
    }

    private static (DotVaultClient Client, bool OwnsClient) ResolveOrCreateClient(DotVaultConfigurationOptions options)
    {
        if (options.Client is not null)
            return (options.Client, false);

        var builder = new DotVaultClientSettingsBuilder().FromEnvironment(options.Context, options.Environment);
        ApplyExplicitOverrides(builder, options);
        return (new DotVaultClient(builder.Build()), true);
    }

    private static void ApplyExplicitOverrides(DotVaultClientSettingsBuilder builder, DotVaultConfigurationOptions options)
    {
        if (options.EnvironmentReaderOverride is not null)
            builder.WithEnvironmentReader(options.EnvironmentReaderOverride);
        if (!string.IsNullOrWhiteSpace(options.HostUri))
            builder.WithHostUri(options.HostUri!);
        if (options.OAuth is not null)
            builder.WithOAuthClientCredentials(options.OAuth);
        if (!string.IsNullOrWhiteSpace(options.AccessToken))
            builder.WithAccessToken(options.AccessToken!);
        if (options.TokenProvider is not null)
            builder.WithTokenProvider(options.TokenProvider);
        if (options.HttpMessageHandler is not null)
            builder.WithHttpMessageHandler(options.HttpMessageHandler);
    }
}
#endif
