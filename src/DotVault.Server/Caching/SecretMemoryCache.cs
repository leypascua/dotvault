using System.Collections.Concurrent;
using DotVault.Server.Configuration;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;

namespace DotVault.Server.Caching;

public sealed record CachedSecretEntry(
    string Value,
    int Version,
    string KekId,
    DateTimeOffset KekExpiresAtUtc,
    DateTimeOffset UpdatedAtUtc);

public sealed record CachedPathSecretItem(
    string Key,
    string Value,
    int Version,
    DateTimeOffset UpdatedAtUtc);

public sealed record CachedPathSecretsEntry(
    IReadOnlyList<CachedPathSecretItem> Items,
    string KekId,
    DateTimeOffset KekExpiresAtUtc);

public sealed class SecretMemoryCache(
    IMemoryCache cache,
    IOptions<DotVaultServerOptions> serverOptions,
    TimeProvider timeProvider) : IDisposable
{
    private readonly ConcurrentDictionary<string, CancellationTokenSource> _scopeTokens = new(StringComparer.Ordinal);

    public bool TryGetSecret(
        string contextNorm,
        string envNorm,
        string path,
        string key,
        int? version,
        string activeKekId,
        out CachedSecretEntry? entry)
    {
        entry = null;
        var cacheKey = BuildSecretKey(contextNorm, envNorm, path, key, version);
        if (!cache.TryGetValue(cacheKey, out TimedEntry<CachedSecretEntry>? wrapped) || wrapped is null)
            return false;

        if (!IsFresh(wrapped.ExpiresAtUtc, wrapped.Payload.KekId, wrapped.Payload.KekExpiresAtUtc, activeKekId))
            return false;

        entry = wrapped.Payload;
        return true;
    }

    public void SetSecret(
        string contextNorm,
        string envNorm,
        string path,
        string key,
        int? version,
        CachedSecretEntry entry)
    {
        var cacheKey = BuildSecretKey(contextNorm, envNorm, path, key, version);
        StoreWithScopes(cacheKey, contextNorm, envNorm, entry);
    }

    public bool TryGetPathSecrets(
        string contextNorm,
        string envNorm,
        string path,
        string activeKekId,
        out CachedPathSecretsEntry? entry)
    {
        entry = null;
        var cacheKey = BuildPathKey(contextNorm, envNorm, path);
        if (!cache.TryGetValue(cacheKey, out TimedEntry<CachedPathSecretsEntry>? wrapped) || wrapped is null)
            return false;

        if (!IsFresh(wrapped.ExpiresAtUtc, wrapped.Payload.KekId, wrapped.Payload.KekExpiresAtUtc, activeKekId))
            return false;

        entry = wrapped.Payload;
        return true;
    }

    public void SetPathSecrets(string contextNorm, string envNorm, string path, CachedPathSecretsEntry entry)
    {
        var cacheKey = BuildPathKey(contextNorm, envNorm, path);
        StoreWithScopes(cacheKey, contextNorm, envNorm, entry);
    }

    public void InvalidateEnvironment(string contextNorm, string envNorm) =>
        InvalidateScope(BuildEnvScope(contextNorm, envNorm));

    public void InvalidateContext(string contextNorm) =>
        InvalidateScope(BuildContextScope(contextNorm));

    public void Dispose()
    {
        foreach (var (_, cts) in _scopeTokens)
            cts.Dispose();
        _scopeTokens.Clear();
    }

    private void StoreWithScopes<T>(string cacheKey, string contextNorm, string envNorm, T payload)
    {
        var ttl = TimeSpan.FromMinutes(serverOptions.Value.Cache.SecretTtlMinutes);
        var expiresAtUtc = timeProvider.GetUtcNow().Add(ttl);
        var options = new MemoryCacheEntryOptions { AbsoluteExpirationRelativeToNow = ttl };
        options.AddExpirationToken(GetScopeChangeToken(BuildContextScope(contextNorm)));
        options.AddExpirationToken(GetScopeChangeToken(BuildEnvScope(contextNorm, envNorm)));
        cache.Set(cacheKey, new TimedEntry<T>(payload, expiresAtUtc), options);
    }

    private bool IsFresh(
        DateTimeOffset cacheExpiresAtUtc,
        string cachedKekId,
        DateTimeOffset kekExpiresAtUtc,
        string activeKekId)
    {
        var now = timeProvider.GetUtcNow();
        return cacheExpiresAtUtc > now
            && kekExpiresAtUtc > now
            && string.Equals(cachedKekId, activeKekId, StringComparison.Ordinal);
    }

    private IChangeToken GetScopeChangeToken(string scopeKey)
    {
        var cts = _scopeTokens.GetOrAdd(scopeKey, static _ => new CancellationTokenSource());
        return new CancellationChangeToken(cts.Token);
    }

    private void InvalidateScope(string scopeKey)
    {
        if (!_scopeTokens.TryRemove(scopeKey, out var cts))
            return;

        try
        {
            cts.Cancel();
        }
        finally
        {
            cts.Dispose();
        }
    }

    private static string BuildContextScope(string contextNorm) => $"ctx:{contextNorm}";

    private static string BuildEnvScope(string contextNorm, string envNorm) => $"env:{contextNorm}:{envNorm}";

    private static string BuildSecretKey(string contextNorm, string envNorm, string path, string key, int? version) =>
        version is int v
            ? $"secret:{contextNorm}:{envNorm}:{path}:{key}:v{v}"
            : $"secret:{contextNorm}:{envNorm}:{path}:{key}:latest";

    private static string BuildPathKey(string contextNorm, string envNorm, string path) =>
        $"path:{contextNorm}:{envNorm}:{path}";

    private sealed record TimedEntry<T>(T Payload, DateTimeOffset ExpiresAtUtc);
}
