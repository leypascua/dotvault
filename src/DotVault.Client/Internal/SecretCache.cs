using System.Collections.Concurrent;
using DotVault.Client.Secrets;

namespace DotVault.Client.Internal;

internal sealed class SecretCache
{
    private sealed record CacheEntry<T>(T Value, DateTimeOffset ExpiresAtUtc);

    private readonly TimeSpan _ttl;
    private readonly Func<DateTimeOffset> _utcNow;
    private readonly ConcurrentDictionary<string, CacheEntry<DotVaultSecret>> _secrets = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, CacheEntry<IReadOnlyList<DotVaultSecret>>> _paths = new(StringComparer.Ordinal);

    public SecretCache(TimeSpan ttl, Func<DateTimeOffset>? utcNow = null)
    {
        _ttl = ttl;
        _utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);
    }

    public bool TryGetSecret(string normContext, string normEnv, string path, string key, int? version, out DotVaultSecret? secret)
    {
        var cacheKey = BuildSecretKey(normContext, normEnv, path, key, version);
        return TryGet(_secrets, cacheKey, out secret);
    }

    public void SetSecret(string normContext, string normEnv, string path, string key, int? version, DotVaultSecret secret)
    {
        var cacheKey = BuildSecretKey(normContext, normEnv, path, key, version);
        _secrets[cacheKey] = new CacheEntry<DotVaultSecret>(secret, _utcNow().Add(_ttl));
    }

    public bool TryGetPath(string normContext, string normEnv, string path, out IReadOnlyList<DotVaultSecret>? secrets)
    {
        var cacheKey = BuildPathKey(normContext, normEnv, path);
        return TryGet(_paths, cacheKey, out secrets);
    }

    public void SetPath(string normContext, string normEnv, string path, IReadOnlyList<DotVaultSecret> secrets)
    {
        var cacheKey = BuildPathKey(normContext, normEnv, path);
        _paths[cacheKey] = new CacheEntry<IReadOnlyList<DotVaultSecret>>(secrets, _utcNow().Add(_ttl));
    }

    public void InvalidateAll()
    {
        _secrets.Clear();
        _paths.Clear();
    }

    private bool TryGet<T>(ConcurrentDictionary<string, CacheEntry<T>> store, string cacheKey, out T? value)
        where T : class
    {
        if (store.TryGetValue(cacheKey, out var entry))
        {
            if (_utcNow() < entry.ExpiresAtUtc)
            {
                value = entry.Value;
                return true;
            }

            store.TryRemove(cacheKey, out _);
        }

        value = null;
        return false;
    }

    private static string BuildSecretKey(string normContext, string normEnv, string path, string key, int? version) =>
        $"S|{normContext}|{normEnv}|{path}|{key}|{(version.HasValue ? version.Value.ToString() : "latest")}";

    private static string BuildPathKey(string normContext, string normEnv, string path) =>
        $"P|{normContext}|{normEnv}|{path}";
}
