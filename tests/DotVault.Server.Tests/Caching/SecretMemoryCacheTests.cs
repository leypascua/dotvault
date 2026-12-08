using DotVault.Server.Caching;
using DotVault.Server.Configuration;
using DotVault.Server.Tests.TestSupport;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using Xunit;

namespace DotVault.Server.Tests.Caching;

public sealed class SecretMemoryCacheTests
{
    [Fact]
    public void CacheHitRespectsTtlKekRotationAndKekExpiry()
    {
        var start = new DateTimeOffset(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);
        var clock = new MutableTimeProvider(start);
        using var memoryCache = new MemoryCache(new MemoryCacheOptions());
        using var secretCache = new SecretMemoryCache(
            memoryCache,
            Options.Create(new DotVaultServerOptions { Cache = new CacheOptions { SecretTtlMinutes = 15 } }),
            clock);

        var entry = new CachedSecretEntry("s3cr3t", 1, "kek-1", start.AddMinutes(10), start);
        secretCache.SetSecret("APP", "PROD", "/", "API_KEY", null, entry);

        // Fresh hit within TTL and KEK validity
        Assert.True(secretCache.TryGetSecret("APP", "PROD", "/", "API_KEY", null, "kek-1", out var hit));
        Assert.Equal("s3cr3t", hit!.Value);

        // Rotated active KEK forces miss
        Assert.False(secretCache.TryGetSecret("APP", "PROD", "/", "API_KEY", null, "kek-2", out _));

        // Expired KEK forces miss even before 15-min cache TTL
        clock.Advance(TimeSpan.FromMinutes(11));
        Assert.False(secretCache.TryGetSecret("APP", "PROD", "/", "API_KEY", null, "kek-1", out _));

        // Entry with long-lived KEK still expires after 15-min TTL
        var entry2 = new CachedSecretEntry("v2", 2, "kek-2", clock.GetUtcNow().AddDays(90), clock.GetUtcNow());
        secretCache.SetSecret("APP", "PROD", "/", "API_KEY", null, entry2);
        clock.Advance(TimeSpan.FromMinutes(16));
        Assert.False(secretCache.TryGetSecret("APP", "PROD", "/", "API_KEY", null, "kek-2", out _));
    }

    [Fact]
    public void InvalidateEnvironmentAndContext_EvictsOnlyTargetedScopesInO1()
    {
        var now = new DateTimeOffset(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);
        var clock = new MutableTimeProvider(now);
        using var memoryCache = new MemoryCache(new MemoryCacheOptions());
        using var secretCache = new SecretMemoryCache(
            memoryCache,
            Options.Create(new DotVaultServerOptions()),
            clock);

        var kekExpiry = now.AddDays(90);
        secretCache.SetSecret("APP1", "PROD", "/", "K1", null, new CachedSecretEntry("v1", 1, "kek-1", kekExpiry, now));
        secretCache.SetPathSecrets("APP1", "PROD", "/", new CachedPathSecretsEntry([new("K1", "v1", 1, now)], "kek-1", kekExpiry));
        secretCache.SetSecret("APP1", "STAGING", "/", "K1", null, new CachedSecretEntry("v-stg", 1, "kek-1", kekExpiry, now));
        secretCache.SetSecret("APP2", "PROD", "/", "K1", null, new CachedSecretEntry("v-app2", 1, "kek-1", kekExpiry, now));

        secretCache.InvalidateEnvironment("APP1", "PROD");

        Assert.False(secretCache.TryGetSecret("APP1", "PROD", "/", "K1", null, "kek-1", out _));
        Assert.False(secretCache.TryGetPathSecrets("APP1", "PROD", "/", "kek-1", out _));
        Assert.True(secretCache.TryGetSecret("APP1", "STAGING", "/", "K1", null, "kek-1", out _));
        Assert.True(secretCache.TryGetSecret("APP2", "PROD", "/", "K1", null, "kek-1", out _));

        secretCache.InvalidateContext("APP1");
        Assert.False(secretCache.TryGetSecret("APP1", "STAGING", "/", "K1", null, "kek-1", out _));
        Assert.True(secretCache.TryGetSecret("APP2", "PROD", "/", "K1", null, "kek-1", out _));
    }
}
