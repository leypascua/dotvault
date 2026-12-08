using DotVault.Client.Internal;
using DotVault.Client.Secrets;
using Xunit;

namespace DotVault.Client.Tests.Unit;

public sealed class SecretCacheTests
{
    [Fact]
    public void Cache_ReturnsEntryUntilTtlExpiresAndClearsOnInvalidate()
    {
        var now = new DateTimeOffset(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);
        var cache = new SecretCache(TimeSpan.FromMinutes(5), () => now);
        var secret = new DotVaultSecret { Context = "App", Environment = "Prod", Path = "/", Key = "K", Value = "V1", Version = 1 };

        cache.SetSecret("APP", "PROD", "/", "K", null, secret);
        Assert.True(cache.TryGetSecret("APP", "PROD", "/", "K", null, out var hit));
        Assert.Equal("V1", hit!.Value);

        // Versioned key is distinct from latest
        Assert.False(cache.TryGetSecret("APP", "PROD", "/", "K", 1, out _));

        // After TTL expires -> miss
        now = now.AddMinutes(5);
        Assert.False(cache.TryGetSecret("APP", "PROD", "/", "K", null, out _));

        // Re-add and manually invalidate
        cache.SetPath("APP", "PROD", "/", [secret]);
        Assert.True(cache.TryGetPath("APP", "PROD", "/", out var pathHit));
        Assert.Single(pathHit!);

        cache.InvalidateAll();
        Assert.False(cache.TryGetPath("APP", "PROD", "/", out _));
    }
}
