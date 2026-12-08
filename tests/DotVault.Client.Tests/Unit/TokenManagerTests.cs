using System.Net;
using System.Net.Http;
using DotVault.Client.Auth;
using DotVault.Client.Internal;
using Xunit;

namespace DotVault.Client.Tests.Unit;

public sealed class TokenManagerTests
{
    [Fact]
    public async Task OAuth_CachesTokenAndAutoRefreshesWithinBuffer()
    {
        var now = new DateTimeOffset(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);
        var tokenCalls = 0;
        string? lastBody = null;

        using var handler = new StubHttpMessageHandler(async (req, _) =>
        {
            tokenCalls++;
            lastBody = await req.Content!.ReadAsStringAsync();
            return StubHttpMessageHandler.JsonResponse(HttpStatusCode.OK,
                $$"""{"access_token":"tok-{{tokenCalls}}","expires_in":300,"token_type":"Bearer"}""");
        });
        using var http = new HttpClient(handler);
        var transport = new DotVaultHttpTransport(http, new RetryPolicyOptions(0, TimeSpan.Zero), () => now, (_, _) => Task.CompletedTask);
        using var manager = new TokenManager(transport, isLocalMode: false, utcNow: () => now);

        var oauth = new OAuthClientCredentialsOptions
        {
            TokenUrl = "https://idp.test/oauth/token",
            ClientId = "svc-a",
            ClientSecret = "top-secret-value",
            Scope = "dotvault.read",
            RefreshBuffer = TimeSpan.FromSeconds(60)
        };

        var login = await manager.LoginOAuthAsync(oauth, CancellationToken.None);
        Assert.Equal("tok-1", login.AccessToken);
        Assert.Contains("grant_type=client_credentials", lastBody);
        Assert.Contains("client_id=svc-a", lastBody);
        Assert.Contains("scope=dotvault.read", lastBody);

        // Cached within lifetime before buffer (239s elapsed, 61s remaining)
        now = now.AddSeconds(239);
        Assert.Equal("tok-1", await manager.GetAccessTokenAsync(CancellationToken.None));
        Assert.Equal(1, tokenCalls);

        // Within 60s refresh buffer (241s elapsed, 59s remaining) -> refreshes automatically
        now = now.AddSeconds(2);
        Assert.Equal("tok-2", await manager.GetAccessTokenAsync(CancellationToken.None));
        Assert.Equal(2, tokenCalls);
    }

    [Fact]
    public async Task OAuth_ShortLivedTokenCapsBufferToHalfLifetime()
    {
        var now = new DateTimeOffset(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);
        var tokenCalls = 0;
        using var handler = new StubHttpMessageHandler((_, _) =>
        {
            tokenCalls++;
            return Task.FromResult(StubHttpMessageHandler.JsonResponse(HttpStatusCode.OK,
                $$"""{"access_token":"short-{{tokenCalls}}","expires_in":30}"""));
        });
        using var http = new HttpClient(handler);
        var transport = new DotVaultHttpTransport(http, new RetryPolicyOptions(0, TimeSpan.Zero), () => now, (_, _) => Task.CompletedTask);
        using var manager = new TokenManager(transport, isLocalMode: false, utcNow: () => now);

        await manager.LoginOAuthAsync(new OAuthClientCredentialsOptions
        {
            TokenUrl = "https://idp.test/token",
            ClientId = "svc",
            ClientSecret = "sec",
            RefreshBuffer = TimeSpan.FromSeconds(60)
        }, CancellationToken.None);

        now = now.AddSeconds(10);
        Assert.Equal("short-1", await manager.GetAccessTokenAsync(CancellationToken.None));
        Assert.Equal(1, tokenCalls);

        now = now.AddSeconds(6);
        Assert.Equal("short-2", await manager.GetAccessTokenAsync(CancellationToken.None));
        Assert.Equal(2, tokenCalls);
    }

    [Fact]
    public async Task ConcurrentRefreshCoalescesIntoSingleTokenRequest()
    {
        var calls = 0;
        using var handler = new StubHttpMessageHandler(async (_, _) =>
        {
            var n = Interlocked.Increment(ref calls);
            await Task.Delay(30);
            return StubHttpMessageHandler.JsonResponse(HttpStatusCode.OK, $$"""{"access_token":"shared-{{n}}","expires_in":300}""");
        });
        using var http = new HttpClient(handler);
        var transport = new DotVaultHttpTransport(http, new RetryPolicyOptions(0, TimeSpan.Zero));
        var options = new OAuthClientCredentialsOptions
        {
            TokenUrl = "https://idp.test/token",
            ClientId = "svc",
            ClientSecret = "sec"
        };
        using var manager = new TokenManager(transport, isLocalMode: false, oauthOptions: options);

        var tokens = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => manager.GetAccessTokenAsync(CancellationToken.None)));

        Assert.Equal(1, calls);
        Assert.All(tokens, t => Assert.Equal("shared-1", t));
    }

    [Fact]
    public async Task LocalMode_LoginIsNoOpWithoutNetwork()
    {
        using var handler = new StubHttpMessageHandler((_, _) => throw new InvalidOperationException("Must not call network"));
        using var http = new HttpClient(handler);
        var transport = new DotVaultHttpTransport(http, new RetryPolicyOptions(0, TimeSpan.Zero));
        using var manager = new TokenManager(transport, isLocalMode: true);

        var token = await manager.LoginOAuthAsync(null, CancellationToken.None);
        Assert.Equal("Local", token.TokenType);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task Unauthenticated_ThrowsNotAuthenticated()
    {
        using var handler = new StubHttpMessageHandler((_, _) => throw new InvalidOperationException("Must not call network"));
        using var http = new HttpClient(handler);
        var transport = new DotVaultHttpTransport(http, new RetryPolicyOptions(0, TimeSpan.Zero));
        using var manager = new TokenManager(transport, isLocalMode: false);

        var ex = await Assert.ThrowsAsync<DotVaultException>(() => manager.GetAccessTokenAsync(CancellationToken.None));
        Assert.Equal("NotAuthenticated", ex.ErrorCode);
    }
}
