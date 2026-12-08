using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using DotVault.Client.Auth;
using DotVault.Client.Internal;
using Xunit;

namespace DotVault.Client.Tests.Unit;

public sealed class TransientRetryAndErrorTests
{
    [Fact]
    public async Task RetriesTransient503And429WithRetryAfterThenSucceeds()
    {
        var attempts = 0;
        var recordedDelays = new List<TimeSpan>();
        using var handler = new StubHttpMessageHandler((_, _) =>
        {
            attempts++;
            if (attempts == 1)
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
            if (attempts == 2)
            {
                var rateLimited = new HttpResponseMessage((HttpStatusCode)429);
                rateLimited.Headers.RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromSeconds(2));
                return Task.FromResult(rateLimited);
            }

            return Task.FromResult(StubHttpMessageHandler.JsonResponse(HttpStatusCode.OK,
                """{"context":"App","environment":"Prod","path":"/","key":"K","value":"V","version":1,"updatedAtUtc":"2026-12-08T00:00:00Z"}"""));
        });

        using var http = new HttpClient(handler) { BaseAddress = new Uri("https://vault.test") };
        var transport = new DotVaultHttpTransport(http, new RetryPolicyOptions(3, TimeSpan.FromMilliseconds(100)), delay: (d, _) =>
        {
            recordedDelays.Add(d);
            return Task.CompletedTask;
        });
        using var tokenManager = new TokenManager(transport, isLocalMode: false, staticToken: "jwt-1");

        var dto = await transport.GetAuthorizedJsonAsync<SecretValueDto>("/api/v1/test", tokenManager, "Get secret", CancellationToken.None);

        Assert.Equal("V", dto.Value);
        Assert.Equal(3, attempts);
        Assert.Equal(2, recordedDelays.Count);
        Assert.Equal(TimeSpan.FromSeconds(2), recordedDelays[1]);
    }

    [Theory]
    [InlineData(HttpStatusCode.BadRequest, "InvalidKey")]
    [InlineData(HttpStatusCode.Forbidden, "Forbidden")]
    [InlineData(HttpStatusCode.NotFound, "SecretNotFound")]
    public async Task DoesNotRetryClientErrorsAndParsesProblemDetails(HttpStatusCode status, string errorCode)
    {
        var attempts = 0;
        using var handler = new StubHttpMessageHandler((_, _) =>
        {
            attempts++;
            return Task.FromResult(StubHttpMessageHandler.JsonResponse(status,
                $$"""{"title":"Error","status":{{(int)status}},"detail":"Failed detail","errorCode":"{{errorCode}}"}"""));
        });

        using var http = new HttpClient(handler) { BaseAddress = new Uri("https://vault.test") };
        var transport = new DotVaultHttpTransport(http, new RetryPolicyOptions(3, TimeSpan.FromMilliseconds(10)), delay: (_, _) => Task.CompletedTask);
        using var tokenManager = new TokenManager(transport, isLocalMode: false, staticToken: "SUPER_SECRET_JWT_TOKEN");

        var ex = await Assert.ThrowsAsync<DotVaultException>(() =>
            transport.GetAuthorizedJsonAsync<SecretValueDto>("/api/v1/test", tokenManager, "Get secret", CancellationToken.None));

        Assert.Equal(1, attempts);
        Assert.Equal(status, ex.StatusCode);
        Assert.Equal(errorCode, ex.ErrorCode);
        Assert.Equal("Failed detail", ex.Detail);
        Assert.False(ex.IsTransient);
        Assert.DoesNotContain("SUPER_SECRET_JWT_TOKEN", ex.Message);
    }

    [Fact]
    public async Task Unauthorized401_RefreshesOAuthTokenOnceAndRetries()
    {
        var tokenCalls = 0;
        var apiCalls = 0;
        using var handler = new StubHttpMessageHandler((req, _) =>
        {
            if (req.RequestUri!.AbsoluteUri.Contains("/oauth/token"))
            {
                tokenCalls++;
                return Task.FromResult(StubHttpMessageHandler.JsonResponse(HttpStatusCode.OK,
                    $$"""{"access_token":"tok-{{tokenCalls}}","expires_in":300}"""));
            }

            apiCalls++;
            if (req.Headers.Authorization?.Parameter == "tok-1")
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized));

            return Task.FromResult(StubHttpMessageHandler.JsonResponse(HttpStatusCode.OK,
                """{"context":"App","environment":"Prod","path":"/","key":"K","value":"ok","version":1,"updatedAtUtc":"2026-12-08T00:00:00Z"}"""));
        });

        using var http = new HttpClient(handler) { BaseAddress = new Uri("https://vault.test") };
        var transport = new DotVaultHttpTransport(http, new RetryPolicyOptions(0, TimeSpan.Zero));
        var oauth = new OAuthClientCredentialsOptions
        {
            TokenUrl = "https://idp.test/oauth/token",
            ClientId = "svc",
            ClientSecret = "secret"
        };
        using var tokenManager = new TokenManager(transport, isLocalMode: false, oauthOptions: oauth);

        var dto = await transport.GetAuthorizedJsonAsync<SecretValueDto>("/api/v1/test", tokenManager, "Get secret", CancellationToken.None);

        Assert.Equal("ok", dto.Value);
        Assert.Equal(2, tokenCalls);
        Assert.Equal(2, apiCalls);
    }
}
