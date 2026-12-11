using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DotVault.Cli.Configuration;
using DotVault.Cli.Crypto;
using DotVault.Cli.Http;
using Xunit;

namespace DotVault.Cli.Tests.Unit;

public sealed class WireTransportCliTests
{
    [Fact]
    public async Task BulkPushSecretsAsync_EncryptsPayloadOnWireAndRetriesOnceOnUnknownTransportKey()
    {
        using var keyV1 = RSA.Create(2048);
        using var keyV2 = RSA.Create(2048);
        var keyFetchCount = 0;
        var pushCount = 0;
        var capturedPushBodies = new List<(string? MediaType, string Body)>();

        using var handler = new DelegateHandler(async (req, ct) =>
        {
            var url = req.RequestUri!.AbsoluteUri;
            if (url.EndsWith("/oauth/token", StringComparison.Ordinal))
                return JsonResponse(HttpStatusCode.OK, """{"access_token":"tok-1","token_type":"Bearer","expires_in":300}""");

            if (url.EndsWith("/api/v1/transport-key", StringComparison.Ordinal))
            {
                keyFetchCount++;
                var rsa = keyFetchCount == 1 ? keyV1 : keyV2;
                var kid = keyFetchCount == 1 ? "tk_old" : "tk_new";
                var dto = CreateTransportKeyDto(rsa, kid);
                return JsonResponse(HttpStatusCode.OK, JsonSerializer.Serialize(dto));
            }

            if (url.Contains("/secrets/bulk", StringComparison.Ordinal))
            {
                pushCount++;
                var body = await req.Content!.ReadAsStringAsync(ct);
                capturedPushBodies.Add((req.Content.Headers.ContentType?.MediaType, body));
                if (pushCount == 1)
                {
                    return JsonResponse(HttpStatusCode.Conflict,
                        """{"title":"Conflict","status":409,"errorCode":"UnknownTransportKey","detail":"Rotated"}""");
                }

                return JsonResponse(HttpStatusCode.OK,
                    """{"updatedCount":1,"unchangedCount":0,"items":[{"path":"/","key":"DB_PASS","version":1,"status":"Created"}]}""");
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        using var httpClient = new HttpClient(handler);
        var apiClient = new DotVaultApiClient(httpClient, new OAuthTokenClient(httpClient));
        var config = new ResolvedConnectionConfig(
            "test", "profile", "https://vault.test", null, "https://idp.test/oauth/token", "admin-cli", "cli-secret", null);

        const string secretValue = "cli-super-secret-value-001122";
        var payload = new BulkPushSecretsRequestDto(new Dictionary<string, Dictionary<string, string>>
        {
            ["/"] = new() { ["DB_PASS"] = secretValue }
        });

        var result = await apiClient.BulkPushSecretsAsync(config, "MyApp", "Production", payload);
        Assert.True(result.IsSuccess);
        Assert.Equal(1, result.Value.UpdatedCount);
        Assert.Equal(2, keyFetchCount);
        Assert.Equal(2, pushCount);

        foreach (var (mediaType, body) in capturedPushBodies)
        {
            Assert.Equal(WireTransportConstants.EncryptedMediaType, mediaType);
            Assert.DoesNotContain(secretValue, body, StringComparison.Ordinal);
        }

        Assert.Contains("tk_old", capturedPushBodies[0].Body, StringComparison.Ordinal);
        Assert.Contains("tk_new", capturedPushBodies[1].Body, StringComparison.Ordinal);
    }

    private static TransportKeyResponseDto CreateTransportKeyDto(RSA rsa, string kid)
    {
        var p = rsa.ExportParameters(includePrivateParameters: false);
        var jwk = new RsaJwkDto("RSA", WirePayloadCipher.EncodeBase64Url(p.Modulus!), WirePayloadCipher.EncodeBase64Url(p.Exponent!));
        return new TransportKeyResponseDto(
            WireTransportConstants.FormatVersion,
            WireTransportConstants.Algorithm,
            kid,
            DateTimeOffset.UtcNow.AddHours(24),
            jwk);
    }

    private static HttpResponseMessage JsonResponse(HttpStatusCode status, string json) =>
        new(status) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    private sealed class DelegateHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handler)
        : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            handler(request, cancellationToken);
    }
}
