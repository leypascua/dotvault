using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using DotVault.Client.Internal;

namespace DotVault.Client.Tests.Unit;

internal sealed class StubHttpMessageHandler(
    Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> responder,
    bool autoEncryptSecretResponses = true)
    : HttpMessageHandler
{
    public List<HttpRequestMessage> Requests { get; } = [];

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Requests.Add(request);
        var response = await responder(request, cancellationToken).ConfigureAwait(false);
        if (!autoEncryptSecretResponses || !ShouldAutoEncrypt(request, response))
            return response;

        return await EncryptResponseForRequestAsync(request, response).ConfigureAwait(false);
    }

    public static HttpResponseMessage JsonResponse(HttpStatusCode status, string json) =>
        new(status) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    public static HttpResponseMessage EncryptedResponse(HttpStatusCode status, EncryptedWireEnvelopeDto envelope) =>
        new(status) { Content = new StringContent(JsonSerializer.Serialize(envelope), Encoding.UTF8, WireTransportConstants.EncryptedMediaType) };

    private static bool ShouldAutoEncrypt(HttpRequestMessage request, HttpResponseMessage response) =>
        response.IsSuccessStatusCode &&
        request.Headers.Contains(WireTransportConstants.ClientTransportKeyHeader) &&
        string.Equals(response.Content?.Headers.ContentType?.MediaType, "application/json", StringComparison.OrdinalIgnoreCase);

    private static async Task<HttpResponseMessage> EncryptResponseForRequestAsync(
        HttpRequestMessage request,
        HttpResponseMessage response)
    {
        var keyHeader = request.Headers.GetValues(WireTransportConstants.ClientTransportKeyHeader).First();
        using var clientRsa = WirePayloadCipher.ImportPublicJwkFromHeader(keyHeader).GetValueOrThrow();
        var plaintext = await response.Content.ReadAsByteArrayAsync().ConfigureAwait(false);
        var aad = BuildAadFromRequestUri(request.RequestUri!);
        var envelope = WirePayloadCipher.EncryptBytes(clientRsa, plaintext, aad).GetValueOrThrow();
        response.Content = new StringContent(JsonSerializer.Serialize(envelope), Encoding.UTF8, WireTransportConstants.EncryptedMediaType);
        return response;
    }

    private static byte[] BuildAadFromRequestUri(Uri uri)
    {
        var segments = uri.AbsolutePath.Split(['/'], StringSplitOptions.RemoveEmptyEntries);
        var ctxIndex = Array.FindIndex(segments, s => string.Equals(s, "contexts", StringComparison.OrdinalIgnoreCase));
        var envIndex = Array.FindIndex(segments, s => string.Equals(s, "environments", StringComparison.OrdinalIgnoreCase));
        var context = Uri.UnescapeDataString(segments[ctxIndex + 1]).ToUpperInvariant();
        var env = Uri.UnescapeDataString(segments[envIndex + 1]).ToUpperInvariant();
        var direction = uri.Query.Contains("key=")
            ? WireTransportConstants.DirectionGetResponse
            : WireTransportConstants.DirectionListResponse;
        return WirePayloadCipher.BuildAad(direction, context, env);
    }
}
