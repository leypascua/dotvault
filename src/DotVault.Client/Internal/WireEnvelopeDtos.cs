using System.Text.Json.Serialization;

namespace DotVault.Client.Internal;

internal static class WireTransportConstants
{
    public const int FormatVersion = 1;
    public const string Algorithm = "RSA-OAEP-256+A256CBC-HS256";
    public const string EncryptedMediaType = "application/vnd.dotvault.encrypted+json";
    public const string ClientTransportKeyHeader = "X-DotVault-Transport-Key";
    public const string DirectionGetResponse = "res:get";
    public const string DirectionListResponse = "res:list";
}

internal sealed class RsaJwkDto
{
    [JsonPropertyName("kty")]
    public string Kty { get; set; } = string.Empty;

    [JsonPropertyName("n")]
    public string Modulus { get; set; } = string.Empty;

    [JsonPropertyName("e")]
    public string Exponent { get; set; } = string.Empty;
}

internal sealed class EncryptedWireEnvelopeDto
{
    [JsonPropertyName("v")]
    public int Version { get; set; }

    [JsonPropertyName("alg")]
    public string Algorithm { get; set; } = string.Empty;

    [JsonPropertyName("kid")]
    public string? KeyId { get; set; }

    [JsonPropertyName("ek")]
    public string EncryptedKey { get; set; } = string.Empty;

    [JsonPropertyName("iv")]
    public string Iv { get; set; } = string.Empty;

    [JsonPropertyName("ct")]
    public string Ciphertext { get; set; } = string.Empty;

    [JsonPropertyName("tag")]
    public string Tag { get; set; } = string.Empty;
}
