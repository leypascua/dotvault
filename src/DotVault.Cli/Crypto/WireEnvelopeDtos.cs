using System.Text.Json.Serialization;

namespace DotVault.Cli.Crypto;

public static class WireTransportConstants
{
    public const int FormatVersion = 1;
    public const string Algorithm = "RSA-OAEP-256+A256CBC-HS256";
    public const string EncryptedMediaType = "application/vnd.dotvault.encrypted+json";
    public const string DirectionBulkRequest = "req:bulk";
    public const string UnknownTransportKeyErrorCode = "UnknownTransportKey";
}

public sealed record RsaJwkDto(
    [property: JsonPropertyName("kty")] string Kty,
    [property: JsonPropertyName("n")] string Modulus,
    [property: JsonPropertyName("e")] string Exponent);

public sealed record TransportKeyResponseDto(
    [property: JsonPropertyName("v")] int Version,
    [property: JsonPropertyName("alg")] string Algorithm,
    [property: JsonPropertyName("kid")] string KeyId,
    [property: JsonPropertyName("expiresAtUtc")] DateTimeOffset ExpiresAtUtc,
    [property: JsonPropertyName("jwk")] RsaJwkDto Jwk);

public sealed record EncryptedWireEnvelopeDto(
    [property: JsonPropertyName("v")] int Version,
    [property: JsonPropertyName("alg")] string Algorithm,
    [property: JsonPropertyName("kid"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? KeyId,
    [property: JsonPropertyName("ek")] string EncryptedKey,
    [property: JsonPropertyName("iv")] string Iv,
    [property: JsonPropertyName("ct")] string Ciphertext,
    [property: JsonPropertyName("tag")] string Tag);
