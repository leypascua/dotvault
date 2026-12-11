using System.Text.Json.Serialization;

namespace DotVault.Server.Crypto;

public static class WireTransportConstants
{
    public const int FormatVersion = 1;
    public const string Algorithm = "RSA-OAEP-256+A256CBC-HS256";
    public const string EncryptedMediaType = "application/vnd.dotvault.encrypted+json";
    public const string ClientTransportKeyHeader = "X-DotVault-Transport-Key";
    public const int MaxTransportKeyHeaderLength = 4096;
    public const string DirectionGetResponse = "res:get";
    public const string DirectionListResponse = "res:list";
    public const string DirectionUpsertRequest = "req:upsert";
    public const string DirectionBulkRequest = "req:bulk";
}

public sealed record RsaJwk(
    [property: JsonPropertyName("kty")] string Kty,
    [property: JsonPropertyName("n")] string Modulus,
    [property: JsonPropertyName("e")] string Exponent);

public sealed record EncryptedWireEnvelope(
    [property: JsonPropertyName("v")] int Version,
    [property: JsonPropertyName("alg")] string Algorithm,
    [property: JsonPropertyName("kid"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? KeyId,
    [property: JsonPropertyName("ek")] string EncryptedKey,
    [property: JsonPropertyName("iv")] string Iv,
    [property: JsonPropertyName("ct")] string Ciphertext,
    [property: JsonPropertyName("tag")] string Tag);

public sealed record TransportKeyResponse(
    [property: JsonPropertyName("v")] int Version,
    [property: JsonPropertyName("alg")] string Algorithm,
    [property: JsonPropertyName("kid")] string KeyId,
    [property: JsonPropertyName("expiresAtUtc")] DateTimeOffset ExpiresAtUtc,
    [property: JsonPropertyName("jwk")] RsaJwk Jwk);
