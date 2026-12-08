using System.Text.Json;
using System.Text.Json.Serialization;

namespace DotVault.Client.Internal;

internal static class DotVaultJson
{
    public static readonly JsonSerializerOptions Options = new()
    {
        PropertyNameCaseInsensitive = true
    };
}

internal sealed class SecretValueDto
{
    public string Context { get; set; } = string.Empty;
    public string Environment { get; set; } = string.Empty;
    public string Path { get; set; } = "/";
    public string Key { get; set; } = string.Empty;
    public string Value { get; set; } = string.Empty;
    public int Version { get; set; }
    public DateTimeOffset UpdatedAtUtc { get; set; }
}

internal sealed class PathSecretItemDto
{
    public string Value { get; set; } = string.Empty;
    public int Version { get; set; }
    public DateTimeOffset UpdatedAtUtc { get; set; }
}

internal sealed class PathSecretsDto
{
    public string Context { get; set; } = string.Empty;
    public string Environment { get; set; } = string.Empty;
    public string Path { get; set; } = "/";
    public Dictionary<string, PathSecretItemDto> Secrets { get; set; } = new(StringComparer.Ordinal);
}

internal sealed class ProblemDetailsDto
{
    public string? Title { get; set; }
    public int? Status { get; set; }
    public string? Detail { get; set; }
    public string? ErrorCode { get; set; }
}

internal sealed class OAuthTokenResponseDto
{
    [JsonPropertyName("access_token")]
    public string? AccessToken { get; set; }

    [JsonPropertyName("expires_in")]
    public int? ExpiresIn { get; set; }

    [JsonPropertyName("token_type")]
    public string? TokenType { get; set; }

    [JsonPropertyName("error")]
    public string? Error { get; set; }

    [JsonPropertyName("error_description")]
    public string? ErrorDescription { get; set; }
}
