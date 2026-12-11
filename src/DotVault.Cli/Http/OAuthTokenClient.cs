using System.Text.Json;
using System.Text.Json.Serialization;
using DotVault.Cli.Common;
using DotVault.Cli.Configuration;

namespace DotVault.Cli.Http;

public sealed class OAuthTokenClient(HttpClient httpClient)
{
    private const int DefaultExpiresInSeconds = 300;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    public async Task<Result<OAuthTokenResult>> AcquireAccessTokenAsync(
        ResolvedConnectionConfig config,
        CancellationToken ct = default)
    {
        if (!string.IsNullOrWhiteSpace(config.AccessToken))
            return new OAuthTokenResult(config.AccessToken, "Bearer", 0);

        var validation = ValidateOAuthConfig(config);
        if (validation.IsFailure)
            return validation.Error;

        return await PostTokenRequestAsync(config, ct);
    }

    private static Result ValidateOAuthConfig(ResolvedConnectionConfig config)
    {
        if (string.IsNullOrWhiteSpace(config.TokenUrl))
            return CliError.Configuration("MissingOAuthTokenUrl",
                $"No access token or OAuth token URL is configured. Pass '--token', set {ConnectionConfigResolver.AccessTokenEnvVar}, or configure --token-url on your profile.");

        var urlCheck = CliInputNormalizer.NormalizeHttpUrl(config.TokenUrl, "OAuth token URL");
        if (urlCheck.IsFailure)
            return urlCheck.Error;

        if (string.IsNullOrWhiteSpace(config.ClientId))
            return CliError.Configuration("MissingOAuthClientId",
                $"OAuth client ID is required for client_credentials login (set --client-id on profile or {ConnectionConfigResolver.ClientIdEnvVar}).");

        if (string.IsNullOrWhiteSpace(config.ClientSecret))
            return CliError.Configuration("MissingOAuthClientSecret",
                $"OAuth client secret is required for client_credentials login (set --client-secret on profile or {ConnectionConfigResolver.ClientSecretEnvVar}).");

        return Result.Success();
    }

    private async Task<Result<OAuthTokenResult>> PostTokenRequestAsync(
        ResolvedConnectionConfig config,
        CancellationToken ct)
    {
        using var content = BuildFormContent(config);
        try
        {
            using var response = await httpClient.PostAsync(config.TokenUrl, content, ct);
            var body = await response.Content.ReadAsStringAsync(ct);
            return response.IsSuccessStatusCode
                ? ParseTokenPayload(body)
                : ParseOAuthError(response.StatusCode, body);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            return CliError.Network("OAuthTokenNetworkError", $"Failed to reach OAuth token endpoint: {ex.Message}");
        }
    }

    private static FormUrlEncodedContent BuildFormContent(ResolvedConnectionConfig config)
    {
        var fields = new List<KeyValuePair<string, string>>(4)
        {
            new("grant_type", "client_credentials"),
            new("client_id", config.ClientId!),
            new("client_secret", config.ClientSecret!)
        };
        if (!string.IsNullOrWhiteSpace(config.Scopes))
            fields.Add(new("scope", config.Scopes!));

        return new FormUrlEncodedContent(fields);
    }

    private static Result<OAuthTokenResult> ParseTokenPayload(string body)
    {
        try
        {
            var dto = JsonSerializer.Deserialize<TokenResponsePayload>(body, JsonOptions);
            if (dto is null || string.IsNullOrWhiteSpace(dto.AccessToken))
                return CliError.Auth("InvalidOAuthResponse", "OAuth token endpoint did not return an 'access_token'.");

            var expires = dto.ExpiresIn is > 0 ? dto.ExpiresIn.Value : DefaultExpiresInSeconds;
            var tokenType = string.IsNullOrWhiteSpace(dto.TokenType) ? "Bearer" : dto.TokenType.Trim();
            return new OAuthTokenResult(dto.AccessToken, tokenType, expires);
        }
        catch (JsonException)
        {
            return CliError.Auth("InvalidOAuthResponse", "OAuth token endpoint returned invalid JSON.");
        }
    }

    private static CliError ParseOAuthError(System.Net.HttpStatusCode statusCode, string body)
    {
        var detail = ExtractOAuthErrorDescription(body);
        var message = string.IsNullOrWhiteSpace(detail)
            ? $"OAuth token request failed with HTTP {(int)statusCode}."
            : $"OAuth token request failed with HTTP {(int)statusCode}: {detail}";
        return CliError.Auth("OAuthTokenRejected", message, statusCode);
    }

    private static string? ExtractOAuthErrorDescription(string body)
    {
        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
                return null;

            var error = ReadString(doc.RootElement, "error");
            var desc = ReadString(doc.RootElement, "error_description");
            return string.IsNullOrWhiteSpace(desc) ? error : $"{error} ({desc})";
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static string? ReadString(JsonElement root, string name) =>
        root.TryGetProperty(name, out var prop) && prop.ValueKind == JsonValueKind.String ? prop.GetString() : null;

    private sealed class TokenResponsePayload
    {
        [JsonPropertyName("access_token")]
        public string? AccessToken { get; init; }

        [JsonPropertyName("token_type")]
        public string? TokenType { get; init; }

        [JsonPropertyName("expires_in")]
        public int? ExpiresIn { get; init; }
    }
}
