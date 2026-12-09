using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace DotVault.Server.Tests.E2E;

public sealed class TestOidcServer : IDisposable
{
    public const string Issuer = "https://idp.test";
    public const string MetadataAddress = "https://idp.test/.well-known/openid-configuration";
    public const string JwksAddress = "https://idp.test/jwks.json";
    public const string TokenAddress = "https://idp.test/connect/token";
    public const string Audience = "dotvault-api";
    public const string ValidTestSecret = "super-test-secret";

    private readonly RSA _rsa = RSA.Create(2048);
    private readonly RsaSecurityKey _signingKey;
    private readonly string _discoveryJson;
    private readonly string _jwksJson;

    public TestOidcServer()
    {
        _signingKey = new RsaSecurityKey(_rsa) { KeyId = "test-kid-1" };
        var publicJwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(
            new RsaSecurityKey(_rsa.ExportParameters(includePrivateParameters: false)) { KeyId = _signingKey.KeyId });
        publicJwk.Use = "sig";
        publicJwk.Alg = SecurityAlgorithms.RsaSha256;

        _discoveryJson = JsonSerializer.Serialize(new
        {
            issuer = Issuer,
            jwks_uri = JwksAddress,
            token_endpoint = TokenAddress
        });

        _jwksJson = JsonSerializer.Serialize(new
        {
            keys = new[]
            {
                new
                {
                    kty = publicJwk.Kty,
                    use = publicJwk.Use,
                    kid = publicJwk.Kid,
                    alg = publicJwk.Alg,
                    n = publicJwk.N,
                    e = publicJwk.E
                }
            }
        });
    }

    public HttpMessageHandler CreateBackchannelHandler(TimeProvider? clock = null) =>
        new StaticOidcHandler(this, clock ?? TimeProvider.System, _discoveryJson, _jwksJson);

    public string MintToken(
        TimeProvider clock,
        string[]? roles = null,
        string? azp = null,
        string? clientId = null,
        TimeSpan? lifetime = null,
        string? audience = null)
    {
        var now = clock.GetUtcNow().UtcDateTime;
        var claims = new Dictionary<string, object> { ["sub"] = azp ?? clientId ?? "user-1" };
        if (roles is { Length: > 0 })
            claims["roles"] = roles;
        if (!string.IsNullOrEmpty(azp))
            claims["azp"] = azp;
        if (!string.IsNullOrEmpty(clientId))
            claims["client_id"] = clientId;

        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = Issuer,
            Audience = audience ?? Audience,
            Claims = claims,
            NotBefore = now.AddMinutes(-1),
            IssuedAt = now,
            Expires = now.Add(lifetime ?? TimeSpan.FromHours(1)),
            SigningCredentials = new SigningCredentials(_signingKey, SecurityAlgorithms.RsaSha256)
        };

        return new JsonWebTokenHandler().CreateToken(descriptor);
    }

    public void Dispose() => _rsa.Dispose();

    private sealed class StaticOidcHandler(
        TestOidcServer server,
        TimeProvider clock,
        string discoveryJson,
        string jwksJson) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var uri = request.RequestUri?.AbsoluteUri;
            if (uri == MetadataAddress)
                return JsonOk(discoveryJson);

            if (uri == JwksAddress)
                return JsonOk(jwksJson);

            if (uri == TokenAddress && request.Method == HttpMethod.Post)
                return await HandleTokenRequestAsync(request, cancellationToken);

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        }

        private async Task<HttpResponseMessage> HandleTokenRequestAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var raw = request.Content is null ? string.Empty : await request.Content.ReadAsStringAsync(ct);
            var form = ParseForm(raw);
            form.TryGetValue("client_id", out var clientId);
            form.TryGetValue("client_secret", out var secret);
            form.TryGetValue("scope", out var scope);

            if (!string.Equals(secret, ValidTestSecret, StringComparison.Ordinal))
            {
                var err = JsonSerializer.Serialize(new { error = "invalid_client", error_description = "Invalid client secret." });
                return new HttpResponseMessage(HttpStatusCode.Unauthorized)
                {
                    Content = new StringContent(err, Encoding.UTF8, "application/json")
                };
            }

            var audience = scope == "wrong-aud" ? "other-api" : Audience;
            var roles = scope == "with-admin-role" ? new[] { "dotvault.Admin" } : null;
            var emittedAzp = scope == "wrong-client-claim" ? "different-client" : clientId;
            var jwt = server.MintToken(clock, roles: roles, azp: emittedAzp, audience: audience);

            var payload = JsonSerializer.Serialize(new { access_token = jwt, token_type = "Bearer", expires_in = 3600 });
            return JsonOk(payload);
        }

        private static Dictionary<string, string> ParseForm(string raw)
        {
            var dict = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var pair in raw.Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                var idx = pair.IndexOf('=');
                if (idx <= 0) continue;
                var key = Uri.UnescapeDataString(pair[..idx].Replace('+', ' '));
                var val = Uri.UnescapeDataString(pair[(idx + 1)..].Replace('+', ' '));
                dict[key] = val;
            }
            return dict;
        }

        private static HttpResponseMessage JsonOk(string json) =>
            new(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
    }
}
