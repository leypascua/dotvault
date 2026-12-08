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
    public const string Audience = "dotvault-api";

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
            jwks_uri = JwksAddress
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

    public HttpMessageHandler CreateBackchannelHandler() =>
        new StaticOidcHandler(_discoveryJson, _jwksJson);

    public string MintToken(
        TimeProvider clock,
        string[]? roles = null,
        string? azp = null,
        string? clientId = null,
        TimeSpan? lifetime = null)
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
            Audience = Audience,
            Claims = claims,
            NotBefore = now.AddMinutes(-1),
            IssuedAt = now,
            Expires = now.Add(lifetime ?? TimeSpan.FromHours(1)),
            SigningCredentials = new SigningCredentials(_signingKey, SecurityAlgorithms.RsaSha256)
        };

        return new JsonWebTokenHandler().CreateToken(descriptor);
    }

    public void Dispose() => _rsa.Dispose();

    private sealed class StaticOidcHandler(string discoveryJson, string jwksJson) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.RequestUri?.AbsoluteUri switch
            {
                MetadataAddress => discoveryJson,
                JwksAddress => jwksJson,
                _ => null
            };

            var response = body is not null
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") }
                : new HttpResponseMessage(HttpStatusCode.NotFound);

            return Task.FromResult(response);
        }
    }
}
