using DotVault.Client.Internal;
using Xunit;

namespace DotVault.Client.Tests.Unit;

public sealed class EnvironmentConfigResolverTests
{
    [Theory]
    [InlineData(null, true)]
    [InlineData("", true)]
    [InlineData("   ", true)]
    [InlineData("Local", true)]
    [InlineData("local", true)]
    [InlineData("Development", true)]
    [InlineData("DEVELOPMENT", true)]
    [InlineData("Staging", false)]
    [InlineData("Production", false)]
    [InlineData("QA", false)]
    public void IsLocalSecretsEligible_EnforcesStrictEnvironmentGuard(string? env, bool expected) =>
        Assert.Equal(expected, EnvironmentConfigResolver.IsLocalSecretsEligible(env));

    [Fact]
    public void Resolve_UsesContextOverrideThenEnvironmentDefault()
    {
        var vars = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["DV_PRODUCTION_ENDPOINT_URL"] = "https://global.vault",
            ["DV_PRODUCTION_OAUTH_TOKEN_URL"] = "https://global.idp/token",
            ["DV_PRODUCTION_OAUTH_SCOPES"] = "global.scope",
            ["DV_GREENOVA_OPSBACKEND_PRODUCTION_ENDPOINT_URL"] = "https://ctx.vault",
            ["DV_GREENOVA_OPSBACKEND_PRODUCTION_OAUTH_CLIENT_ID"] = "ops-client",
            ["DV_GREENOVA_OPSBACKEND_PRODUCTION_OAUTH_CLIENT_SECRET"] = "ops-secret"
        };

        var resolved = EnvironmentConfigResolver.Resolve("GreeNova.OpsBackend", "Production", k => vars.TryGetValue(k, out var v) ? v : null);

        Assert.Equal("Production", resolved.RemoteEnvironment);
        Assert.Equal("https://ctx.vault", resolved.EndpointUrl);
        Assert.Equal("https://global.idp/token", resolved.TokenUrl);
        Assert.Equal("ops-client", resolved.ClientId);
        Assert.Equal("ops-secret", resolved.ClientSecret);
        Assert.Equal("global.scope", resolved.Scope);
        Assert.Null(resolved.LocalSecretsFilePath);
    }

    [Fact]
    public void ResolveLocalSecretsPath_HonorsDevelopmentLocalAndEmptyOnly()
    {
        var vars = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["DV_GREENOVA_OPSBACKEND_DEVELOPMENT_LOCAL_SECRETS"] = "dev-secrets.json",
            ["DV_GREENOVA_OPSBACKEND_LOCAL_LOCAL_SECRETS"] = "local-secrets.json",
            ["DV_GREENOVA_OPSBACKEND_LOCAL_SECRETS"] = "empty-env-secrets.json",
            ["DV_GREENOVA_OPSBACKEND_STAGING_LOCAL_SECRETS"] = "staging-must-be-ignored.json",
            ["DV_GREENOVA_OPSBACKEND_PRODUCTION_LOCAL_SECRETS"] = "prod-must-be-ignored.json"
        };
        string? Lookup(string k) => vars.TryGetValue(k, out var v) ? v : null;

        Assert.Equal("dev-secrets.json", EnvironmentConfigResolver.ResolveLocalSecretsPath("GreeNova.OpsBackend", "Development", Lookup));
        Assert.Equal("local-secrets.json", EnvironmentConfigResolver.ResolveLocalSecretsPath("GreeNova.OpsBackend", "Local", Lookup));
        Assert.Equal("empty-env-secrets.json", EnvironmentConfigResolver.ResolveLocalSecretsPath("GreeNova.OpsBackend", "", Lookup));
        Assert.Null(EnvironmentConfigResolver.ResolveLocalSecretsPath("GreeNova.OpsBackend", "Staging", Lookup));
        Assert.Null(EnvironmentConfigResolver.ResolveLocalSecretsPath("GreeNova.OpsBackend", "Production", Lookup));
    }

    [Fact]
    public void Resolve_FallsBackToRawUppercaseContextNameIfSanitizedMissing()
    {
        var vars = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["DV_GREENOVA.OPSBACKEND_DEVELOPMENT_LOCAL_SECRETS"] = "raw-secrets.json"
        };

        var path = EnvironmentConfigResolver.ResolveLocalSecretsPath(
            "GreeNova.OpsBackend", "Development", k => vars.TryGetValue(k, out var v) ? v : null);

        Assert.Equal("raw-secrets.json", path);
    }

    [Fact]
    public void ResolveEffectiveEnvironment_FollowsAspNetThenDotNetThenEmpty()
    {
        var vars = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["DOTNET_ENVIRONMENT"] = "Development"
        };
        Assert.Equal("Development", EnvironmentConfigResolver.ResolveEffectiveEnvironment(null, k => vars.TryGetValue(k, out var v) ? v : null));

        vars["ASPNETCORE_ENVIRONMENT"] = "Local";
        Assert.Equal("Local", EnvironmentConfigResolver.ResolveEffectiveEnvironment(null, k => vars.TryGetValue(k, out var v) ? v : null));
        Assert.Equal("Staging", EnvironmentConfigResolver.ResolveEffectiveEnvironment("Staging", k => vars.TryGetValue(k, out var v) ? v : null));
    }

    [Fact]
    public void Resolve_UsesThreeTierPrecedenceForOAuthCredentials()
    {
        var vars = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["DV_PRODUCTION_ENDPOINT_URL"] = "https://global.vault",
            ["DV_PRODUCTION_OAUTH_TOKEN_URL"] = "https://global.idp/token",
            ["DV_PRODUCTION_OAUTH_CLIENT_ID"] = "env-client",
            ["DV_PRODUCTION_OAUTH_CLIENT_SECRET"] = "env-secret"
        };
        string? Lookup(string k) => vars.TryGetValue(k, out var v) ? v : null;

        var tier3 = EnvironmentConfigResolver.Resolve("GreeNova.OpsBackend", "Production", Lookup);
        Assert.Equal("env-client", tier3.ClientId);
        Assert.Equal("env-secret", tier3.ClientSecret);

        vars["DV_GREENOVA_OPSBACKEND_OAUTH_CLIENT_ID"] = "ctx-client";
        vars["DV_GREENOVA_OPSBACKEND_OAUTH_CLIENT_SECRET"] = "ctx-secret";
        var tier2 = EnvironmentConfigResolver.Resolve("GreeNova.OpsBackend", "Production", Lookup);
        Assert.Equal("ctx-client", tier2.ClientId);
        Assert.Equal("ctx-secret", tier2.ClientSecret);

        vars["DV_GREENOVA_OPSBACKEND_PRODUCTION_OAUTH_CLIENT_ID"] = "scoped-client";
        vars["DV_GREENOVA_OPSBACKEND_PRODUCTION_OAUTH_CLIENT_SECRET"] = "scoped-secret";
        var tier1 = EnvironmentConfigResolver.Resolve("GreeNova.OpsBackend", "Production", Lookup);
        Assert.Equal("scoped-client", tier1.ClientId);
        Assert.Equal("scoped-secret", tier1.ClientSecret);
    }

    [Fact]
    public void Resolve_TreatsOAuthCredentialsAsAtomicPair_AndFailsFastOnPartialTier()
    {
        var vars = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["DV_PRODUCTION_ENDPOINT_URL"] = "https://global.vault",
            ["DV_PRODUCTION_OAUTH_TOKEN_URL"] = "https://global.idp/token",
            ["DV_PRODUCTION_OAUTH_CLIENT_ID"] = "env-client",
            ["DV_PRODUCTION_OAUTH_CLIENT_SECRET"] = "env-secret",
            ["DV_GREENOVA_OPSBACKEND_OAUTH_CLIENT_ID"] = "ctx-client-only"
        };
        string? Lookup(string k) => vars.TryGetValue(k, out var v) ? v : null;

        var resolved = EnvironmentConfigResolver.Resolve("GreeNova.OpsBackend", "Production", Lookup);
        Assert.Equal("ctx-client-only", resolved.ClientId);
        Assert.Null(resolved.ClientSecret);

        var builder = new DotVaultClientSettingsBuilder()
            .FromEnvironment("GreeNova.OpsBackend", "Production")
            .WithEnvironmentReader(Lookup);

        var ex = Assert.Throws<DotVaultException>(() => builder.Build());
        Assert.Equal("InvalidOAuthOptions", ex.ErrorCode);
    }

    [Fact]
    public void Resolve_DoesNotMixTier1PartialSecretWithLowerTierClientId()
    {
        var vars = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["DV_PRODUCTION_OAUTH_CLIENT_ID"] = "env-client",
            ["DV_PRODUCTION_OAUTH_CLIENT_SECRET"] = "env-secret",
            ["DV_GREENOVA_OPSBACKEND_OAUTH_CLIENT_ID"] = "ctx-client",
            ["DV_GREENOVA_OPSBACKEND_OAUTH_CLIENT_SECRET"] = "ctx-secret",
            ["DV_GREENOVA_OPSBACKEND_PRODUCTION_OAUTH_CLIENT_SECRET"] = "scoped-secret-only"
        };

        var resolved = EnvironmentConfigResolver.Resolve(
            "GreeNova.OpsBackend", "Production", k => vars.TryGetValue(k, out var v) ? v : null);

        Assert.Null(resolved.ClientId);
        Assert.Equal("scoped-secret-only", resolved.ClientSecret);
    }

    [Fact]
    public void Resolve_FallsBackToRawUppercaseContextForContextOnlyOAuthCredentials()
    {
        var vars = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["DV_GREENOVA.OPSBACKEND_OAUTH_CLIENT_ID"] = "raw-ctx-client",
            ["DV_GREENOVA.OPSBACKEND_OAUTH_CLIENT_SECRET"] = "raw-ctx-secret"
        };

        var resolved = EnvironmentConfigResolver.Resolve(
            "GreeNova.OpsBackend", "Staging", k => vars.TryGetValue(k, out var v) ? v : null);

        Assert.Equal("raw-ctx-client", resolved.ClientId);
        Assert.Equal("raw-ctx-secret", resolved.ClientSecret);
    }
}
