using System.Security.Claims;
using DotVault.Server.Auth;
using Xunit;

namespace DotVault.Server.Tests.Auth;

public sealed class OAuthRoleNormalizationTests
{
    [Fact]
    public void NormalizeRoleClaims_HandlesRepeatedAndJsonArrayClaimsWithoutDuplicates()
    {
        var identity = new ClaimsIdentity(
        [
            new Claim("roles", "[\"dotvault.admin\", \"reader\"]"),
            new Claim("roles", "reader"),
            new Claim("roles", "auditor")
        ], authenticationType: "Bearer");
        var principal = new ClaimsPrincipal(identity);

        OAuthSetup.NormalizeRoleClaims(principal, "roles");

        var roles = principal.FindAll(ClaimTypes.Role).Select(c => c.Value).ToList();
        Assert.Equal(3, roles.Count);
        Assert.Contains("dotvault.admin", roles);
        Assert.Contains("reader", roles);
        Assert.Contains("auditor", roles);
    }

    [Fact]
    public void ResolveClientId_PrefersConfiguredClaimAndFallsBackToClientId()
    {
        var withAzp = new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim("azp", "primary-app"),
            new Claim("client_id", "fallback-app")
        ]));
        Assert.Equal("primary-app", SecretReadAccessFilter.ResolveClientId(withAzp, "azp"));

        var withFallbackOnly = new ClaimsPrincipal(new ClaimsIdentity([new Claim("client_id", "fallback-app")]));
        Assert.Equal("fallback-app", SecretReadAccessFilter.ResolveClientId(withFallbackOnly, "azp"));

        var withNeither = new ClaimsPrincipal(new ClaimsIdentity());
        Assert.Null(SecretReadAccessFilter.ResolveClientId(withNeither, "azp"));
    }
}
