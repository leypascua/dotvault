using DotVault.Server.Configuration;
using Microsoft.Extensions.Configuration;
using Xunit;

namespace DotVault.Server.Tests.Configuration;

public sealed class SubPathHostingHelperTests
{
    [Theory]
    [InlineData(null, null)]
    [InlineData("", null)]
    [InlineData("   ", null)]
    [InlineData("/", null)]
    [InlineData("DotVault", "/DotVault")]
    [InlineData("/DotVault", "/DotVault")]
    [InlineData("/DotVault/", "/DotVault")]
    [InlineData("  /apps/DotVault/  ", "/apps/DotVault")]
    public void NormalizePathBase_NormalizesValidInputs(string? input, string? expected)
    {
        var result = SubPathHostingHelper.NormalizePathBase(input);
        Assert.True(result.IsSuccess);
        Assert.Equal(expected, result.Value);
    }

    [Theory]
    [InlineData("/DotVault?foo=1")]
    [InlineData("/DotVault#frag")]
    [InlineData("/DotVault\\sub")]
    [InlineData("/Dot Vault")]
    [InlineData("/DotVault//sub")]
    [InlineData("/DotVault/../other")]
    [InlineData("/./DotVault")]
    public void NormalizePathBase_RejectsInvalidInputs(string badInput)
    {
        var result = SubPathHostingHelper.NormalizePathBase(badInput);
        Assert.True(result.IsFailure);
        Assert.Equal("InvalidPathBase", result.Error.Code);
    }

    [Fact]
    public void ResolveForOnboarding_IgnoresUnexpandedPlaceholdersAndReadsConcreteEnvVars()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["DotVault:Server:PathBase"] = "${DOTVAULT_SERVER_PATH_BASE:-}",
                ["DotVault:Server:Auth:ForwardedHeaders:Enabled"] = "${DOTVAULT_SERVER_FORWARDED_HEADERS_ENABLED:-false}",
                ["ASPNETCORE_PATHBASE"] = "/FallbackPath",
                ["DOTVAULT_PATH_BASE"] = "/LegacyIgnored",
                ["DOTVAULT_SERVER_PATH_BASE"] = "/DotVault/",
                ["DOTVAULT_SERVER_FORWARDED_HEADERS_ENABLED"] = "true",
                ["DotVault:Server:Auth:ForwardedHeaders:KnownProxies:0"] = "10.0.0.1",
                ["DotVault:Server:Auth:ForwardedHeaders:KnownNetworks:0"] = "10.10.0.0/16"
            })
            .Build();

        var hosting = SubPathHostingHelper.ResolveForOnboarding(config);
        Assert.Equal("/DotVault", hosting.PathBase);
        Assert.True(hosting.ForwardedHeaders.Enabled);
        Assert.Equal(["10.0.0.1"], hosting.ForwardedHeaders.KnownProxies);
        Assert.Equal(["10.10.0.0/16"], hosting.ForwardedHeaders.KnownNetworks);
    }

    [Fact]
    public void ResolveForOnboarding_IgnoresLegacyPathBaseAndForwardedHeadersEnvVars()
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ASPNETCORE_PATHBASE"] = "/FallbackPath",
                ["DOTVAULT_PATH_BASE"] = "/LegacyIgnored",
                ["DOTVAULT_FORWARDED_HEADERS_ENABLED"] = "true"
            })
            .Build();

        var hosting = SubPathHostingHelper.ResolveForOnboarding(config);
        Assert.Equal("/FallbackPath", hosting.PathBase);
        Assert.False(hosting.ForwardedHeaders.Enabled);
    }

    [Fact]
    public void DotEnvWriter_WritesPathBaseOnlyWhenConfigured()
    {
        var docWithPath = new OnboardingEnvDocument(
            "Production", "Sqlite", "Data Source=dotvault.db",
            "https://idp.example.com/.well-known/openid-configuration", "https://idp.example.com",
            "dotvault-server", "roles", "dotvault.Admin", "", true, 15, 90, null,
            false, [], [], PathBase: "/DotVault");

        var serialized = DotEnvWriter.SerializeOnboardingEnv(docWithPath, DateTimeOffset.UnixEpoch);
        Assert.True(serialized.IsSuccess);
        var parsed = DotEnvLoader.Parse(serialized.Value.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries));
        Assert.Equal("/DotVault", parsed["DOTVAULT_SERVER_PATH_BASE"]);

        var docWithoutPath = docWithPath with { PathBase = null };
        var serializedRoot = DotEnvWriter.SerializeOnboardingEnv(docWithoutPath, DateTimeOffset.UnixEpoch);
        Assert.True(serializedRoot.IsSuccess);
        Assert.DoesNotContain("DOTVAULT_SERVER_PATH_BASE", serializedRoot.Value, StringComparison.Ordinal);
    }
}
