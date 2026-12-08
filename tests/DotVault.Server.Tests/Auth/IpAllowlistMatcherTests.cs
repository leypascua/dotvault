using System.Net;
using DotVault.Server.Auth;
using DotVault.Server.Common;
using Xunit;

namespace DotVault.Server.Tests.Auth;

public sealed class IpAllowlistMatcherTests
{
    [Theory]
    [InlineData("10.0.0.5", "10.0.0.0/24", true)]
    [InlineData("10.0.1.5", "10.0.0.0/24", false)]
    [InlineData("192.168.1.50", "10.0.0.0/24, 192.168.1.50", true)]
    [InlineData("::ffff:10.0.0.5", "10.0.0.0/24", true)]
    [InlineData("::ffff:192.168.1.50", "192.168.1.50", true)]
    [InlineData("::1", "::1", true)]
    [InlineData("2001:db8::42", "2001:db8::/64", true)]
    [InlineData("2001:db9::42", "2001:db8::/64", false)]
    [InlineData("10.0.0.5", "2001:db8::/64", false)]
    public void IsAllowed_EvaluatesExactIpsCidrsAndIpv4MappedIpv6(string remoteIp, string allowlist, bool expected)
    {
        var result = IpAllowlistMatcher.IsAllowed(IPAddress.Parse(remoteIp), allowlist);

        Assert.Equal(expected, result);
    }

    [Fact]
    public void IsAllowed_NullIpOrEmptyAllowlist_FailsClosed()
    {
        Assert.False(IpAllowlistMatcher.IsAllowed(null, "10.0.0.0/24"));
        Assert.False(IpAllowlistMatcher.IsAllowed(IPAddress.Loopback, ""));
        Assert.False(IpAllowlistMatcher.IsAllowed(IPAddress.Loopback, null));
    }

    [Fact]
    public void ValidateAndNormalize_TrimsValidEntriesAndRejectsMalformedInput()
    {
        var valid = IpAllowlistMatcher.ValidateAndNormalize(" 10.0.0.0/24 , 192.168.1.50 , ::1 ");
        Assert.True(valid.IsSuccess);
        Assert.Equal("10.0.0.0/24,192.168.1.50,::1", valid.Value);

        var bad = IpAllowlistMatcher.ValidateAndNormalize("10.0.0.0/24,not-an-ip");
        Assert.True(bad.IsFailure);
        Assert.Equal(ErrorKind.Validation, bad.Error.Kind);

        var trailingComma = IpAllowlistMatcher.ValidateAndNormalize("10.0.0.1,");
        Assert.True(trailingComma.IsFailure);
    }
}
