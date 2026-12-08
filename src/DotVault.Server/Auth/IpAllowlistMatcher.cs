using System.Net;
using System.Net.Sockets;
using DotVault.Server.Common;

namespace DotVault.Server.Auth;

public static class IpAllowlistMatcher
{
    public static Result<string> ValidateAndNormalize(string? allowedIpRangesCsv)
    {
        if (string.IsNullOrWhiteSpace(allowedIpRangesCsv))
            return Error.Validation("InvalidIpAllowlist", "At least one IP address or CIDR range is required.");

        var tokens = allowedIpRangesCsv.Split(',');
        var normalized = new List<string>(tokens.Length);

        foreach (var rawToken in tokens)
        {
            var token = rawToken.Trim();
            if (!TryParseNetwork(token, out _))
                return Error.Validation("InvalidIpAllowlist", $"Invalid IP address or CIDR entry: '{token}'.");

            normalized.Add(token);
        }

        return Result.Success(string.Join(",", normalized));
    }

    public static bool IsAllowed(IPAddress? remoteIp, string? allowedIpRangesCsv)
    {
        if (remoteIp is null || string.IsNullOrWhiteSpace(allowedIpRangesCsv))
            return false;

        var candidate = NormalizeIp(remoteIp);
        foreach (var rawToken in allowedIpRangesCsv.Split(','))
        {
            if (TryParseNetwork(rawToken.Trim(), out var network) && MatchesNetwork(candidate, network))
                return true;
        }

        return false;
    }

    public static IPAddress NormalizeIp(IPAddress address) =>
        address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

    public static bool TryParseNetwork(string token, out IPNetwork network)
    {
        network = default;
        if (string.IsNullOrWhiteSpace(token))
            return false;

        if (token.Contains('/'))
            return IPNetwork.TryParse(token, out network);

        if (!IPAddress.TryParse(token, out var ip))
            return false;

        var normalized = NormalizeIp(ip);
        var prefixLength = normalized.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        network = new IPNetwork(normalized, prefixLength);
        return true;
    }

    private static bool MatchesNetwork(IPAddress candidate, IPNetwork network) =>
        network.BaseAddress.AddressFamily == candidate.AddressFamily && network.Contains(candidate);
}
