namespace DotVault.Cli.Configuration;

public sealed class CliProfileStoreData
{
    public int Version { get; set; } = 1;

    public string? DefaultProfile { get; set; }

    public Dictionary<string, CliProfileEntry> Profiles { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}

public sealed class CliProfileEntry
{
    public string EndpointUrl { get; set; } = string.Empty;

    public string? TokenUrl { get; set; }

    public string? ClientId { get; set; }

    public string? ProtectedClientSecret { get; set; }

    public string? ProtectedBearerToken { get; set; }

    public string? AuthHeader { get; set; }

    public string? Scopes { get; set; }

    public string? Description { get; set; }

    public DateTimeOffset UpdatedAtUtc { get; set; }
}

public sealed record ConnectionOverrides(
    string? ProfileName = null,
    string? EndpointUrl = null,
    string? AccessToken = null,
    string? AuthHeader = null);

public sealed record ResolvedConnectionConfig(
    string? ProfileName,
    string SelectionSource,
    string EndpointUrl,
    string? AccessToken,
    string? TokenUrl,
    string? ClientId,
    string? ClientSecret,
    string? Scopes,
    string AuthHeader = "Authorization")
{
    public string DescribeTarget() =>
        string.IsNullOrEmpty(ProfileName) ? EndpointUrl : $"{ProfileName} ({EndpointUrl})";
}
