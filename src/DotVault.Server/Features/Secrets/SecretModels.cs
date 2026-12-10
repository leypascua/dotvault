namespace DotVault.Server.Features.Secrets;

public static class SecretWriteStatuses
{
    public const string Created = "Created";
    public const string Updated = "Updated";
    public const string Rotated = "Rotated";
    public const string Unchanged = "Unchanged";
    public const string Recovered = "Recovered";
}

public sealed record UpsertSecretRequest(string Path, string Key, string Value);

public sealed record SecretWriteResponse(
    string Context,
    string Environment,
    string Path,
    string Key,
    int Version,
    DateTimeOffset CreatedAtUtc,
    string Status);

public sealed record UpsertSecretOutcome(SecretWriteResponse Response, bool Created)
{
    public bool Changed => !string.Equals(Response.Status, SecretWriteStatuses.Unchanged, StringComparison.Ordinal);
}

public sealed record BulkPushSecretsRequest(Dictionary<string, Dictionary<string, string>> Secrets);

public sealed record BulkPushItemDto(string Path, string Key, int Version, string Status);

public sealed record BulkPushSecretsResponse(int UpdatedCount, int UnchangedCount, IReadOnlyList<BulkPushItemDto> Items);

public sealed record RecoverSecretRequest(string Path, string Key);

public sealed record SecretVersionMetadataDto(
    int Version,
    string KekId,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset? RewrappedAtUtc);

public sealed record SecretVersionsResponse(
    string Context,
    string Environment,
    string Path,
    string Key,
    int CurrentVersion,
    DateTimeOffset? DeletedAtUtc,
    IReadOnlyList<SecretVersionMetadataDto> Versions);

public sealed record SecretValueResponse(
    string Context,
    string Environment,
    string Path,
    string Key,
    string Value,
    int Version,
    DateTimeOffset UpdatedAtUtc);

public sealed record PathSecretItemDto(string Value, int Version, DateTimeOffset UpdatedAtUtc);

public sealed record PathSecretsResponse(
    string Context,
    string Environment,
    string Path,
    Dictionary<string, PathSecretItemDto> Secrets);
