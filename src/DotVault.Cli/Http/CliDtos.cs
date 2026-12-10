namespace DotVault.Cli.Http;

public sealed record HealthResponseDto(string Status);

public sealed record CreateContextRequestDto(string Name, string? Description);

public sealed record ContextSummaryDto(
    Guid Id,
    string Name,
    string? Description,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset UpdatedAtUtc);

public sealed record ContextListResponseDto(IReadOnlyList<ContextSummaryDto> Items);

public sealed record ContextClientDto(
    Guid Id,
    string ClientId,
    string AllowedIpRanges,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset UpdatedAtUtc);

public sealed record ContextDetailDto(
    Guid Id,
    string Name,
    string? Description,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset UpdatedAtUtc,
    IReadOnlyList<ContextClientDto> Clients);

public sealed record UpsertClientRequestDto(string ClientId, string AllowedIpRanges);

public sealed record ContextClientListResponseDto(IReadOnlyList<ContextClientDto> Items);

public sealed record UpsertClientResultDto(ContextClientDto Client, bool Created);

public sealed record BulkPushSecretsRequestDto(Dictionary<string, Dictionary<string, string>> Secrets);

public sealed record BulkPushItemDto(string Path, string Key, int Version, string? Status = null);

public sealed record BulkPushSecretsResponseDto(int UpdatedCount, int UnchangedCount, IReadOnlyList<BulkPushItemDto> Items);

public sealed record OAuthTokenResult(string AccessToken, string TokenType, int ExpiresInSeconds);
