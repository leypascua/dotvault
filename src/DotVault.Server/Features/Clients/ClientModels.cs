namespace DotVault.Server.Features.Clients;

public sealed record UpsertClientRequest(
    string ClientId,
    string AllowedIpRanges,
    int? TokenLifetimeDays = null);

public sealed record RotateClientTokenRequest(
    int? TokenLifetimeDays = null,
    int? GraceMinutes = null);

public sealed record RotatedBearerTokenResponse(
    string ClientId,
    string BearerToken,
    DateTimeOffset TokenExpiresAtUtc,
    DateTimeOffset? PreviousTokenExpiresAtUtc);

public sealed record ContextClientDto(
    Guid Id,
    string ClientId,
    string AllowedIpRanges,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset UpdatedAtUtc,
    DateTimeOffset? TokenExpiresAtUtc = null,
    string? BearerToken = null);

public sealed record ContextClientListResponse(IReadOnlyList<ContextClientDto> Items);

public sealed record UpsertClientOutcome(ContextClientDto Client, bool Created);
