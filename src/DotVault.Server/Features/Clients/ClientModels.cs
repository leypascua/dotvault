namespace DotVault.Server.Features.Clients;

public sealed record UpsertClientRequest(string ClientId, string AllowedIpRanges);

public sealed record ContextClientDto(
    Guid Id,
    string ClientId,
    string AllowedIpRanges,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset UpdatedAtUtc);

public sealed record ContextClientListResponse(IReadOnlyList<ContextClientDto> Items);

public sealed record UpsertClientOutcome(ContextClientDto Client, bool Created);
