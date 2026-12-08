using DotVault.Server.Features.Clients;

namespace DotVault.Server.Features.Contexts;

public sealed record CreateContextRequest(string Name, string? Description);

public sealed record ContextSummaryDto(
    Guid Id,
    string Name,
    string? Description,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset UpdatedAtUtc);

public sealed record ContextListResponse(IReadOnlyList<ContextSummaryDto> Items);

public sealed record ContextDetailDto(
    Guid Id,
    string Name,
    string? Description,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset UpdatedAtUtc,
    IReadOnlyList<ContextClientDto> Clients);
