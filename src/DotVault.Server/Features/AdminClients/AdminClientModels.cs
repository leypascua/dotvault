namespace DotVault.Server.Features.AdminClients;

public sealed record CreateAdminClientRequest(string ClientId, string AllowedIpRanges, string? Description = null);

public sealed record UpdateAdminClientRequest(string AllowedIpRanges, string? Description = null);

public sealed record AdminClientDto(
    Guid Id,
    string ClientId,
    string AllowedIpRanges,
    string? Description,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset UpdatedAtUtc);

public sealed record AdminClientListResponse(IReadOnlyList<AdminClientDto> Items);
