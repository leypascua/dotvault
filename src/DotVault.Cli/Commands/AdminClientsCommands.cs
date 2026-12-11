using DotVault.Cli.Common;
using DotVault.Cli.Configuration;
using DotVault.Cli.Core;
using DotVault.Cli.Http;

namespace DotVault.Cli.Commands;

public sealed class AdminClientsAddCommand(ConnectionConfigResolver resolver, DotVaultApiClient apiClient) : IConsoleCommand
{
    public void Configure(IConsoleCommandBuilder command) => command
        .SetName("admin-clients", "add", "Register a global AdminClient (saves bearer token to a restricted file in Bearer mode)")
        .AddOption("--client", "AdminClient ID", (v, o) => o.ClientId = v, isRequired: true)
        .AddOption("--ip", "Comma-separated allowed IPv4/IPv6 addresses or CIDR ranges", (v, o) => o.AllowedIpRanges = v, isRequired: true)
        .AddOption("--description|-d", "Optional description", (v, o) => o.Description = v)
        .AddOption("--ttl-days", "Bearer token lifetime in days (Bearer mode only)", (v, o) => o.TtlDays = v)
        .AddOption("--output|-o", "Output file path for minted admin bearer token", (v, o) => o.Output = v)
        .AddFlag("--force", "Overwrite --output if it already exists", (v, o) => o.Force = v)
        .AddFlag("--print-token", "Print minted bearer token to stdout instead of writing a file", (v, o) => o.PrintToken = v)
        .AddConnectionOptions();

    public async Task<int> ExecuteAsync(IConsoleInput input, IConsoleOutput output, CancellationToken cancellationToken = default)
    {
        var options = input.OptionsAs<AddOptions>();
        var validated = Validate(options);
        if (validated.IsFailure) return ConnectionOptionExtensions.Fail(output, validated.Error);

        var config = resolver.Resolve(options.ToOverrides());
        if (config.IsFailure) return ConnectionOptionExtensions.Fail(output, config.Error);

        var created = await apiClient.CreateAdminClientAsync(
            config.Value, new CreateAdminClientRequestDto(validated.Value.ClientId, validated.Value.Ips, options.Description, validated.Value.TtlDays), cancellationToken);
        if (created.IsFailure) return ConnectionOptionExtensions.Fail(output, created.Error);

        var rendered = Render(output, config.Value, created.Value, options);
        return rendered.IsSuccess ? 0 : ConnectionOptionExtensions.Fail(output, rendered.Error);
    }

    private static Result<(string ClientId, string Ips, int? TtlDays)> Validate(AddOptions options)
    {
        var clientId = options.ClientId?.Trim();
        if (string.IsNullOrEmpty(clientId)) return CliError.Validation("InvalidClientId", "Option --client is required.");

        var ips = options.AllowedIpRanges?.Trim();
        if (string.IsNullOrEmpty(ips)) return CliError.Validation("InvalidIpRanges", "Option --ip is required.");

        var ttl = TokenOutputWriter.ParseOptionalInt(options.TtlDays, 1, 3650, "--ttl-days");
        if (ttl.IsFailure) return ttl.Error;

        var pathCheck = TokenOutputWriter.ValidateExplicitOutputPath(options.Output, options.Force);
        return pathCheck.IsFailure ? pathCheck.Error : (clientId, ips, ttl.Value);
    }

    private static Result Render(IConsoleOutput output, ResolvedConnectionConfig config, AdminClientDto dto, AddOptions options)
    {
        if (options.Json)
        {
            OutputFormatter.WriteJson(output, dto);
            return Result.Success();
        }

        output.Info("Target: {0}", config.DescribeTarget());
        output.Success("Registered admin client '{0}' (Allowed IPs: {1}).", dto.ClientId, dto.AllowedIpRanges);
        if (string.IsNullOrWhiteSpace(dto.BearerToken))
            return Result.Success();

        if (options.PrintToken && string.IsNullOrWhiteSpace(options.Output))
        {
            output.Warn("One-time admin bearer token (expires {0:O}):", (dto.TokenExpiresAtUtc ?? DateTimeOffset.UtcNow).ToUniversalTime());
            output.WriteLine(dto.BearerToken);
            return Result.Success();
        }

        var saved = TokenOutputWriter.WriteAdminTokenFile(options.Output, options.Force, dto.ClientId, dto.BearerToken);
        if (saved.IsFailure) return saved.Error;

        output.Success("Saved admin bearer token to restricted file '{0}' (expires {1:O}).", saved.Value, (dto.TokenExpiresAtUtc ?? DateTimeOffset.UtcNow).ToUniversalTime());
        return Result.Success();
    }

    private sealed class AddOptions : ConnectionOptionsBase
    {
        public string? ClientId { get; set; }
        public string? AllowedIpRanges { get; set; }
        public string? Description { get; set; }
        public string? TtlDays { get; set; }
        public string? Output { get; set; }
        public bool Force { get; set; }
        public bool PrintToken { get; set; }
    }
}

public sealed class AdminClientsListCommand(ConnectionConfigResolver resolver, DotVaultApiClient apiClient) : IConsoleCommand
{
    public void Configure(IConsoleCommandBuilder command) => command
        .SetName("admin-clients", "list", "List registered global AdminClients")
        .AddConnectionOptions();

    public async Task<int> ExecuteAsync(IConsoleInput input, IConsoleOutput output, CancellationToken cancellationToken = default)
    {
        var options = input.OptionsAs<ConnectionOptionsBase>();
        var config = resolver.Resolve(options.ToOverrides());
        if (config.IsFailure) return ConnectionOptionExtensions.Fail(output, config.Error);

        var listed = await apiClient.ListAdminClientsAsync(config.Value, cancellationToken);
        if (listed.IsFailure) return ConnectionOptionExtensions.Fail(output, listed.Error);

        if (options.Json)
        {
            OutputFormatter.WriteJson(output, listed.Value);
            return 0;
        }

        output.Info("Target: {0}", config.Value.DescribeTarget());
        var rows = listed.Value.Items.Select(c => new[]
        {
            c.ClientId, c.AllowedIpRanges, c.TokenExpiresAtUtc is { } exp ? OutputFormatter.FormatTimestamp(exp) : "-", c.Description ?? "-"
        }).ToList();
        OutputFormatter.WriteTable(output, ["CLIENT ID", "ALLOWED IPS", "TOKEN EXPIRES", "DESCRIPTION"], rows);
        return 0;
    }
}

public sealed class AdminClientsRemoveCommand(ConnectionConfigResolver resolver, DotVaultApiClient apiClient) : IConsoleCommand
{
    public void Configure(IConsoleCommandBuilder command) => command
        .SetName("admin-clients", "remove", "Remove a registered global AdminClient")
        .AddOption("--client", "AdminClient ID to remove", (v, o) => o.ClientId = v, isRequired: true)
        .AddConnectionOptions();

    public async Task<int> ExecuteAsync(IConsoleInput input, IConsoleOutput output, CancellationToken cancellationToken = default)
    {
        var options = input.OptionsAs<RemoveOptions>();
        var clientId = options.ClientId?.Trim();
        if (string.IsNullOrEmpty(clientId))
            return ConnectionOptionExtensions.Fail(output, CliError.Validation("InvalidClientId", "Option --client is required."));

        var config = resolver.Resolve(options.ToOverrides());
        if (config.IsFailure) return ConnectionOptionExtensions.Fail(output, config.Error);

        var deleted = await apiClient.DeleteAdminClientAsync(config.Value, clientId, cancellationToken);
        if (deleted.IsFailure) return ConnectionOptionExtensions.Fail(output, deleted.Error);

        output.Info("Target: {0}", config.Value.DescribeTarget());
        output.Success("Removed admin client '{0}'.", clientId);
        return 0;
    }

    private sealed class RemoveOptions : ConnectionOptionsBase
    {
        public string? ClientId { get; set; }
    }
}

public sealed class AdminClientsRotateTokenCommand(ConnectionConfigResolver resolver, DotVaultApiClient apiClient) : IConsoleCommand
{
    public void Configure(IConsoleCommandBuilder command) => command
        .SetName("admin-clients", "rotate-token", "Rotate an AdminClient bearer token (saves to restricted file by default)")
        .AddOption("--client", "AdminClient ID to rotate", (v, o) => o.ClientId = v, isRequired: true)
        .AddOption("--ttl-days", "New bearer token lifetime in days", (v, o) => o.TtlDays = v)
        .AddOption("--grace-minutes", "Previous token grace window in minutes (0 = immediate revocation)", (v, o) => o.GraceMinutes = v)
        .AddOption("--output|-o", "Output file path for rotated admin bearer token", (v, o) => o.Output = v)
        .AddFlag("--force", "Overwrite --output if it already exists", (v, o) => o.Force = v)
        .AddFlag("--print-token", "Print rotated bearer token to stdout instead of writing a file", (v, o) => o.PrintToken = v)
        .AddConnectionOptions();

    public async Task<int> ExecuteAsync(IConsoleInput input, IConsoleOutput output, CancellationToken cancellationToken = default)
    {
        var options = input.OptionsAs<RotateOptions>();
        var validated = Validate(options);
        if (validated.IsFailure) return ConnectionOptionExtensions.Fail(output, validated.Error);

        var config = resolver.Resolve(options.ToOverrides());
        if (config.IsFailure) return ConnectionOptionExtensions.Fail(output, config.Error);

        var rotated = await apiClient.RotateAdminClientTokenAsync(
            config.Value, validated.Value.ClientId, new RotateClientTokenRequestDto(validated.Value.TtlDays, validated.Value.GraceMinutes), cancellationToken);
        if (rotated.IsFailure) return ConnectionOptionExtensions.Fail(output, rotated.Error);

        if (options.Json)
        {
            OutputFormatter.WriteJson(output, rotated.Value);
            return 0;
        }

        if (options.PrintToken && string.IsNullOrWhiteSpace(options.Output))
        {
            output.Warn("One-time rotated admin bearer token (expires {0:O}):", rotated.Value.TokenExpiresAtUtc.ToUniversalTime());
            output.WriteLine(rotated.Value.BearerToken);
            return 0;
        }

        var saved = TokenOutputWriter.WriteAdminTokenFile(options.Output, options.Force, rotated.Value.ClientId, rotated.Value.BearerToken);
        if (saved.IsFailure) return ConnectionOptionExtensions.Fail(output, saved.Error);

        output.Success("Saved rotated admin bearer token to restricted file '{0}' (expires {1:O}).", saved.Value, rotated.Value.TokenExpiresAtUtc.ToUniversalTime());
        return 0;
    }

    private static Result<(string ClientId, int? TtlDays, int? GraceMinutes)> Validate(RotateOptions options)
    {
        var clientId = options.ClientId?.Trim();
        if (string.IsNullOrEmpty(clientId)) return CliError.Validation("InvalidClientId", "Option --client is required.");

        var ttl = TokenOutputWriter.ParseOptionalInt(options.TtlDays, 1, 3650, "--ttl-days");
        if (ttl.IsFailure) return ttl.Error;

        var grace = TokenOutputWriter.ParseOptionalInt(options.GraceMinutes, 0, 43200, "--grace-minutes");
        if (grace.IsFailure) return grace.Error;

        var pathCheck = TokenOutputWriter.ValidateExplicitOutputPath(options.Output, options.Force);
        return pathCheck.IsFailure ? pathCheck.Error : (clientId, ttl.Value, grace.Value);
    }

    private sealed class RotateOptions : ConnectionOptionsBase
    {
        public string? ClientId { get; set; }
        public string? TtlDays { get; set; }
        public string? GraceMinutes { get; set; }
        public string? Output { get; set; }
        public bool Force { get; set; }
        public bool PrintToken { get; set; }
    }
}
