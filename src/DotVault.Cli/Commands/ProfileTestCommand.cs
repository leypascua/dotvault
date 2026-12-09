using DotVault.Cli.Common;
using DotVault.Cli.Configuration;
using DotVault.Cli.Core;
using DotVault.Cli.Http;

namespace DotVault.Cli.Commands;

public sealed class ProfileTestCommand(
    ConnectionConfigResolver resolver,
    OAuthTokenClient tokenClient,
    DotVaultApiClient apiClient) : IConsoleCommand
{
    public void Configure(IConsoleCommandBuilder command) => command
        .SetName("profile", "test", "Verify health, OAuth authentication, and admin authorization against a server instance")
        .AddArgument("name", "Optional profile name to test (defaults to active profile)",
            (value, opts) => opts.Name = value, isRequired: false)
        .AddOption("--endpoint|-u", "Override DotVault server base URL",
            (value, opts) => opts.Endpoint = value)
        .AddOption("--token", "Use a pre-acquired OAuth Bearer access token",
            (value, opts) => opts.Token = value)
        .AddFlag("--json", "Output machine-readable JSON to stdout",
            (value, opts) => opts.Json = value);

    public async Task<int> ExecuteAsync(IConsoleInput input, IConsoleOutput output, CancellationToken cancellationToken = default)
    {
        var options = input.OptionsAs<ProfileTestOptions>();
        var resolved = resolver.Resolve(new ConnectionOverrides(options.Name, options.Endpoint, options.Token));
        if (resolved.IsFailure)
            return ConnectionOptionExtensions.Fail(output, resolved.Error);

        var config = resolved.Value;
        return await RunChecksAsync(config, options.Json, output, cancellationToken);
    }

    private async Task<int> RunChecksAsync(
        ResolvedConnectionConfig config,
        bool asJson,
        IConsoleOutput output,
        CancellationToken ct)
    {
        var health = await apiClient.CheckHealthAsync(config.EndpointUrl, ct);
        if (health.IsFailure)
            return ConnectionOptionExtensions.Fail(output, health.Error);

        var token = await tokenClient.AcquireAccessTokenAsync(config, ct);
        if (token.IsFailure)
            return ConnectionOptionExtensions.Fail(output, token.Error);

        var contexts = await apiClient.ListContextsAsync(config with { AccessToken = token.Value.AccessToken }, ct);
        if (contexts.IsFailure)
            return ConnectionOptionExtensions.Fail(output, contexts.Error);

        WriteDiagnostics(output, config, health.Value, token.Value, contexts.Value.Items.Count, asJson);
        return 0;
    }

    private static void WriteDiagnostics(
        IConsoleOutput output,
        ResolvedConnectionConfig config,
        HealthResponseDto health,
        OAuthTokenResult token,
        int contextCount,
        bool asJson)
    {
        if (asJson)
        {
            OutputFormatter.WriteJson(output, new
            {
                profile = config.ProfileName,
                endpointUrl = config.EndpointUrl,
                health = health.Status,
                authMode = string.IsNullOrEmpty(config.AccessToken) ? "client_credentials" : "bearer_token",
                tokenExpiresInSeconds = token.ExpiresInSeconds,
                adminAuthorized = true,
                contextCount
            });
            return;
        }

        output.Info("Target: {0}", config.DescribeTarget());
        output.Success("Server health: {0}", health.Status);
        output.Success(string.IsNullOrEmpty(config.AccessToken)
            ? $"OAuth token acquired (expires in {token.ExpiresInSeconds}s)."
            : "Using supplied Bearer access token.");
        output.Success("Admin API authorized ({0} context(s) visible).", contextCount);
    }

    private sealed class ProfileTestOptions
    {
        public string? Name { get; set; }
        public string? Endpoint { get; set; }
        public string? Token { get; set; }
        public bool Json { get; set; }
    }
}
