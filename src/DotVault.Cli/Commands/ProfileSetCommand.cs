using DotVault.Cli.Common;
using DotVault.Cli.Configuration;
using DotVault.Cli.Core;

namespace DotVault.Cli.Commands;

public sealed class ProfileSetCommand(CliProfileStore store, IConsolePrompt prompt, TimeProvider clock) : IConsoleCommand
{
    public void Configure(IConsoleCommandBuilder command) => command
        .SetName("profile", "set", "Create or update a named DotVault server profile")
        .AddArgument("name", "Profile name (e.g. dev, staging, prod)",
            (value, opts) => opts.Name = value, isRequired: true)
        .AddOption("--endpoint|-u", "DotVault server base URL (supports sub-paths)",
            (value, opts) => opts.Endpoint = value)
        .AddOption("--token-url", "OAuth2 token endpoint URL for client_credentials login",
            (value, opts) => opts.TokenUrl = value)
        .AddOption("--client-id", "OAuth2 client ID (AdminClient or client with AdminRole)",
            (value, opts) => opts.ClientId = value)
        .AddOption("--client-secret", "OAuth2 client secret (prefer --client-secret-stdin or interactive prompt)",
            (value, opts) => opts.ClientSecret = value)
        .AddFlag("--client-secret-stdin", "Read OAuth2 client secret from standard input",
            (value, opts) => opts.ClientSecretStdin = value)
        .AddOption("--scopes", "Optional space-delimited OAuth scopes",
            (value, opts) => opts.Scopes = value)
        .AddOption("--description|-d", "Optional human-readable description for this server instance",
            (value, opts) => opts.Description = value)
        .AddFlag("--default", "Set this profile as the active default server instance",
            (value, opts) => opts.SetDefault = value);

    public Task<int> ExecuteAsync(IConsoleInput input, IConsoleOutput output, CancellationToken cancellationToken = default)
    {
        var options = input.OptionsAs<ProfileSetOptions>();
        var result = ApplyProfileUpdate(options, output);
        return Task.FromResult(result.IsSuccess ? 0 : ConnectionOptionExtensions.Fail(output, result.Error));
    }

    private Result ApplyProfileUpdate(ProfileSetOptions options, IConsoleOutput output)
    {
        var name = CliInputNormalizer.NormalizeProfileName(options.Name);
        if (name.IsFailure) return name.Error;

        var loaded = store.Load();
        if (loaded.IsFailure) return loaded.Error;

        var existed = loaded.Value.Profiles.TryGetValue(name.Value, out var existing);
        var updated = BuildUpdatedEntry(options, existing);
        if (updated.IsFailure) return updated.Error;

        loaded.Value.Profiles[name.Value] = updated.Value;
        var becameDefault = UpdateDefaultProfile(loaded.Value, name.Value, options.SetDefault);
        var saved = store.Save(loaded.Value);
        if (saved.IsFailure) return saved.Error;

        WriteSuccess(output, name.Value, updated.Value, existed, becameDefault);
        return Result.Success();
    }

    private Result<CliProfileEntry> BuildUpdatedEntry(ProfileSetOptions options, CliProfileEntry? existing)
    {
        var endpoint = ResolveEndpoint(options.Endpoint, existing?.EndpointUrl);
        if (endpoint.IsFailure) return endpoint.Error;

        var tokenUrl = ResolveOptionalUrl(options.TokenUrl, existing?.TokenUrl, "OAuth token URL");
        if (tokenUrl.IsFailure) return tokenUrl.Error;

        var clientId = PickOrKeep(options.ClientId, existing?.ClientId);
        var secret = ResolveProtectedSecret(options, existing?.ProtectedClientSecret, tokenUrl.Value, clientId);
        if (secret.IsFailure) return secret.Error;

        return new CliProfileEntry
        {
            EndpointUrl = endpoint.Value,
            TokenUrl = tokenUrl.Value,
            ClientId = clientId,
            ProtectedClientSecret = secret.Value,
            Scopes = PickOrKeep(options.Scopes, existing?.Scopes),
            Description = PickOrKeep(options.Description, existing?.Description),
            UpdatedAtUtc = clock.GetUtcNow().ToUniversalTime()
        };
    }

    private Result<string?> ResolveProtectedSecret(
        ProfileSetOptions options,
        string? existingProtected,
        string? tokenUrl,
        string? clientId)
    {
        if (options.ClientSecretStdin)
        {
            var fromStdIn = prompt.ReadLineFromStdIn();
            return string.IsNullOrEmpty(fromStdIn)
                ? CliError.Validation("EmptySecret", "No client secret was received from standard input.")
                : RestrictedFileStore.ProtectSecret(fromStdIn);
        }

        if (!string.IsNullOrWhiteSpace(options.ClientSecret))
            return RestrictedFileStore.ProtectSecret(options.ClientSecret.Trim());

        if (existingProtected is null && tokenUrl is not null && clientId is not null && prompt.IsInteractive)
        {
            var entered = prompt.ReadSecret($"OAuth client secret (leave empty to supply via {ConnectionConfigResolver.ClientSecretEnvVar}): ");
            if (!string.IsNullOrEmpty(entered))
                return RestrictedFileStore.ProtectSecret(entered);
        }

        return existingProtected;
    }

    private static Result<string> ResolveEndpoint(string? raw, string? existing)
    {
        var candidate = PickOrKeep(raw, existing);
        return candidate is null
            ? CliError.Validation("MissingEndpoint", "Option --endpoint is required when creating a new profile.")
            : CliInputNormalizer.NormalizeHttpUrl(candidate, "Endpoint URL");
    }

    private static Result<string?> ResolveOptionalUrl(string? raw, string? existing, string label)
    {
        var candidate = PickOrKeep(raw, existing);
        if (candidate is null)
            return (string?)null;

        var normalized = CliInputNormalizer.NormalizeHttpUrl(candidate, label);
        return normalized.IsSuccess ? normalized.Value : normalized.Error;
    }

    private static bool UpdateDefaultProfile(CliProfileStoreData data, string name, bool requestedDefault)
    {
        if (!requestedDefault && !string.IsNullOrWhiteSpace(data.DefaultProfile))
            return false;

        data.DefaultProfile = name;
        return true;
    }

    private static void WriteSuccess(
        IConsoleOutput output,
        string name,
        CliProfileEntry entry,
        bool existed,
        bool becameDefault)
    {
        var verb = existed ? "Updated" : "Created";
        var defaultNote = becameDefault ? " (active default)" : string.Empty;
        output.Success("{0} profile '{1}' -> {2}{3}", verb, name, entry.EndpointUrl, defaultNote);
        if (entry.ProtectedClientSecret is not null && !OperatingSystem.IsWindows())
            output.Warn("Client secret stored in 0600-restricted profiles file (Windows DPAPI is unavailable on this OS).");
    }

    private static string? PickOrKeep(string? candidate, string? fallback) =>
        !string.IsNullOrWhiteSpace(candidate) ? candidate.Trim() : fallback;

    private sealed class ProfileSetOptions
    {
        public string? Name { get; set; }
        public string? Endpoint { get; set; }
        public string? TokenUrl { get; set; }
        public string? ClientId { get; set; }
        public string? ClientSecret { get; set; }
        public bool ClientSecretStdin { get; set; }
        public string? Scopes { get; set; }
        public string? Description { get; set; }
        public bool SetDefault { get; set; }
    }
}
