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
        .AddOption("--bearer-token", "Built-in AdminClient bearer token (prefer --bearer-token-stdin or --bearer-token-file)",
            (value, opts) => opts.BearerToken = value)
        .AddFlag("--bearer-token-stdin", "Read built-in bearer token from standard input",
            (value, opts) => opts.BearerTokenStdin = value)
        .AddOption("--bearer-token-file", "Read built-in bearer token from a restricted file",
            (value, opts) => opts.BearerTokenFile = value)
        .AddOption("--auth-header", "Optional custom auth request header name (e.g. X-DOTVAULT-Authorization)",
            (value, opts) => opts.AuthHeader = value)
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

        var authHeader = ResolveOptionalAuthHeader(options.AuthHeader, existing?.AuthHeader);
        if (authHeader.IsFailure) return authHeader.Error;

        var hasNewBearer = HasBearerInput(options);
        var hasNewOAuth = HasOAuthInput(options);
        if (hasNewBearer && hasNewOAuth)
            return CliError.Validation("ConflictingProfileAuth", "Specify either OAuth options (--token-url/--client-id/--client-secret) or bearer token options (--bearer-token*), not both.");

        var bearerToken = ResolveProtectedBearerToken(options, hasNewOAuth ? null : existing?.ProtectedBearerToken);
        if (bearerToken.IsFailure) return bearerToken.Error;

        var tokenUrl = hasNewBearer ? Result.Success<string?>(null) : ResolveOptionalUrl(options.TokenUrl, existing?.TokenUrl, "OAuth token URL");
        if (tokenUrl.IsFailure) return tokenUrl.Error;

        var clientId = hasNewBearer ? null : PickOrKeep(options.ClientId, existing?.ClientId);
        var secret = hasNewBearer
            ? Result.Success<string?>(null)
            : ResolveProtectedSecret(options, existing?.ProtectedClientSecret, tokenUrl.Value, clientId);
        if (secret.IsFailure) return secret.Error;

        return new CliProfileEntry
        {
            EndpointUrl = endpoint.Value,
            TokenUrl = tokenUrl.Value,
            ClientId = clientId,
            ProtectedClientSecret = secret.Value,
            ProtectedBearerToken = bearerToken.Value,
            AuthHeader = authHeader.Value,
            Scopes = hasNewBearer ? null : PickOrKeep(options.Scopes, existing?.Scopes),
            Description = PickOrKeep(options.Description, existing?.Description),
            UpdatedAtUtc = clock.GetUtcNow().ToUniversalTime()
        };
    }

    private Result<string?> ResolveProtectedBearerToken(ProfileSetOptions options, string? existingProtected)
    {
        if (options.BearerTokenStdin)
        {
            var fromStdIn = prompt.ReadLineFromStdIn();
            return string.IsNullOrEmpty(fromStdIn)
                ? CliError.Validation("EmptyBearerToken", "No bearer token was received from standard input.")
                : RestrictedFileStore.ProtectSecret(fromStdIn);
        }

        if (!string.IsNullOrWhiteSpace(options.BearerTokenFile))
            return ReadProtectedTokenFile(options.BearerTokenFile);

        if (!string.IsNullOrWhiteSpace(options.BearerToken))
            return RestrictedFileStore.ProtectSecret(options.BearerToken.Trim());

        return existingProtected;
    }

    private static Result<string?> ReadProtectedTokenFile(string filePath)
    {
        var fullPath = Path.GetFullPath(filePath.Trim());
        if (!File.Exists(fullPath))
            return CliError.Io("BearerTokenFileNotFound", $"Bearer token file not found: '{fullPath}'.");

        var content = File.ReadAllText(fullPath).Trim();
        return string.IsNullOrEmpty(content)
            ? CliError.Validation("EmptyBearerToken", $"Bearer token file '{fullPath}' is empty.")
            : RestrictedFileStore.ProtectSecret(content);
    }

    private static Result<string?> ResolveOptionalAuthHeader(string? raw, string? existing)
    {
        var candidate = PickOrKeep(raw, existing);
        if (candidate is null)
            return (string?)null;

        var normalized = CliInputNormalizer.NormalizeAuthHeaderName(candidate);
        return normalized.IsSuccess ? (string?)normalized.Value : normalized.Error;
    }

    private static bool HasBearerInput(ProfileSetOptions options) =>
        options.BearerTokenStdin || !string.IsNullOrWhiteSpace(options.BearerToken) || !string.IsNullOrWhiteSpace(options.BearerTokenFile);

    private static bool HasOAuthInput(ProfileSetOptions options) =>
        options.ClientSecretStdin || !string.IsNullOrWhiteSpace(options.TokenUrl) ||
        !string.IsNullOrWhiteSpace(options.ClientId) || !string.IsNullOrWhiteSpace(options.ClientSecret);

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
        if ((entry.ProtectedClientSecret is not null || entry.ProtectedBearerToken is not null) && !OperatingSystem.IsWindows())
            output.Warn("Profile credential stored in 0600-restricted profiles file (Windows DPAPI is unavailable on this OS).");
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
        public string? BearerToken { get; set; }
        public bool BearerTokenStdin { get; set; }
        public string? BearerTokenFile { get; set; }
        public string? AuthHeader { get; set; }
        public string? Scopes { get; set; }
        public string? Description { get; set; }
        public bool SetDefault { get; set; }
    }
}
