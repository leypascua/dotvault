using DotVault.Cli.Common;
using DotVault.Cli.Configuration;
using DotVault.Cli.Core;

namespace DotVault.Cli.Commands;

public sealed class ProfileListCommand(CliProfileStore store, ConnectionConfigResolver resolver) : IConsoleCommand
{
    public void Configure(IConsoleCommandBuilder command) => command
        .SetName("profile", "list", "List configured DotVault server profiles")
        .AddFlag("--json", "Output machine-readable JSON to stdout",
            (value, opts) => opts.Json = value);

    public Task<int> ExecuteAsync(IConsoleInput input, IConsoleOutput output, CancellationToken cancellationToken = default)
    {
        var options = input.OptionsAs<ProfileListOptions>();
        var loaded = store.Load();
        if (loaded.IsFailure)
            return Task.FromResult(ConnectionOptionExtensions.Fail(output, loaded.Error));

        var selected = resolver.ResolveSelectedProfile(explicitProfileName: null);
        var activeName = selected.IsSuccess ? selected.Value.Name : loaded.Value.DefaultProfile;
        var activeSource = selected.IsSuccess ? selected.Value.Source : "default";

        RenderProfiles(output, loaded.Value, activeName, activeSource, options.Json);
        return Task.FromResult(0);
    }

    private static void RenderProfiles(
        IConsoleOutput output,
        CliProfileStoreData data,
        string? activeName,
        string activeSource,
        bool asJson)
    {
        var items = BuildViewModels(data, activeName);
        if (asJson)
        {
            OutputFormatter.WriteJson(output, new { activeProfile = activeName, activeSource, profiles = items });
            return;
        }

        if (items.Count == 0)
        {
            output.Info("No server profiles configured. Run 'dotvault profile set <name> --endpoint <url> --default'.");
            return;
        }

        var rows = items.Select(i => new[]
        {
            i.IsActive ? "*" : string.Empty,
            i.Name,
            i.EndpointUrl,
            i.ClientId ?? "-",
            i.SecretStatus,
            i.Description ?? string.Empty
        }).ToList();

        OutputFormatter.WriteTable(output, ["ACTIVE", "NAME", "ENDPOINT", "CLIENT ID", "SECRET", "DESCRIPTION"], rows);
        if (activeSource == ConnectionConfigResolver.ProfileEnvVar && activeName is not null)
            output.Info("Active profile '{0}' is overridden by {1}.", activeName, ConnectionConfigResolver.ProfileEnvVar);
    }

    private static List<ProfileSummaryView> BuildViewModels(CliProfileStoreData data, string? activeName) =>
        data.Profiles
            .OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase)
            .Select(kv => new ProfileSummaryView(
                kv.Key,
                string.Equals(kv.Key, activeName, StringComparison.OrdinalIgnoreCase),
                string.Equals(kv.Key, data.DefaultProfile, StringComparison.OrdinalIgnoreCase),
                kv.Value.EndpointUrl,
                kv.Value.TokenUrl,
                kv.Value.ClientId,
                DescribeSecretStatus(kv.Value.ProtectedBearerToken ?? kv.Value.ProtectedClientSecret),
                kv.Value.Scopes,
                kv.Value.Description,
                kv.Value.UpdatedAtUtc))
            .ToList();

    public static string DescribeSecretStatus(string? protectedSecret)
    {
        if (string.IsNullOrEmpty(protectedSecret))
            return "env-only";

        return RestrictedFileStore.IsDpapiProtected(protectedSecret) ? "stored (DPAPI)" : "stored";
    }

    private sealed class ProfileListOptions
    {
        public bool Json { get; set; }
    }

    private sealed record ProfileSummaryView(
        string Name,
        bool IsActive,
        bool IsDefault,
        string EndpointUrl,
        string? TokenUrl,
        string? ClientId,
        string SecretStatus,
        string? Scopes,
        string? Description,
        DateTimeOffset UpdatedAtUtc);
}
