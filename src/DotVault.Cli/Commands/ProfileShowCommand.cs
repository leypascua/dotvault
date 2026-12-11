using DotVault.Cli.Common;
using DotVault.Cli.Configuration;
using DotVault.Cli.Core;

namespace DotVault.Cli.Commands;

public sealed class ProfileShowCommand(ConnectionConfigResolver resolver) : IConsoleCommand
{
    public void Configure(IConsoleCommandBuilder command) => command
        .SetName("profile", "show", "Show details for the active or specified DotVault server profile")
        .AddArgument("name", $"Optional profile name (defaults to {ConnectionConfigResolver.ProfileEnvVar} or active default)",
            (value, opts) => opts.Name = value, isRequired: false)
        .AddFlag("--json", "Output machine-readable JSON to stdout",
            (value, opts) => opts.Json = value);

    public Task<int> ExecuteAsync(IConsoleInput input, IConsoleOutput output, CancellationToken cancellationToken = default)
    {
        var options = input.OptionsAs<ProfileShowOptions>();
        var selected = resolver.ResolveSelectedProfile(options.Name);
        if (selected.IsFailure)
            return Task.FromResult(ConnectionOptionExtensions.Fail(output, selected.Error));

        if (selected.Value.Entry is null || selected.Value.Name is null)
            return Task.FromResult(ConnectionOptionExtensions.Fail(output,
                CliError.Configuration("NoActiveProfile", "No active server profile is selected. Run 'dotvault profile list' or 'dotvault profile set'.")));

        RenderProfile(output, selected.Value.Name, selected.Value.Source, selected.Value.Entry, options.Json);
        return Task.FromResult(0);
    }

    private static void RenderProfile(
        IConsoleOutput output,
        string name,
        string source,
        CliProfileEntry entry,
        bool asJson)
    {
        var secretStatus = ProfileListCommand.DescribeSecretStatus(entry.ProtectedClientSecret);
        var bearerStatus = ProfileListCommand.DescribeSecretStatus(entry.ProtectedBearerToken);
        if (asJson)
        {
            OutputFormatter.WriteJson(output, new
            {
                name,
                selectionSource = source,
                endpointUrl = entry.EndpointUrl,
                authHeader = entry.AuthHeader ?? "Authorization",
                bearerTokenStatus = bearerStatus,
                tokenUrl = entry.TokenUrl,
                clientId = entry.ClientId,
                secretStatus,
                scopes = entry.Scopes,
                description = entry.Description,
                updatedAtUtc = entry.UpdatedAtUtc
            });
            return;
        }

        output.WriteLine("Profile:      {0} (selected via {1})", name, source);
        output.WriteLine("Endpoint:     {0}", entry.EndpointUrl);
        output.WriteLine("Auth Header:  {0}", entry.AuthHeader ?? "Authorization");
        output.WriteLine("Bearer Token: {0}", bearerStatus);
        output.WriteLine("Token URL:    {0}", entry.TokenUrl ?? "(unset)");
        output.WriteLine("Client ID:    {0}", entry.ClientId ?? "(unset)");
        output.WriteLine("Secret:       {0}", secretStatus);
        output.WriteLine("Scopes:       {0}", entry.Scopes ?? "(none)");
        output.WriteLine("Description:  {0}", entry.Description ?? "(none)");
        output.WriteLine("Updated:      {0}", OutputFormatter.FormatTimestamp(entry.UpdatedAtUtc));
    }

    private sealed class ProfileShowOptions
    {
        public string? Name { get; set; }
        public bool Json { get; set; }
    }
}
