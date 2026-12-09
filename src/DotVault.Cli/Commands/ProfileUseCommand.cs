using DotVault.Cli.Common;
using DotVault.Cli.Configuration;
using DotVault.Cli.Core;

namespace DotVault.Cli.Commands;

public sealed class ProfileUseCommand(CliProfileStore store) : IConsoleCommand
{
    public void Configure(IConsoleCommandBuilder command) => command
        .SetName("profile", "use", "Switch the active default DotVault server profile")
        .AddArgument("name", "Profile name to activate",
            (value, opts) => opts.Name = value, isRequired: true);

    public Task<int> ExecuteAsync(IConsoleInput input, IConsoleOutput output, CancellationToken cancellationToken = default)
    {
        var options = input.OptionsAs<ProfileUseOptions>();
        var result = SwitchDefault(options.Name, output);
        return Task.FromResult(result.IsSuccess ? 0 : ConnectionOptionExtensions.Fail(output, result.Error));
    }

    private Result SwitchDefault(string? rawName, IConsoleOutput output)
    {
        var name = CliInputNormalizer.NormalizeProfileName(rawName);
        if (name.IsFailure) return name.Error;

        var loaded = store.Load();
        if (loaded.IsFailure) return loaded.Error;

        if (!loaded.Value.Profiles.TryGetValue(name.Value, out var entry))
            return CliError.NotFound("ProfileNotFound", $"Profile '{name.Value}' does not exist.");

        loaded.Value.DefaultProfile = name.Value;
        var saved = store.Save(loaded.Value);
        if (saved.IsFailure) return saved.Error;

        output.Success("Active DotVault profile switched to '{0}' ({1}).", name.Value, entry.EndpointUrl);
        return Result.Success();
    }

    private sealed class ProfileUseOptions
    {
        public string? Name { get; set; }
    }
}
