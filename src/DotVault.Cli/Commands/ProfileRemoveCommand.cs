using DotVault.Cli.Common;
using DotVault.Cli.Configuration;
using DotVault.Cli.Core;

namespace DotVault.Cli.Commands;

public sealed class ProfileRemoveCommand(CliProfileStore store) : IConsoleCommand
{
    public void Configure(IConsoleCommandBuilder command) => command
        .SetName("profile", "remove", "Delete a saved DotVault server profile")
        .AddArgument("name", "Profile name to remove",
            (value, opts) => opts.Name = value, isRequired: true);

    public Task<int> ExecuteAsync(IConsoleInput input, IConsoleOutput output, CancellationToken cancellationToken = default)
    {
        var options = input.OptionsAs<ProfileRemoveOptions>();
        var result = RemoveProfile(options.Name, output);
        return Task.FromResult(result.IsSuccess ? 0 : ConnectionOptionExtensions.Fail(output, result.Error));
    }

    private Result RemoveProfile(string? rawName, IConsoleOutput output)
    {
        var name = CliInputNormalizer.NormalizeProfileName(rawName);
        if (name.IsFailure) return name.Error;

        var loaded = store.Load();
        if (loaded.IsFailure) return loaded.Error;

        if (!loaded.Value.Profiles.Remove(name.Value))
            return CliError.NotFound("ProfileNotFound", $"Profile '{name.Value}' does not exist.");

        var clearedDefault = string.Equals(loaded.Value.DefaultProfile, name.Value, StringComparison.OrdinalIgnoreCase);
        if (clearedDefault)
            loaded.Value.DefaultProfile = null;

        var saved = store.Save(loaded.Value);
        if (saved.IsFailure) return saved.Error;

        output.Success("Removed profile '{0}'.", name.Value);
        if (clearedDefault)
            output.Warn("Default profile was cleared. Run 'dotvault profile use <name>' to select another server instance.");
        return Result.Success();
    }

    private sealed class ProfileRemoveOptions
    {
        public string? Name { get; set; }
    }
}
