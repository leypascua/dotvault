using System.CommandLine;
using Microsoft.Extensions.DependencyInjection;

namespace DotVault.Cli.Core;

public interface IConsoleApplication
{
    Task<int> RunAsync(string[] args, CancellationToken cancellationToken = default);
}

internal sealed class ConsoleApplication(
    IServiceProvider services,
    IEnumerable<ConsoleCommandRegistration> registrations,
    IConsoleOutput output,
    ConsoleApplicationOptions options) : IConsoleApplication
{
    public Task<int> RunAsync(string[] args, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(args);
        return BuildRootCommand().Parse(args).InvokeAsync(cancellationToken: cancellationToken);
    }

    private RootCommand BuildRootCommand()
    {
        var root = new RootCommand(options.RootDescription);
        var parents = new Dictionary<string, Command>(StringComparer.Ordinal);
        var topLevel = new HashSet<string>(StringComparer.Ordinal);

        foreach (var configured in ConfigureCommands())
            AttachConfiguredCommand(root, parents, topLevel, configured);

        return root;
    }

    private void AttachConfiguredCommand(
        RootCommand root,
        Dictionary<string, Command> parents,
        HashSet<string> topLevel,
        ConfiguredCommand configured)
    {
        var command = configured.Builder.Command;
        AttachAction(command, configured.CommandType, configured.Builder);

        var parentName = configured.Builder.ParentCommandName;
        if (parentName is null)
            AddTopLevelCommand(root, parents, topLevel, command);
        else
            AddGroupedCommand(root, parents, topLevel, parentName, command);
    }

    private static void AddTopLevelCommand(
        RootCommand root,
        Dictionary<string, Command> parents,
        HashSet<string> topLevel,
        Command command)
    {
        if (!topLevel.Add(command.Name) || parents.ContainsKey(command.Name))
            throw DuplicateCommand(command.Name);

        root.Subcommands.Add(command);
    }

    private void AddGroupedCommand(
        RootCommand root,
        Dictionary<string, Command> parents,
        HashSet<string> topLevel,
        string parentName,
        Command command)
    {
        if (topLevel.Contains(parentName))
            throw DuplicateCommand(parentName);

        var parent = GetOrCreateParent(root, parents, parentName);
        if (parent.Subcommands.Any(child => child.Name == command.Name))
            throw DuplicateCommand($"{parentName} {command.Name}");

        parent.Subcommands.Add(command);
    }

    private Command GetOrCreateParent(RootCommand root, Dictionary<string, Command> parents, string parentName)
    {
        if (parents.TryGetValue(parentName, out var existing))
            return existing;

        options.CommandGroupDescriptions.TryGetValue(parentName, out var description);
        var created = new Command(parentName, description);
        parents.Add(parentName, created);
        root.Subcommands.Add(created);
        return created;
    }

    private IReadOnlyList<ConfiguredCommand> ConfigureCommands()
    {
        using var scope = services.CreateScope();
        var configured = new List<ConfiguredCommand>();

        foreach (var registration in registrations)
        {
            var command = (IConsoleCommand)scope.ServiceProvider.GetRequiredService(registration.CommandType);
            var builder = new ConsoleCommandBuilder();
            command.Configure(builder);
            _ = builder.Command;
            configured.Add(new ConfiguredCommand(registration.CommandType, builder));
        }

        return configured;
    }

    private void AttachAction(Command command, Type commandType, ConsoleCommandBuilder builder)
    {
        command.SetAction(async (parseResult, cancellationToken) =>
        {
            await using var scope = services.CreateAsyncScope();
            var consoleCommand = (IConsoleCommand)scope.ServiceProvider.GetRequiredService(commandType);
            var input = new ConsoleInput();
            builder.Bind(parseResult, input.Options);
            return await consoleCommand.ExecuteAsync(input, output, cancellationToken);
        });
    }

    private static InvalidOperationException DuplicateCommand(string name) =>
        new($"Console command '{name}' has been registered more than once.");

    private sealed record ConfiguredCommand(Type CommandType, ConsoleCommandBuilder Builder);
}
