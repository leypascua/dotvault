namespace DotVault.Cli.Core;

public static class ConsoleCommandDispatcher
{
    private static readonly HashSet<string> MetaFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        "--help", "-h", "-?", "--version"
    };

    public static bool IsCliInvocation(string[] args, IReadOnlySet<string> knownTopLevelCommands)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(knownTopLevelCommands);

        if (args.Length == 0 || string.IsNullOrWhiteSpace(args[0]))
            return false;

        var first = args[0].Trim();
        return MetaFlags.Contains(first) || knownTopLevelCommands.Contains(first);
    }
}
