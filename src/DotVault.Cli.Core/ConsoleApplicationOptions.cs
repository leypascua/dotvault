namespace DotVault.Cli.Core;

public sealed class ConsoleApplicationOptions
{
    public string RootDescription { get; init; } = "DotVault command-line interface";

    public IReadOnlyDictionary<string, string> CommandGroupDescriptions { get; init; } =
        new Dictionary<string, string>(StringComparer.Ordinal);
}
