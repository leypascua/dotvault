namespace DotVault.Cli.Core;

public interface IConsoleCommandBuilder
{
    IConsoleCommandBuilder SetName(string name, string? description = null);

    IConsoleCommandBuilder SetName(string parentCommand, string name, string? description = null);

    IConsoleCommandBuilder AddOption(
        string prototype,
        string description,
        Action<string?, dynamic> action,
        bool isRequired = false);

    IConsoleCommandBuilder AddFlag(
        string prototype,
        string description,
        Action<bool, dynamic> action);

    IConsoleCommandBuilder AddArgument(
        string name,
        string description,
        Action<string?, dynamic> action,
        bool isRequired = false);

    IConsoleCommandBuilder AddArgument(
        string name,
        string description,
        Action<string[], dynamic> action,
        int minimumCount,
        int? maximumCount = null);
}
