using System.CommandLine;

namespace DotVault.Cli.Core;

public sealed class ConsoleCommandBuilder : IConsoleCommandBuilder
{
    private readonly List<Action<ParseResult, dynamic>> _bindings = [];
    private Command? _command;

    internal string? ParentCommandName { get; private set; }

    internal Command Command => _command ?? throw new InvalidOperationException(
        $"{nameof(SetName)} must be called before the command is built.");

    public IConsoleCommandBuilder SetName(string name, string? description = null) =>
        SetNameCore(null, name, description);

    public IConsoleCommandBuilder SetName(string parentCommand, string name, string? description = null)
    {
        ValidateName(parentCommand, nameof(parentCommand));
        return SetNameCore(parentCommand, name, description);
    }

    public IConsoleCommandBuilder AddOption(
        string prototype,
        string description,
        Action<string?, dynamic> action,
        bool isRequired = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(prototype);
        ArgumentNullException.ThrowIfNull(action);

        var aliases = ParseAliases(prototype);
        var option = new Option<string?>(aliases[0]) { Description = description, Required = isRequired };
        AddExtraAliases(option, aliases);
        Command.Options.Add(option);
        _bindings.Add((result, options) => action(result.GetValue(option), options));
        return this;
    }

    public IConsoleCommandBuilder AddFlag(
        string prototype,
        string description,
        Action<bool, dynamic> action)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(prototype);
        ArgumentNullException.ThrowIfNull(action);

        var aliases = ParseAliases(prototype);
        var option = new Option<bool>(aliases[0]) { Description = description };
        AddExtraAliases(option, aliases);
        Command.Options.Add(option);
        _bindings.Add((result, options) => action(result.GetValue(option), options));
        return this;
    }

    public IConsoleCommandBuilder AddArgument(
        string name,
        string description,
        Action<string?, dynamic> action,
        bool isRequired = false)
    {
        ValidateName(name, nameof(name));
        ArgumentNullException.ThrowIfNull(action);

        var argument = new Argument<string?>(name)
        {
            Description = description,
            Arity = isRequired ? ArgumentArity.ExactlyOne : ArgumentArity.ZeroOrOne
        };
        Command.Arguments.Add(argument);
        _bindings.Add((result, options) => action(result.GetValue(argument), options));
        return this;
    }

    public IConsoleCommandBuilder AddArgument(
        string name,
        string description,
        Action<string[], dynamic> action,
        int minimumCount,
        int? maximumCount = null)
    {
        ValidateName(name, nameof(name));
        ArgumentNullException.ThrowIfNull(action);
        var arity = CreateMultiArity(minimumCount, maximumCount);
        var argument = new Argument<string[]>(name) { Description = description, Arity = arity };
        Command.Arguments.Add(argument);
        _bindings.Add((result, options) => action(result.GetValue(argument) ?? [], options));
        return this;
    }

    internal void Bind(ParseResult result, dynamic options)
    {
        foreach (var binding in _bindings)
            binding(result, options);
    }

    private IConsoleCommandBuilder SetNameCore(string? parentCommand, string name, string? description)
    {
        if (_command is not null)
            throw new InvalidOperationException($"{nameof(SetName)} can only be called once.");

        ValidateName(name, nameof(name));
        ParentCommandName = parentCommand;
        _command = new Command(name, description);
        return this;
    }

    private static ArgumentArity CreateMultiArity(int minimumCount, int? maximumCount)
    {
        if (minimumCount < 0)
            throw new ArgumentOutOfRangeException(nameof(minimumCount));

        var maximum = maximumCount ?? int.MaxValue;
        if (maximum < minimumCount)
            throw new ArgumentOutOfRangeException(nameof(maximumCount), "Maximum count cannot be less than minimum count.");

        return new ArgumentArity(minimumCount, maximum);
    }

    private static void AddExtraAliases<T>(Option<T> option, string[] aliases)
    {
        for (var i = 1; i < aliases.Length; i++)
            option.Aliases.Add(aliases[i]);
    }

    private static string[] ParseAliases(string prototype)
    {
        var aliases = prototype
            .Split('|', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(NormalizeOptionAlias)
            .ToArray();

        if (aliases.Length == 0 || aliases.Distinct(StringComparer.Ordinal).Count() != aliases.Length)
            throw new ArgumentException("An option prototype must contain unique aliases.", nameof(prototype));

        return aliases;
    }

    private static string NormalizeOptionAlias(string alias)
    {
        if (alias.StartsWith("--", StringComparison.Ordinal))
            return alias.Length > 2 ? alias : throw new ArgumentException("An option alias cannot be empty.", nameof(alias));

        if (alias.StartsWith("-", StringComparison.Ordinal))
            return alias.Length == 2 ? alias : throw new ArgumentException($"Short option alias '{alias}' must contain one character.", nameof(alias));

        if (alias.Length == 1)
            return $"-{alias}";

        throw new ArgumentException($"Option alias '{alias}' must start with '--' or be one character.", nameof(alias));
    }

    private static void ValidateName(string name, string parameterName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name, parameterName);
        if (name.Any(char.IsWhiteSpace) || name.StartsWith("-", StringComparison.Ordinal))
            throw new ArgumentException($"'{name}' is not a valid command or argument name.", parameterName);
    }
}
