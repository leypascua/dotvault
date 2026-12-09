using System.Dynamic;

namespace DotVault.Cli.Core;

internal sealed class ConsoleInput : IConsoleInput
{
    public dynamic Options { get; } = new ExpandoObject();
}
