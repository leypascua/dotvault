using System.Text;
using DotVault.Cli.Common;
using DotVault.Cli.Configuration;
using DotVault.Cli.Core;

namespace DotVault.Cli.Commands;

public interface IConsolePrompt
{
    bool IsInteractive { get; }

    string? ReadLineFromStdIn();

    string? ReadSecret(string prompt);

    bool Confirm(string prompt);
}

public sealed class ConsolePrompt : IConsolePrompt
{
    public bool IsInteractive => !Console.IsInputRedirected;

    public string? ReadLineFromStdIn() => Console.In.ReadLine()?.Trim();

    public string? ReadSecret(string prompt)
    {
        if (!IsInteractive)
            return null;

        Console.Error.Write(prompt);
        var buffer = new StringBuilder();
        while (ReadSecretKey(buffer)) { }
        Console.Error.WriteLine();
        return buffer.ToString();
    }

    public bool Confirm(string prompt)
    {
        if (!IsInteractive)
            return false;

        Console.Error.Write(prompt);
        var answer = Console.ReadLine()?.Trim();
        return string.Equals(answer, "y", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(answer, "yes", StringComparison.OrdinalIgnoreCase);
    }

    private static bool ReadSecretKey(StringBuilder buffer)
    {
        var key = Console.ReadKey(intercept: true);
        if (key.Key == ConsoleKey.Enter)
            return false;

        if (key.Key == ConsoleKey.Backspace && buffer.Length > 0)
            buffer.Length--;
        else if (!char.IsControl(key.KeyChar))
            buffer.Append(key.KeyChar);

        return true;
    }
}

public class ConnectionOptionsBase
{
    public string? Profile { get; set; }
    public string? Endpoint { get; set; }
    public string? Token { get; set; }
    public string? AuthHeader { get; set; }
    public bool Json { get; set; }

    public ConnectionOverrides ToOverrides() => new(Profile, Endpoint, Token, AuthHeader);
}

public static class ConnectionOptionExtensions
{
    public static IConsoleCommandBuilder AddConnectionOptions(this IConsoleCommandBuilder builder) => builder
        .AddOption("--profile|-p", $"Target server profile name (overrides {ConnectionConfigResolver.ProfileEnvVar} and saved default)",
            (value, opts) => opts.Profile = value)
        .AddOption("--endpoint|-u", $"Override DotVault server base URL (overrides {ConnectionConfigResolver.EndpointEnvVar}, e.g. https://vault.example.com/DotVault)",
            (value, opts) => opts.Endpoint = value)
        .AddOption("--token", $"Use a bearer access token (overrides {ConnectionConfigResolver.AccessTokenEnvVar})",
            (value, opts) => opts.Token = value)
        .AddOption("--auth-header", $"Custom auth request header name (e.g. X-DOTVAULT-Authorization; overrides {ConnectionConfigResolver.AuthHeaderEnvVar})",
            (value, opts) => opts.AuthHeader = value)
        .AddFlag("--json", "Output machine-readable JSON to stdout",
            (value, opts) => opts.Json = value);

    public static int Fail(IConsoleOutput output, CliError error)
    {
        output.Error("[{0}] {1}", error.Code, error.Message);
        return 1;
    }
}
