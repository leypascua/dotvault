using System.Text.Json;

namespace DotVault.Cli.Core;

public interface IConsoleCommand
{
    void Configure(IConsoleCommandBuilder command);

    Task<int> ExecuteAsync(IConsoleInput input, IConsoleOutput output, CancellationToken cancellationToken = default);
}

public interface IConsoleInput
{
    dynamic Options { get; }

    TOptions OptionsAs<TOptions>() where TOptions : class, new()
    {
        var json = JsonSerializer.Serialize((object)Options);
        return JsonSerializer.Deserialize<TOptions>(json) ?? new TOptions();
    }
}

public interface IConsoleOutput
{
    void Debug(string format, params object[] args);
    void WriteLine(string format, params object[] args);
    void Info(string format, params object[] args);
    void Success(string format, params object[] args);
    void Warn(string format, params object[] args);
    void Error(string format, params object[] args);
    void Fatal(string format, params object[] args);
    void Fatal(Exception error);
}
