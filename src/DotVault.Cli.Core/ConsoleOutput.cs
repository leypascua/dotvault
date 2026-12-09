namespace DotVault.Cli.Core;

public sealed class ConsoleOutput(TextWriter? stdOut = null, TextWriter? stdErr = null) : IConsoleOutput
{
    private readonly TextWriter _stdOut = stdOut ?? Console.Out;
    private readonly TextWriter _stdErr = stdErr ?? Console.Error;

    public void Debug(string format, params object[] args) => Write(_stdOut, format, args);

    public void WriteLine(string format, params object[] args) => Write(_stdOut, format, args);

    public void Info(string format, params object[] args) => Write(_stdOut, $"[INFO] {format}", args);

    public void Success(string format, params object[] args) => Write(_stdOut, $"[OK] {format}", args);

    public void Warn(string format, params object[] args) => Write(_stdErr, $"[WARN] {format}", args);

    public void Error(string format, params object[] args) => Write(_stdErr, $"[ERROR] {format}", args);

    public void Fatal(string format, params object[] args) => Write(_stdErr, $"[FATAL] {format}", args);

    public void Fatal(Exception error) => _stdErr.WriteLine($"[FATAL] {error}");

    private static void Write(TextWriter writer, string format, object[] args)
    {
        if (args.Length == 0)
            writer.WriteLine(format);
        else
            writer.WriteLine(format, args);
    }
}
