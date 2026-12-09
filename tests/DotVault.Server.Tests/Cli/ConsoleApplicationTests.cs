using DotVault.Cli.Core;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace DotVault.Server.Tests.Cli;

public sealed class ConsoleApplicationTests
{
    [Fact]
    public async Task ConsoleApplication_DispatchesTopLevelAndGroupedCommandsWithOptionsAndFlags()
    {
        var stdOut = new StringWriter();
        var stdErr = new StringWriter();
        var services = new ServiceCollection();
        services.AddSingleton<IConsoleOutput>(new ConsoleOutput(stdOut, stdErr));
        var opts = new ConsoleApplicationOptions
        {
            RootDescription = "Test CLI",
            CommandGroupDescriptions = new Dictionary<string, string> { ["db"] = "Database ops" }
        };
        services.AddConsoleCommand<EchoCommand>(opts);
        services.AddConsoleCommand<GroupedFlagCommand>(opts);

        await using var sp = services.BuildServiceProvider();

        var exit1 = await sp.RunConsoleApplicationAsync(["echo", "-m", "hello-world"]);
        Assert.Equal(0, exit1);
        Assert.Contains("hello-world", stdOut.ToString());

        var exit2 = await sp.RunConsoleApplicationAsync(["db", "check", "--verbose"]);
        Assert.Equal(0, exit2);
        Assert.Contains("verbose=True", stdOut.ToString());
    }

    [Fact]
    public async Task ConsoleApplication_DuplicateCommandRegistration_ThrowsInvalidOperationException()
    {
        var services = new ServiceCollection();
        services.AddConsoleCommand<EchoCommand>();
        services.AddConsoleCommand<DuplicateEchoCommand>();
        await using var sp = services.BuildServiceProvider();

        await Assert.ThrowsAsync<InvalidOperationException>(() => sp.RunConsoleApplicationAsync(["echo", "--message", "x"]));
    }

    [Theory]
    [InlineData(new[] { "prepare" }, true)]
    [InlineData(new[] { "install", "--config", "a.env" }, true)]
    [InlineData(new[] { "database", "migrate" }, true)]
    [InlineData(new[] { "--help" }, true)]
    [InlineData(new[] { "-h" }, true)]
    [InlineData(new[] { "--version" }, true)]
    [InlineData(new string[0], false)]
    [InlineData(new[] { "--urls", "http://localhost:5000" }, false)]
    [InlineData(new[] { "--environment", "Production" }, false)]
    public void ConsoleCommandDispatcher_DistinguishesCliCommandsFromWebHostArgs(string[] args, bool expected)
    {
        var commands = new HashSet<string>(StringComparer.Ordinal) { "prepare", "install", "database" };
        Assert.Equal(expected, ConsoleCommandDispatcher.IsCliInvocation(args, commands));
    }

    private sealed class EchoCommand : IConsoleCommand
    {
        public void Configure(IConsoleCommandBuilder command) => command
            .SetName("echo", "Echo a message")
            .AddOption("--message|-m", "Message text", (v, o) => o.Message = v, isRequired: true);

        public Task<int> ExecuteAsync(IConsoleInput input, IConsoleOutput output, CancellationToken cancellationToken = default)
        {
            output.WriteLine("{0}", (string)input.Options.Message);
            return Task.FromResult(0);
        }
    }

    private sealed class DuplicateEchoCommand : IConsoleCommand
    {
        public void Configure(IConsoleCommandBuilder command) => command.SetName("echo", "Duplicate");

        public Task<int> ExecuteAsync(IConsoleInput input, IConsoleOutput output, CancellationToken cancellationToken = default) =>
            Task.FromResult(0);
    }

    private sealed class GroupedFlagCommand : IConsoleCommand
    {
        public void Configure(IConsoleCommandBuilder command) => command
            .SetName("db", "check", "Check DB")
            .AddFlag("--verbose|-v", "Verbose output", (v, o) => o.Verbose = v);

        public Task<int> ExecuteAsync(IConsoleInput input, IConsoleOutput output, CancellationToken cancellationToken = default)
        {
            output.WriteLine("verbose={0}", (bool)input.Options.Verbose);
            return Task.FromResult(0);
        }
    }
}
