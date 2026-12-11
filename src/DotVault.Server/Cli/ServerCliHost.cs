using DotVault.Cli.Core;
using DotVault.Server.Features.Onboarding;

namespace DotVault.Server.Cli;

public static class ServerCliHost
{
    public static readonly IReadOnlySet<string> TopLevelCommands = new HashSet<string>(StringComparer.Ordinal)
    {
        "prepare",
        "install",
        "database",
        "admin-token"
    };

    private static readonly ConsoleApplicationOptions CliOptions = new()
    {
        RootDescription = "DotVault Server administration and environment initialization CLI",
        CommandGroupDescriptions = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["database"] = "Database schema migration commands",
            ["admin-token"] = "Emergency AdminClient bearer token recovery commands"
        }
    };

    public static bool IsCliInvocation(string[] args) =>
        ConsoleCommandDispatcher.IsCliInvocation(args, TopLevelCommands);

    public static ServiceProvider BuildServiceProvider(
        IConsoleOutput? output = null,
        TimeProvider? clock = null,
        Action<IServiceCollection>? configureOverrides = null)
    {
        var services = new ServiceCollection();
        services.AddSingleton(clock ?? TimeProvider.System);
        if (output is not null)
            services.AddSingleton(output);

        services.AddHttpClient(OnboardingOidcValidator.HttpClientName)
            .ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false });
        services.AddScoped<OnboardingOidcValidator>();
        services.AddConsoleCommandsFromAssemblyContaining<Commands.PrepareCommand>(CliOptions);
        configureOverrides?.Invoke(services);
        return services.BuildServiceProvider();
    }

    public static async Task<int> RunAsync(string[] args, CancellationToken cancellationToken = default)
    {
        await using var services = BuildServiceProvider();
        return await services.RunConsoleApplicationAsync(args, cancellationToken);
    }
}
