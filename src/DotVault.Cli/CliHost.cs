using DotVault.Cli.Commands;
using DotVault.Cli.Configuration;
using DotVault.Cli.Core;
using DotVault.Cli.Http;
using Microsoft.Extensions.DependencyInjection;

namespace DotVault.Cli;

public static class CliHost
{
    private static readonly ConsoleApplicationOptions CliOptions = new()
    {
        RootDescription = "DotVault operator CLI for managing multiple server instances, contexts, clients, secrets, and DV_* environment variables",
        CommandGroupDescriptions = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["profile"] = "Manage and switch named DotVault server instances (multi-server profiles)",
            ["context"] = "Create, inspect, list, and delete DotVault contexts",
            ["clients"] = "Manage per-context runtime clients, IP/CIDR allowlists, and bearer token rotation",
            ["admin-clients"] = "Manage global AdminClients, IP/CIDR allowlists, and admin bearer token rotation",
            ["secrets"] = "Push encrypted secrets to DotVault Server",
            ["env"] = "Prepare .env templates, generate master keys, rotate bearer tokens, and export DV_{CTX}_{ENV}_CONF"
        }
    };

    public static ServiceProvider BuildServiceProvider(
        IConsoleOutput? output = null,
        TimeProvider? clock = null,
        HttpClient? httpClient = null,
        Action<IServiceCollection>? configureOverrides = null)
    {
        var services = new ServiceCollection();
        services.AddSingleton(clock ?? TimeProvider.System);
        if (output is not null)
            services.AddSingleton(output);

        services.AddSingleton(httpClient ?? CreateDefaultHttpClient());
        services.AddSingleton<CliProfileStore>(_ => new CliProfileStore());
        services.AddSingleton<ConnectionConfigResolver>();
        services.AddSingleton<OAuthTokenClient>();
        services.AddSingleton<DotVaultApiClient>();
        services.AddSingleton<IConsolePrompt, ConsolePrompt>();
        services.AddSingleton<IEnvironmentVariableWriter, SystemEnvironmentVariableWriter>();
        services.AddConsoleCommandsFromAssemblyContaining<ProfileSetCommand>(CliOptions);
        configureOverrides?.Invoke(services);
        return services.BuildServiceProvider();
    }

    public static async Task<int> RunAsync(string[] args, CancellationToken cancellationToken = default)
    {
        await using var services = BuildServiceProvider();
        return await services.RunConsoleApplicationAsync(args, cancellationToken);
    }

    private static HttpClient CreateDefaultHttpClient() =>
        new(new HttpClientHandler { AllowAutoRedirect = false })
        {
            Timeout = TimeSpan.FromSeconds(30)
        };
}
