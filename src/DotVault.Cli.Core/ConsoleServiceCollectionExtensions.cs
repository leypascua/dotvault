using System.Reflection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace DotVault.Cli.Core;

public static class ConsoleServiceCollectionExtensions
{
    public static IServiceCollection AddConsoleCommandsFromAssemblyContaining<TMarker>(
        this IServiceCollection services,
        ConsoleApplicationOptions? options = null) =>
        services.AddConsoleCommandsFromAssembly(typeof(TMarker).Assembly, options);

    public static IServiceCollection AddConsoleCommandsFromAssembly(
        this IServiceCollection services,
        Assembly assembly,
        ConsoleApplicationOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(assembly);

        var commandTypes = DiscoverCommandTypes(assembly);
        foreach (var commandType in commandTypes)
            RegisterCommandType(services, commandType);

        services.TryAddSingleton(options ?? new ConsoleApplicationOptions());
        services.TryAddSingleton<IConsoleOutput>(_ => new ConsoleOutput());
        services.TryAddSingleton<IConsoleApplication, ConsoleApplication>();
        return services;
    }

    public static IServiceCollection AddConsoleCommand<TCommand>(
        this IServiceCollection services,
        ConsoleApplicationOptions? options = null)
        where TCommand : class, IConsoleCommand
    {
        ArgumentNullException.ThrowIfNull(services);
        RegisterCommandType(services, typeof(TCommand));
        services.TryAddSingleton(options ?? new ConsoleApplicationOptions());
        services.TryAddSingleton<IConsoleOutput>(_ => new ConsoleOutput());
        services.TryAddSingleton<IConsoleApplication, ConsoleApplication>();
        return services;
    }

    public static Task<int> RunConsoleApplicationAsync(
        this IServiceProvider services,
        string[] args,
        CancellationToken cancellationToken = default) =>
        services.GetRequiredService<IConsoleApplication>().RunAsync(args, cancellationToken);

    private static Type[] DiscoverCommandTypes(Assembly assembly) =>
        assembly.GetTypes()
            .Where(type => type is { IsClass: true, IsAbstract: false }
                && typeof(IConsoleCommand).IsAssignableFrom(type))
            .OrderBy(type => type.FullName, StringComparer.Ordinal)
            .ToArray();

    private static void RegisterCommandType(IServiceCollection services, Type commandType)
    {
        if (!services.Any(d => d.ServiceType == commandType))
            services.AddTransient(commandType);

        var alreadyRegistered = services.Any(d =>
            d.ImplementationInstance is ConsoleCommandRegistration reg && reg.CommandType == commandType);
        if (!alreadyRegistered)
            services.AddSingleton(new ConsoleCommandRegistration(commandType));
    }
}

internal sealed record ConsoleCommandRegistration(Type CommandType);
