#if NETFRAMEWORK
using System.Collections.Concurrent;
using DotVault.Client.Internal;

namespace DotVault.Client.Legacy;

internal static class SharedClientRegistry
{
    private static readonly ConcurrentDictionary<string, DotVaultClient> Clients = new(StringComparer.Ordinal);

    public static DotVaultClient GetOrCreate(
        string context,
        string? explicitEnvironment,
        string? endpointUrlOverride,
        Func<string, string?>? environmentReader = null)
    {
        var reader = environmentReader ?? Environment.GetEnvironmentVariable;
        var resolved = EnvironmentConfigResolver.Resolve(context, explicitEnvironment, reader);
        var effectiveEndpoint = string.IsNullOrWhiteSpace(endpointUrlOverride)
            ? resolved.EndpointUrl
            : endpointUrlOverride!.Trim();

        var poolKey = BuildPoolKey(effectiveEndpoint, resolved);
        return Clients.GetOrAdd(poolKey, _ => CreateClient(context, explicitEnvironment, endpointUrlOverride, reader));
    }

    internal static void ClearForTesting()
    {
        foreach (var kv in Clients)
            kv.Value.Dispose();
        Clients.Clear();
    }

    private static string BuildPoolKey(string? endpointUrl, ResolvedEnvironmentConfig resolved) =>
        $"{resolved.EffectiveEnvironment}|{resolved.RemoteEnvironment}|{resolved.LocalSecretsFilePath ?? string.Empty}|{endpointUrl ?? string.Empty}|{resolved.TokenUrl ?? string.Empty}|{resolved.ClientId ?? string.Empty}|{resolved.Scope ?? string.Empty}";

    private static DotVaultClient CreateClient(
        string context,
        string? explicitEnvironment,
        string? endpointUrlOverride,
        Func<string, string?> reader)
    {
        var builder = new DotVaultClientSettingsBuilder()
            .FromEnvironment(context, explicitEnvironment)
            .WithEnvironmentReader(reader);

        if (!string.IsNullOrWhiteSpace(endpointUrlOverride))
            builder.WithHostUri(endpointUrlOverride!);

        return new DotVaultClient(builder.Build());
    }
}
#endif
