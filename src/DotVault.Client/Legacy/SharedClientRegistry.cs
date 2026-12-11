#if NETFRAMEWORK
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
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

        var poolKey = BuildPoolKey(context, effectiveEndpoint, resolved);
        return Clients.GetOrAdd(poolKey, _ => CreateClient(context, explicitEnvironment, endpointUrlOverride, reader));
    }

    internal static void ClearForTesting()
    {
        foreach (var kv in Clients)
            kv.Value.Dispose();
        Clients.Clear();
    }

    private static string BuildPoolKey(string context, string? endpointUrl, ResolvedEnvironmentConfig resolved) =>
        string.Join("|",
            context.Trim().ToUpperInvariant(),
            resolved.EffectiveEnvironment,
            resolved.RemoteEnvironment,
            resolved.LocalSecretsFilePath ?? string.Empty,
            endpointUrl ?? string.Empty,
            resolved.TokenUrl ?? string.Empty,
            resolved.ClientId ?? string.Empty,
            resolved.Scope ?? string.Empty,
            resolved.AuthHeaderName ?? string.Empty,
            resolved.AuthBearerTokenConfPath ?? string.Empty,
            ComputeTokenFingerprint(resolved.AuthBearerToken));

    private static string ComputeTokenFingerprint(string? bearerToken)
    {
        if (string.IsNullOrWhiteSpace(bearerToken))
            return string.Empty;

        var bytes = Encoding.UTF8.GetBytes(bearerToken);
        try
        {
            using var sha = SHA256.Create();
            return Convert.ToBase64String(sha.ComputeHash(bytes));
        }
        finally
        {
            WirePayloadCipher.ZeroMemory(bytes);
        }
    }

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
