using System.Net;
using DotVault.Client.Auth;
using DotVault.Client.Internal;

namespace DotVault.Client.Secrets;

public sealed class SecretsClient
{
    private readonly DotVaultClientSettings _settings;
    private readonly DotVaultHttpTransport _transport;
    private readonly TokenManager _tokenManager;
    private readonly SecretCache? _cache;

    internal SecretsClient(
        DotVaultClientSettings settings,
        DotVaultHttpTransport transport,
        TokenManager tokenManager,
        SecretCache? cache)
    {
        _settings = settings;
        _transport = transport;
        _tokenManager = tokenManager;
        _cache = cache;
    }

    public async Task<DotVaultSecret> GetAsync(GetSecretOptions options, CancellationToken ct = default)
    {
        if (options is null)
            throw new DotVaultException("GetSecretOptions is required.", "InvalidArgument");

        var target = ValidateGetTarget(options);
        if (!options.BypassCache && _cache is not null &&
            _cache.TryGetSecret(target.Context.Normalized, target.Environment.Normalized, target.Path, target.Key, target.Version, out var cached) &&
            cached is not null)
            return cached;

        var secret = ResolveLocalFilePath(target.Context.Value, options.Environment) is { } localFile
            ? GetFromLocalFile(localFile, target)
            : await GetFromServerAsync(target, ct).ConfigureAwait(false);

        _cache?.SetSecret(target.Context.Normalized, target.Environment.Normalized, target.Path, target.Key, target.Version, secret);
        return secret;
    }

    public async Task<IReadOnlyList<DotVaultSecret>> ListAsync(ListSecretsOptions options, CancellationToken ct = default)
    {
        if (options is null)
            throw new DotVaultException("ListSecretsOptions is required.", "InvalidArgument");

        var target = ValidateListTarget(options);
        if (!options.BypassCache && _cache is not null &&
            _cache.TryGetPath(target.Context.Normalized, target.Environment.Normalized, target.Path, out var cached) &&
            cached is not null)
        {
            ApplyEnvironmentVariablesIfRequested(cached, options.SetSecretsAsEnvironmentVariables);
            return cached;
        }

        var secrets = ResolveLocalFilePath(target.Context.Value, options.Environment) is { } localFile
            ? ListFromLocalFile(localFile, target)
            : await ListFromServerAsync(target, ct).ConfigureAwait(false);

        _cache?.SetPath(target.Context.Normalized, target.Environment.Normalized, target.Path, secrets);
        ApplyEnvironmentVariablesIfRequested(secrets, options.SetSecretsAsEnvironmentVariables);
        return secrets;
    }

    public void InvalidateCache() => _cache?.InvalidateAll();

    private string? ResolveLocalFilePath(string context, string? callEnvironment)
    {
        if (string.IsNullOrWhiteSpace(callEnvironment) &&
            string.Equals(context, _settings.DefaultContext, StringComparison.OrdinalIgnoreCase) &&
            !string.IsNullOrWhiteSpace(_settings.LocalSecretsFilePath))
            return _settings.LocalSecretsFilePath;

        var effectiveEnv = !string.IsNullOrWhiteSpace(callEnvironment)
            ? callEnvironment!.Trim()
            : _settings.EffectiveEnvironment;
        return EnvironmentConfigResolver.ResolveLocalSecretsPath(context, effectiveEnv, _settings.EnvironmentReader);
    }

    private async Task<DotVaultSecret> GetFromServerAsync(ValidatedGetTarget target, CancellationToken ct)
    {
        var baseUrl = RequireHostUri();
        var url = BuildGetUrl(baseUrl, target);
        var aad = WirePayloadCipher.BuildAad(
            WireTransportConstants.DirectionGetResponse, target.Context.Normalized, target.Environment.Normalized);
        var dto = await _transport.GetEncryptedAuthorizedJsonAsync<SecretValueDto>(
            url, aad, _tokenManager, _settings.RequireWireEncryption,
            $"Get secret '{target.Path}:{target.Key}'", ct).ConfigureAwait(false);

        return new DotVaultSecret
        {
            Context = dto.Context,
            Environment = dto.Environment,
            Path = dto.Path,
            Key = dto.Key,
            Value = dto.Value,
            Version = dto.Version,
            UpdatedAtUtc = dto.UpdatedAtUtc
        };
    }

    private async Task<IReadOnlyList<DotVaultSecret>> ListFromServerAsync(ValidatedListTarget target, CancellationToken ct)
    {
        var baseUrl = RequireHostUri();
        var url = BuildListUrl(baseUrl, target);
        var aad = WirePayloadCipher.BuildAad(
            WireTransportConstants.DirectionListResponse, target.Context.Normalized, target.Environment.Normalized);
        var dto = await _transport.GetEncryptedAuthorizedJsonAsync<PathSecretsDto>(
            url, aad, _tokenManager, _settings.RequireWireEncryption,
            $"List secrets at '{target.Path}'", ct).ConfigureAwait(false);

        return dto.Secrets
            .Select(kv => new DotVaultSecret
            {
                Context = dto.Context,
                Environment = dto.Environment,
                Path = dto.Path,
                Key = kv.Key,
                Value = kv.Value.Value,
                Version = kv.Value.Version,
                UpdatedAtUtc = kv.Value.UpdatedAtUtc
            })
            .ToArray();
    }

    private static DotVaultSecret GetFromLocalFile(string filePath, ValidatedGetTarget target)
    {
        if (target.Version.HasValue && target.Version.Value != 1)
            throw new DotVaultException(
                $"Secret '{target.Path}:{target.Key}' version {target.Version.Value} was not found in local secrets.",
                "SecretNotFound", HttpStatusCode.NotFound);

        var doc = LocalSecretsFileReader.Load(filePath, target.Context.Value).GetValueOrThrow();
        if (!doc.SecretsByPath.TryGetValue(target.Path, out var pathItems) ||
            !pathItems.TryGetValue(target.Key, out var value))
            throw new DotVaultException(
                $"Secret '{target.Path}:{target.Key}' was not found in local secrets.",
                "SecretNotFound", HttpStatusCode.NotFound);

        return new DotVaultSecret
        {
            Context = doc.Context ?? target.Context.Value,
            Environment = target.Environment.Value,
            Path = target.Path,
            Key = target.Key,
            Value = value,
            Version = 1,
            UpdatedAtUtc = doc.LastWriteUtc
        };
    }

    private static IReadOnlyList<DotVaultSecret> ListFromLocalFile(string filePath, ValidatedListTarget target)
    {
        var doc = LocalSecretsFileReader.Load(filePath, target.Context.Value).GetValueOrThrow();
        if (!doc.SecretsByPath.TryGetValue(target.Path, out var pathItems))
            return Array.Empty<DotVaultSecret>();

        return pathItems
            .Select(kv => new DotVaultSecret
            {
                Context = doc.Context ?? target.Context.Value,
                Environment = target.Environment.Value,
                Path = target.Path,
                Key = kv.Key,
                Value = kv.Value,
                Version = 1,
                UpdatedAtUtc = doc.LastWriteUtc
            })
            .ToArray();
    }

    private ValidatedGetTarget ValidateGetTarget(GetSecretOptions options)
    {
        if (options.Version is <= 0)
            throw new DotVaultException("Secret version must be >= 1.", "InvalidVersion");

        var ctx = ClientInputNormalizer.NormalizeContextName(options.Context ?? _settings.DefaultContext).GetValueOrThrow();
        var envRaw = options.Environment ?? _settings.DefaultEnvironment ?? EnvironmentConfigResolver.DefaultRemoteEnvironment;
        var env = ClientInputNormalizer.NormalizeEnvironment(envRaw).GetValueOrThrow();
        var path = ClientInputNormalizer.NormalizePath(options.SecretPath, defaultToRoot: true).GetValueOrThrow();
        var key = ClientInputNormalizer.NormalizeKey(options.SecretKey).GetValueOrThrow();
        return new ValidatedGetTarget(ctx, env, path, key, options.Version);
    }

    private ValidatedListTarget ValidateListTarget(ListSecretsOptions options)
    {
        var ctx = ClientInputNormalizer.NormalizeContextName(options.Context ?? _settings.DefaultContext).GetValueOrThrow();
        var envRaw = options.Environment ?? _settings.DefaultEnvironment ?? EnvironmentConfigResolver.DefaultRemoteEnvironment;
        var env = ClientInputNormalizer.NormalizeEnvironment(envRaw).GetValueOrThrow();
        var path = ClientInputNormalizer.NormalizePath(options.SecretPath, defaultToRoot: true).GetValueOrThrow();
        return new ValidatedListTarget(ctx, env, path);
    }

    private Uri RequireHostUri() =>
        _settings.HostUri ?? throw new DotVaultException("DotVault HostUri is not configured for remote calls.", "MissingHostUri");

    private static string BuildGetUrl(Uri hostUri, ValidatedGetTarget target)
    {
        var versionParam = target.Version.HasValue ? $"&version={target.Version.Value}" : string.Empty;
        return $"{hostUri.AbsoluteUri.TrimEnd('/')}/api/v1/contexts/{Uri.EscapeDataString(target.Context.Value)}" +
               $"/environments/{Uri.EscapeDataString(target.Environment.Value)}/secrets" +
               $"?path={Uri.EscapeDataString(target.Path)}&key={Uri.EscapeDataString(target.Key)}{versionParam}";
    }

    private static string BuildListUrl(Uri hostUri, ValidatedListTarget target) =>
        $"{hostUri.AbsoluteUri.TrimEnd('/')}/api/v1/contexts/{Uri.EscapeDataString(target.Context.Value)}" +
        $"/environments/{Uri.EscapeDataString(target.Environment.Value)}/secrets" +
        $"?path={Uri.EscapeDataString(target.Path)}";

    private static void ApplyEnvironmentVariablesIfRequested(IReadOnlyList<DotVaultSecret> secrets, bool setEnvVars)
    {
        if (!setEnvVars)
            return;

        foreach (var secret in secrets)
        {
            if (Environment.GetEnvironmentVariable(secret.Key) is null)
                Environment.SetEnvironmentVariable(secret.Key, secret.Value);
        }
    }

    private sealed record ValidatedGetTarget(
        NormalizedIdentifier Context,
        NormalizedIdentifier Environment,
        string Path,
        string Key,
        int? Version);

    private sealed record ValidatedListTarget(
        NormalizedIdentifier Context,
        NormalizedIdentifier Environment,
        string Path);
}
