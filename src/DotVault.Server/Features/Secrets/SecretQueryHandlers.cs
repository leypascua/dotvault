using System.Security.Cryptography;
using DotVault.KeyManagement;
using DotVault.Server.Caching;
using DotVault.Server.Common;
using DotVault.Server.Crypto;
using DotVault.Server.Data.Persistence;

namespace DotVault.Server.Features.Secrets;

public static class SecretQueryHandlers
{
    public static async Task<Result<SecretVersionsResponse>> ListSecretVersionsAsync(
        string context,
        string environment,
        string? path,
        string? key,
        DotVaultDbContext db,
        CancellationToken ct)
    {
        var target = ValidateKeyTarget(context, environment, path, key, defaultPathToRoot: false);
        if (target.IsFailure)
            return target.Error;

        var vaultContext = await db.FindContextByNormalizedNameAsync(target.Value.Context.Normalized, ct);
        if (vaultContext is null)
            return Error.NotFound("ContextNotFound", $"Context '{target.Value.Context.Value}' was not found.");

        var secret = await db.FindSecretWithVersionsAsync(
            vaultContext.Id, target.Value.Environment.Normalized, target.Value.Path, target.Value.Key, ct);
        if (secret is null)
            return Error.NotFound("SecretNotFound", "Secret was not found.");

        var versions = secret.Versions
            .Select(v => new SecretVersionMetadataDto(v.Version, v.KekId, v.CreatedAtUtc, v.RewrappedAtUtc))
            .ToList();

        return new SecretVersionsResponse(
            vaultContext.Name, secret.Environment, secret.Path, secret.Key, secret.CurrentVersion, secret.DeletedAtUtc, versions);
    }

    public static async Task<Result<SecretValueResponse>> GetSecretAsync(
        string context,
        string environment,
        string? path,
        string key,
        int? version,
        DotVaultDbContext db,
        IKeyManagementProvider kms,
        SecretMemoryCache cache,
        TimeProvider clock,
        CancellationToken ct)
    {
        if (version is <= 0)
            return Error.Validation("InvalidVersion", "Secret version must be >= 1.");

        var target = ValidateKeyTarget(context, environment, path, key, defaultPathToRoot: true);
        if (target.IsFailure)
            return target.Error;

        var activeKek = await kms.GetActiveKekMetadataAsync(ct);
        if (activeKek.IsFailure)
            return activeKek.Error;

        if (cache.TryGetSecret(target.Value.Context.Normalized, target.Value.Environment.Normalized,
                target.Value.Path, target.Value.Key, version, activeKek.Value.KekId, out var cached) && cached is not null)
            return new SecretValueResponse(
                target.Value.Context.Value, target.Value.Environment.Value, target.Value.Path,
                target.Value.Key, cached.Value, cached.Version, cached.UpdatedAtUtc);

        return await LoadDecryptAndCacheSecretAsync(target.Value, version, activeKek.Value, db, kms, cache, clock, ct);
    }

    public static async Task<Result<PathSecretsResponse>> GetPathSecretsAsync(
        string context,
        string environment,
        string? path,
        DotVaultDbContext db,
        IKeyManagementProvider kms,
        SecretMemoryCache cache,
        TimeProvider clock,
        CancellationToken ct)
    {
        var target = ValidatePathTarget(context, environment, path);
        if (target.IsFailure)
            return target.Error;

        var activeKek = await kms.GetActiveKekMetadataAsync(ct);
        if (activeKek.IsFailure)
            return activeKek.Error;

        if (cache.TryGetPathSecrets(target.Value.Context.Normalized, target.Value.Environment.Normalized,
                target.Value.Path, activeKek.Value.KekId, out var cached) && cached is not null)
            return BuildPathResponse(target.Value.Context.Value, target.Value.Environment.Value, target.Value.Path, cached.Items);

        return await LoadDecryptAndCachePathAsync(target.Value, activeKek.Value, db, kms, cache, clock, ct);
    }

    private static async Task<Result<SecretValueResponse>> LoadDecryptAndCacheSecretAsync(
        ValidatedKeyTarget target,
        int? version,
        KekMetadata activeKek,
        DotVaultDbContext db,
        IKeyManagementProvider kms,
        SecretMemoryCache cache,
        TimeProvider clock,
        CancellationToken ct)
    {
        var vaultContext = await db.FindContextByNormalizedNameAsync(target.Context.Normalized, ct);
        if (vaultContext is null)
            return Error.NotFound("ContextNotFound", $"Context '{target.Context.Value}' was not found.");

        var lookup = await db.FindActiveSecretWithVersionAsync(
            vaultContext.Id, target.Environment.Normalized, target.Path, target.Key, version, ct);
        if (lookup is null)
            return Error.NotFound("SecretNotFound", "Secret was not found.");

        var decrypted = await DecryptAndStageRewrapAsync(lookup, activeKek, db, kms, clock.GetUtcNow().ToUniversalTime(), ct);
        if (decrypted.IsFailure)
            return decrypted.Error;

        if (decrypted.Value.Rewrapped)
            await db.SaveChangesAsync(ct);

        var entry = new CachedSecretEntry(
            decrypted.Value.Plaintext, lookup.Version.Version, activeKek.KekId, activeKek.ExpiresAtUtc, lookup.Secret.UpdatedAtUtc);
        cache.SetSecret(vaultContext.NormalizedName, lookup.Secret.NormalizedEnvironment, lookup.Secret.Path, lookup.Secret.Key, version, entry);

        return new SecretValueResponse(
            vaultContext.Name, lookup.Secret.Environment, lookup.Secret.Path, lookup.Secret.Key,
            entry.Value, entry.Version, entry.UpdatedAtUtc);
    }

    private static async Task<Result<PathSecretsResponse>> LoadDecryptAndCachePathAsync(
        ValidatedPathTarget target,
        KekMetadata activeKek,
        DotVaultDbContext db,
        IKeyManagementProvider kms,
        SecretMemoryCache cache,
        TimeProvider clock,
        CancellationToken ct)
    {
        var vaultContext = await db.FindContextByNormalizedNameAsync(target.Context.Normalized, ct);
        if (vaultContext is null)
            return Error.NotFound("ContextNotFound", $"Context '{target.Context.Value}' was not found.");

        var rows = await db.ListActiveLatestSecretsAtPathAsync(vaultContext.Id, target.Environment.Normalized, target.Path, ct);
        var now = clock.GetUtcNow().ToUniversalTime();
        var items = new List<CachedPathSecretItem>(rows.Count);
        var anyRewrapped = false;

        foreach (var row in rows)
        {
            var decrypted = await DecryptAndStageRewrapAsync(row, activeKek, db, kms, now, ct);
            if (decrypted.IsFailure)
                return decrypted.Error;

            anyRewrapped |= decrypted.Value.Rewrapped;
            items.Add(new CachedPathSecretItem(row.Secret.Key, decrypted.Value.Plaintext, row.Version.Version, row.Secret.UpdatedAtUtc));
        }

        if (anyRewrapped)
            await db.SaveChangesAsync(ct);

        cache.SetPathSecrets(vaultContext.NormalizedName, target.Environment.Normalized, target.Path,
            new CachedPathSecretsEntry(items, activeKek.KekId, activeKek.ExpiresAtUtc));

        return BuildPathResponse(vaultContext.Name, target.Environment.Value, target.Path, items);
    }

    private static async Task<Result<DecryptedSecretOutcome>> DecryptAndStageRewrapAsync(
        SecretVersionLookup lookup,
        KekMetadata activeKek,
        DotVaultDbContext db,
        IKeyManagementProvider kms,
        DateTimeOffset now,
        CancellationToken ct)
    {
        var unwrapped = await kms.UnwrapKeyAsync(lookup.Version.KekId, lookup.Version.WrappedDek, ct);
        if (unwrapped.IsFailure)
            return unwrapped.Error;

        var dek = unwrapped.Value;
        try
        {
            var aad = EnvelopeCipher.BuildSecretAad(
                lookup.Secret.ContextId, lookup.Secret.NormalizedEnvironment, lookup.Secret.Path, lookup.Secret.Key, lookup.Version.Version);
            var plaintext = EnvelopeCipher.DecryptSecret(dek, lookup.Version.Ciphertext, aad);
            if (plaintext.IsFailure)
                return plaintext.Error;

            if (string.Equals(lookup.Version.KekId, activeKek.KekId, StringComparison.Ordinal))
                return new DecryptedSecretOutcome(plaintext.Value, Rewrapped: false);

            var rewrapped = await StageDekRewrapAsync(lookup.Version.Id, dek, db, kms, now, ct);
            return rewrapped.IsSuccess
                ? new DecryptedSecretOutcome(plaintext.Value, Rewrapped: true)
                : rewrapped.Error;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
        }
    }

    private static async Task<Result> StageDekRewrapAsync(
        Guid versionId,
        byte[] dek,
        DotVaultDbContext db,
        IKeyManagementProvider kms,
        DateTimeOffset now,
        CancellationToken ct)
    {
        var wrapped = await kms.WrapKeyAsync(dek, ct);
        if (wrapped.IsFailure)
            return wrapped.Error;

        await db.UpdateVersionWrappedDekAsync(versionId, wrapped.Value.KekId, wrapped.Value.WrappedKey, now, ct);
        return Result.Success();
    }

    private static PathSecretsResponse BuildPathResponse(
        string context,
        string environment,
        string path,
        IReadOnlyList<CachedPathSecretItem> items) =>
        new(context, environment, path,
            items.ToDictionary(i => i.Key, i => new PathSecretItemDto(i.Value, i.Version, i.UpdatedAtUtc)));

    private static Result<ValidatedKeyTarget> ValidateKeyTarget(
        string context,
        string environment,
        string? path,
        string? key,
        bool defaultPathToRoot)
    {
        var normCtx = InputNormalizer.NormalizeContextName(context);
        if (normCtx.IsFailure) return normCtx.Error;

        var normEnv = InputNormalizer.NormalizeEnvironment(environment);
        if (normEnv.IsFailure) return normEnv.Error;

        var normPath = InputNormalizer.NormalizePath(path, defaultToRoot: defaultPathToRoot);
        if (normPath.IsFailure) return normPath.Error;

        var normKey = InputNormalizer.NormalizeKey(key);
        if (normKey.IsFailure) return normKey.Error;

        return new ValidatedKeyTarget(normCtx.Value, normEnv.Value, normPath.Value, normKey.Value);
    }

    private static Result<ValidatedPathTarget> ValidatePathTarget(string context, string environment, string? path)
    {
        var normCtx = InputNormalizer.NormalizeContextName(context);
        if (normCtx.IsFailure) return normCtx.Error;

        var normEnv = InputNormalizer.NormalizeEnvironment(environment);
        if (normEnv.IsFailure) return normEnv.Error;

        var normPath = InputNormalizer.NormalizePath(path, defaultToRoot: true);
        if (normPath.IsFailure) return normPath.Error;

        return new ValidatedPathTarget(normCtx.Value, normEnv.Value, normPath.Value);
    }

    private sealed record ValidatedKeyTarget(
        NormalizedIdentifier Context,
        NormalizedIdentifier Environment,
        string Path,
        string Key);

    private sealed record ValidatedPathTarget(
        NormalizedIdentifier Context,
        NormalizedIdentifier Environment,
        string Path);

    private sealed record DecryptedSecretOutcome(string Plaintext, bool Rewrapped);
}
