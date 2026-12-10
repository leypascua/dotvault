using System.Security.Cryptography;
using System.Text;
using DotVault.KeyManagement;
using DotVault.Server.Caching;
using DotVault.Server.Common;
using DotVault.Server.Crypto;
using DotVault.Server.Data.Persistence;
using DotVault.Server.Data.Persistence.Entities;

namespace DotVault.Server.Features.Secrets;

public static class SecretCommandHandlers
{
    public static async Task<Result<UpsertSecretOutcome>> UpsertSecretAsync(
        string context,
        string environment,
        UpsertSecretRequest request,
        DotVaultDbContext db,
        IKeyManagementProvider kms,
        SecretMemoryCache cache,
        TimeProvider clock,
        CancellationToken ct)
    {
        var validated = ValidateSingleTarget(context, environment, request.Path, request.Key, request.Value);
        if (validated.IsFailure)
            return validated.Error;

        var vaultContext = await db.FindContextByNormalizedNameAsync(validated.Value.Context.Normalized, ct);
        if (vaultContext is null)
            return Error.NotFound("ContextNotFound", $"Context '{validated.Value.Context.Value}' was not found.");

        var activeKek = await kms.GetActiveKekMetadataAsync(ct);
        if (activeKek.IsFailure)
            return activeKek.Error;

        var applied = await StageSecretUpsertAsync(
            vaultContext, validated.Value, request.Value, activeKek.Value, db, kms, clock.GetUtcNow().ToUniversalTime(), ct);
        if (applied.IsFailure)
            return applied.Error;

        if (applied.Value.Changed)
        {
            await db.SaveChangesAsync(ct);
            cache.InvalidateEnvironment(vaultContext.NormalizedName, validated.Value.Environment.Normalized);
        }

        return applied.Value;
    }

    public static async Task<Result<BulkPushSecretsResponse>> BulkPushAsync(
        string context,
        string environment,
        BulkPushSecretsRequest request,
        DotVaultDbContext db,
        IKeyManagementProvider kms,
        SecretMemoryCache cache,
        TimeProvider clock,
        CancellationToken ct)
    {
        var validated = ValidateBulkRequest(context, environment, request);
        if (validated.IsFailure)
            return validated.Error;

        var vaultContext = await db.FindContextByNormalizedNameAsync(validated.Value.Context.Normalized, ct);
        if (vaultContext is null)
            return Error.NotFound("ContextNotFound", $"Context '{validated.Value.Context.Value}' was not found.");

        var activeKek = await kms.GetActiveKekMetadataAsync(ct);
        if (activeKek.IsFailure)
            return activeKek.Error;

        return await CommitBulkPushAsync(
            vaultContext, validated.Value, activeKek.Value, db, kms, cache, clock.GetUtcNow().ToUniversalTime(), ct);
    }

    public static async Task<Result> SoftDeleteSecretAsync(
        string context,
        string environment,
        string? path,
        string? key,
        DotVaultDbContext db,
        SecretMemoryCache cache,
        TimeProvider clock,
        CancellationToken ct)
    {
        var loaded = await LoadSecretForCommandAsync(context, environment, path, key, db, ct);
        if (loaded.IsFailure)
            return loaded.Error;

        if (loaded.Value.Secret.DeletedAtUtc is not null)
            return Error.NotFound("SecretNotFound", "Secret was not found.");

        db.SoftDeleteSecret(loaded.Value.Secret, clock.GetUtcNow().ToUniversalTime());
        await db.SaveChangesAsync(ct);
        cache.InvalidateEnvironment(loaded.Value.Context.NormalizedName, loaded.Value.Secret.NormalizedEnvironment);
        return Result.Success();
    }

    public static async Task<Result<SecretWriteResponse>> RecoverSecretAsync(
        string context,
        string environment,
        RecoverSecretRequest request,
        DotVaultDbContext db,
        SecretMemoryCache cache,
        TimeProvider clock,
        CancellationToken ct)
    {
        var loaded = await LoadSecretForCommandAsync(context, environment, request.Path, request.Key, db, ct);
        if (loaded.IsFailure)
            return loaded.Error;

        if (loaded.Value.Secret.DeletedAtUtc is null)
            return Error.Conflict("SecretNotDeleted", "Secret is already active and does not require recovery.");

        var now = clock.GetUtcNow().ToUniversalTime();
        db.RecoverSecret(loaded.Value.Secret, now);
        await db.SaveChangesAsync(ct);
        cache.InvalidateEnvironment(loaded.Value.Context.NormalizedName, loaded.Value.Secret.NormalizedEnvironment);
        return ToWriteResponse(loaded.Value.Context.Name, loaded.Value.Secret, now, SecretWriteStatuses.Recovered);
    }

    public static async Task<Result> PurgeSecretAsync(
        string context,
        string environment,
        string? path,
        string? key,
        DotVaultDbContext db,
        SecretMemoryCache cache,
        CancellationToken ct)
    {
        var loaded = await LoadSecretForCommandAsync(context, environment, path, key, db, ct);
        if (loaded.IsFailure)
            return loaded.Error;

        if (loaded.Value.Secret.DeletedAtUtc is null)
            return Error.Conflict("SecretNotDeleted", "Active secrets must be soft-deleted before purging.");

        db.PurgeSecret(loaded.Value.Secret);
        await db.SaveChangesAsync(ct);
        cache.InvalidateEnvironment(loaded.Value.Context.NormalizedName, loaded.Value.Secret.NormalizedEnvironment);
        return Result.Success();
    }

    private static async Task<Result<BulkPushSecretsResponse>> CommitBulkPushAsync(
        VaultContext vaultContext,
        ValidatedBulkPush validated,
        KekMetadata activeKek,
        DotVaultDbContext db,
        IKeyManagementProvider kms,
        SecretMemoryCache cache,
        DateTimeOffset now,
        CancellationToken ct)
    {
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        var items = new List<BulkPushItemDto>(validated.Entries.Count);
        var updatedCount = 0;

        foreach (var entry in validated.Entries)
        {
            var target = new ValidatedSecretTarget(validated.Context, validated.Environment, entry.Path, entry.Key);
            var staged = await StageSecretUpsertAsync(vaultContext, target, entry.Value, activeKek, db, kms, now, ct);
            if (staged.IsFailure)
                return staged.Error;

            if (staged.Value.Changed)
                updatedCount++;
            items.Add(new BulkPushItemDto(entry.Path, entry.Key, staged.Value.Response.Version, staged.Value.Response.Status));
        }

        if (updatedCount > 0)
        {
            await db.SaveChangesAsync(ct);
            await transaction.CommitAsync(ct);
            cache.InvalidateEnvironment(vaultContext.NormalizedName, validated.Environment.Normalized);
        }

        return new BulkPushSecretsResponse(updatedCount, items.Count - updatedCount, items);
    }

    private static async Task<Result<UpsertSecretOutcome>> StageSecretUpsertAsync(
        VaultContext vaultContext,
        ValidatedSecretTarget target,
        string plaintextValue,
        KekMetadata activeKek,
        DotVaultDbContext db,
        IKeyManagementProvider kms,
        DateTimeOffset now,
        CancellationToken ct)
    {
        var existing = await db.FindSecretForManagementAsync(
            vaultContext.Id, target.Environment.Normalized, target.Path, target.Key, ct);
        if (existing is null)
            return await StageNewSecretAsync(vaultContext, target, plaintextValue, db, kms, now, ct);

        if (existing.DeletedAtUtc is not null)
            return Error.Conflict("SecretDeleted", $"Secret '{target.Path}:{target.Key}' is soft-deleted. Recover or purge it first.");

        return await StageExistingSecretUpdateAsync(vaultContext, target, existing, plaintextValue, activeKek, db, kms, now, ct);
    }

    private static async Task<Result<UpsertSecretOutcome>> StageNewSecretAsync(
        VaultContext vaultContext,
        ValidatedSecretTarget target,
        string plaintextValue,
        DotVaultDbContext db,
        IKeyManagementProvider kms,
        DateTimeOffset now,
        CancellationToken ct)
    {
        var aad = EnvelopeCipher.BuildSecretAad(vaultContext.Id, target.Environment.Normalized, target.Path, target.Key, version: 1);
        var encrypted = await EnvelopeCipher.EncryptSecretAsync(plaintextValue, aad, kms, ct);
        if (encrypted.IsFailure)
            return encrypted.Error;

        var secret = CreateSecretEntity(vaultContext.Id, target, now);
        db.AddSecretWithVersion(secret, CreateVersionEntity(secret.Id, version: 1, encrypted.Value, now));
        return new UpsertSecretOutcome(ToWriteResponse(vaultContext.Name, secret, now, SecretWriteStatuses.Created), Created: true);
    }

    private static async Task<Result<UpsertSecretOutcome>> StageExistingSecretUpdateAsync(
        VaultContext vaultContext,
        ValidatedSecretTarget target,
        Secret existing,
        string plaintextValue,
        KekMetadata activeKek,
        DotVaultDbContext db,
        IKeyManagementProvider kms,
        DateTimeOffset now,
        CancellationToken ct)
    {
        var currentVersion = await db.FindSecretVersionAsync(existing.Id, existing.CurrentVersion, ct);
        if (currentVersion is null)
            return Error.Crypto("SecretVersionMissing", $"Current version {existing.CurrentVersion} for '{target.Path}:{target.Key}' was not found.");

        var status = await DetermineUpdateStatusAsync(existing, currentVersion, plaintextValue, activeKek, kms, ct);
        if (status.IsFailure)
            return status.Error;

        if (status.Value == SecretWriteStatuses.Unchanged)
            return new UpsertSecretOutcome(
                ToWriteResponse(vaultContext.Name, existing, currentVersion.CreatedAtUtc, SecretWriteStatuses.Unchanged),
                Created: false);

        return await AppendNextSecretVersionAsync(vaultContext, target, existing, plaintextValue, status.Value, db, kms, now, ct);
    }

    private static async Task<Result<string>> DetermineUpdateStatusAsync(
        Secret existing,
        SecretVersion currentVersion,
        string plaintextValue,
        KekMetadata activeKek,
        IKeyManagementProvider kms,
        CancellationToken ct)
    {
        // Stale/expired KEK always requires inserting a new version encrypted under the active KEK.
        if (!string.Equals(currentVersion.KekId, activeKek.KekId, StringComparison.Ordinal))
            return SecretWriteStatuses.Rotated;

        var matches = await HasMatchingPlaintextAsync(existing, currentVersion, plaintextValue, kms, ct);
        if (matches.IsFailure)
            return matches.Error;

        return matches.Value ? SecretWriteStatuses.Unchanged : SecretWriteStatuses.Updated;
    }

    private static async Task<Result<UpsertSecretOutcome>> AppendNextSecretVersionAsync(
        VaultContext vaultContext,
        ValidatedSecretTarget target,
        Secret existing,
        string plaintextValue,
        string status,
        DotVaultDbContext db,
        IKeyManagementProvider kms,
        DateTimeOffset now,
        CancellationToken ct)
    {
        var nextVersion = existing.CurrentVersion + 1;
        var aad = EnvelopeCipher.BuildSecretAad(vaultContext.Id, target.Environment.Normalized, target.Path, target.Key, nextVersion);
        var encrypted = await EnvelopeCipher.EncryptSecretAsync(plaintextValue, aad, kms, ct);
        if (encrypted.IsFailure)
            return encrypted.Error;

        db.AppendSecretVersion(existing, CreateVersionEntity(existing.Id, nextVersion, encrypted.Value, now), now);
        return new UpsertSecretOutcome(ToWriteResponse(vaultContext.Name, existing, now, status), Created: false);
    }

    private static async Task<Result<bool>> HasMatchingPlaintextAsync(
        Secret secret,
        SecretVersion currentVersion,
        string incomingValue,
        IKeyManagementProvider kms,
        CancellationToken ct)
    {
        var unwrapped = await kms.UnwrapKeyAsync(currentVersion.KekId, currentVersion.WrappedDek, ct);
        if (unwrapped.IsFailure)
            return unwrapped.Error;

        var dek = unwrapped.Value;
        try
        {
            var aad = EnvelopeCipher.BuildSecretAad(
                secret.ContextId, secret.NormalizedEnvironment, secret.Path, secret.Key, currentVersion.Version);
            return CompareDecryptedSecret(dek, currentVersion.Ciphertext, aad, incomingValue);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
        }
    }

    private static Result<bool> CompareDecryptedSecret(
        ReadOnlySpan<byte> dek,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> aad,
        string incomingValue)
    {
        var decrypted = EnvelopeCipher.DecryptBytes(dek, ciphertext, aad);
        if (decrypted.IsFailure)
            return decrypted.Error;

        var decryptedBytes = decrypted.Value;
        var incomingBytes = Encoding.UTF8.GetBytes(incomingValue);
        try
        {
            return CryptographicOperations.FixedTimeEquals(decryptedBytes, incomingBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(decryptedBytes);
            CryptographicOperations.ZeroMemory(incomingBytes);
        }
    }

    private static async Task<Result<LoadedSecretForCommand>> LoadSecretForCommandAsync(
        string context,
        string environment,
        string? path,
        string? key,
        DotVaultDbContext db,
        CancellationToken ct)
    {
        var target = ValidateTargetNames(context, environment, path, key);
        if (target.IsFailure)
            return target.Error;

        var vaultContext = await db.FindContextByNormalizedNameAsync(target.Value.Context.Normalized, ct);
        if (vaultContext is null)
            return Error.NotFound("ContextNotFound", $"Context '{target.Value.Context.Value}' was not found.");

        var secret = await db.FindSecretForManagementAsync(
            vaultContext.Id, target.Value.Environment.Normalized, target.Value.Path, target.Value.Key, ct);

        return secret is null
            ? Error.NotFound("SecretNotFound", "Secret was not found.")
            : new LoadedSecretForCommand(vaultContext, secret);
    }

    private static Result<ValidatedSecretTarget> ValidateSingleTarget(
        string context,
        string environment,
        string? path,
        string? key,
        string? value)
    {
        if (value is null)
            return Error.Validation("InvalidSecretValue", "Secret value is required.");

        return ValidateTargetNames(context, environment, path, key);
    }

    private static Result<ValidatedSecretTarget> ValidateTargetNames(
        string context,
        string environment,
        string? path,
        string? key)
    {
        var normCtx = InputNormalizer.NormalizeContextName(context);
        if (normCtx.IsFailure) return normCtx.Error;

        var normEnv = InputNormalizer.NormalizeEnvironment(environment);
        if (normEnv.IsFailure) return normEnv.Error;

        var normPath = InputNormalizer.NormalizePath(path, defaultToRoot: false);
        if (normPath.IsFailure) return normPath.Error;

        var normKey = InputNormalizer.NormalizeKey(key);
        if (normKey.IsFailure) return normKey.Error;

        return new ValidatedSecretTarget(normCtx.Value, normEnv.Value, normPath.Value, normKey.Value);
    }

    private static Result<ValidatedBulkPush> ValidateBulkRequest(
        string context,
        string environment,
        BulkPushSecretsRequest request)
    {
        var normCtx = InputNormalizer.NormalizeContextName(context);
        if (normCtx.IsFailure) return normCtx.Error;

        var normEnv = InputNormalizer.NormalizeEnvironment(environment);
        if (normEnv.IsFailure) return normEnv.Error;

        if (request.Secrets is null || request.Secrets.Count == 0)
            return Error.Validation("EmptyBulkPush", "At least one secret entry is required.");

        var entries = FlattenBulkEntries(request.Secrets);
        return entries.IsSuccess
            ? new ValidatedBulkPush(normCtx.Value, normEnv.Value, entries.Value)
            : entries.Error;
    }

    private static Result<List<BulkEntry>> FlattenBulkEntries(Dictionary<string, Dictionary<string, string>> grouped)
    {
        var seen = new HashSet<(string Path, string Key)>();
        var list = new List<BulkEntry>();

        foreach (var (rawPath, keys) in grouped)
        {
            var normPath = InputNormalizer.NormalizePath(rawPath, defaultToRoot: false);
            if (normPath.IsFailure) return normPath.Error;

            var parsed = AppendGroupEntries(normPath.Value, keys, seen, list);
            if (parsed.IsFailure) return parsed.Error;
        }

        return list.Count == 0
            ? Error.Validation("EmptyBulkPush", "At least one secret entry is required.")
            : Result.Success(list);
    }

    private static Result AppendGroupEntries(
        string normalizedPath,
        Dictionary<string, string>? keys,
        HashSet<(string Path, string Key)> seen,
        List<BulkEntry> target)
    {
        if (keys is null)
            return Result.Success();

        foreach (var (rawKey, value) in keys)
        {
            var normKey = InputNormalizer.NormalizeKey(rawKey);
            if (normKey.IsFailure) return normKey.Error;
            if (value is null) return Error.Validation("InvalidSecretValue", $"Secret value for '{normKey.Value}' is required.");
            if (!seen.Add((normalizedPath, normKey.Value)))
                return Error.Validation("DuplicateSecretKey", $"Duplicate secret '{normalizedPath}:{normKey.Value}' in bulk payload.");

            target.Add(new BulkEntry(normalizedPath, normKey.Value, value));
        }

        return Result.Success();
    }

    private static Secret CreateSecretEntity(Guid contextId, ValidatedSecretTarget target, DateTimeOffset now) => new()
    {
        Id = Guid.NewGuid(),
        ContextId = contextId,
        Environment = target.Environment.Value,
        NormalizedEnvironment = target.Environment.Normalized,
        Path = target.Path,
        Key = target.Key,
        CurrentVersion = 1,
        CreatedAtUtc = now,
        UpdatedAtUtc = now
    };

    private static SecretVersion CreateVersionEntity(
        Guid secretId,
        int version,
        EncryptedSecretPayload encrypted,
        DateTimeOffset now) => new()
    {
        Id = Guid.NewGuid(),
        SecretId = secretId,
        Version = version,
        KekId = encrypted.KekId,
        WrappedDek = encrypted.WrappedDek,
        Ciphertext = encrypted.Ciphertext,
        CreatedAtUtc = now
    };

    private static SecretWriteResponse ToWriteResponse(
        string contextName,
        Secret secret,
        DateTimeOffset timestamp,
        string status) =>
        new(contextName, secret.Environment, secret.Path, secret.Key, secret.CurrentVersion, timestamp, status);

    private sealed record ValidatedSecretTarget(
        NormalizedIdentifier Context,
        NormalizedIdentifier Environment,
        string Path,
        string Key);

    private sealed record BulkEntry(string Path, string Key, string Value);

    private sealed record ValidatedBulkPush(
        NormalizedIdentifier Context,
        NormalizedIdentifier Environment,
        List<BulkEntry> Entries);

    private sealed record LoadedSecretForCommand(VaultContext Context, Secret Secret);
}
