using System.Net;
using DotVault.Server.Common;
using DotVault.Server.Configuration;
using DotVault.Server.Data.Persistence;
using DotVault.Server.Features.AdminClients;
using Microsoft.EntityFrameworkCore;

namespace DotVault.Server.Features.Onboarding;

public sealed class OnboardingShutdownTrigger(Action? customShutdown = null)
{
    public void ScheduleShutdown(IHostApplicationLifetime lifetime)
    {
        if (customShutdown is not null)
        {
            customShutdown();
            return;
        }

        _ = Task.Run(async () =>
        {
            await Task.Delay(TimeSpan.FromMilliseconds(500));
            lifetime.StopApplication();
        });
    }
}

public sealed class OnboardingCompletionService(
    DotVaultBootstrapContext bootstrapContext,
    OnboardingTokenStore tokenStore,
    TimeProvider clock)
{
    public async Task<Result<CompleteOnboardingResponse>> CompleteAsync(
        CompleteOnboardingRequest request,
        CancellationToken ct)
    {
        var validated = ValidateRequest(request);
        if (validated.IsFailure)
            return validated.Error;

        var begin = tokenStore.TryBeginCompletion();
        if (begin.IsFailure)
            return begin.Error;

        return await ExecuteCompletionAsync(validated.Value, ct);
    }

    private async Task<Result<CompleteOnboardingResponse>> ExecuteCompletionAsync(
        ValidatedOnboardingInput input,
        CancellationToken ct)
    {
        var envFilePath = Path.Combine(bootstrapContext.ConfigurationDirectory, $".env.{bootstrapContext.EnvironmentName}");
        var committed = false;

        try
        {
            if (File.Exists(envFilePath))
                return Error.Conflict("AlreadyInitialized", $"Environment file already exists for '{bootstrapContext.EnvironmentName}'.");

            var seedResult = await VerifyAndSeedAdminClientAsync(input, ct);
            if (seedResult.IsFailure)
                return seedResult.Error;

            var serialized = DotEnvWriter.SerializeOnboardingEnv(input.EnvDocument, clock.GetUtcNow());
            if (serialized.IsFailure)
                return serialized.Error;

            RestrictedFileWriter.WriteAllText(envFilePath, serialized.Value, overwrite: false);
            tokenStore.MarkCompleted();
            committed = true;

            return new CompleteOnboardingResponse(
                true, bootstrapContext.EnvironmentName, envFilePath, input.AdminClient.ClientId, true);
        }
        finally
        {
            if (!committed)
                tokenStore.RevertCompletion();
        }
    }

    private async Task<Result> VerifyAndSeedAdminClientAsync(ValidatedOnboardingInput input, CancellationToken ct)
    {
        var ready = await EnsureDatabaseReadyAsync(input.EnvDocument, ct);
        if (ready.IsFailure)
            return ready.Error;

        var dbResult = OnboardingDatabaseValidator.CreateContext(
            input.EnvDocument.DatabaseProvider, input.EnvDocument.DatabaseConnectionString);
        if (dbResult.IsFailure)
            return dbResult.Error;

        await using var db = dbResult.Value;
        await db.UpsertAdminClientAsync(
            input.AdminClient.ClientId, input.AdminClient.AllowedIpRanges,
            input.AdminClient.Description, clock.GetUtcNow().ToUniversalTime(), ct);
        await db.SaveChangesAsync(ct);
        return Result.Success();
    }

    private static async Task<Result> EnsureDatabaseReadyAsync(OnboardingEnvDocument envDoc, CancellationToken ct)
    {
        var probe = await OnboardingDatabaseValidator.TestAsync(
            new TestDatabaseRequest(envDoc.DatabaseProvider, envDoc.DatabaseConnectionString), ct);
        if (probe.IsFailure)
            return probe.Error;

        if (probe.Value.SchemaReady)
            return Result.Success();

        if (probe.Value.WillCreateOnInitialize)
            return await OnboardingDatabaseValidator.InitializeNewSqliteAsync(envDoc.DatabaseConnectionString, ct);

        return Error.Validation(
            "DatabaseMigrationsPending",
            $"Database has {probe.Value.PendingMigrations.Count} pending migration(s). Run '{probe.Value.MigrationCommandHint}' first.");
    }

    private Result<ValidatedOnboardingInput> ValidateRequest(CompleteOnboardingRequest request)
    {
        var provider = OnboardingDatabaseValidator.NormalizeProvider(request.Database.Provider);
        if (provider.IsFailure)
            return provider.Error;

        var conn = RequireNonEmpty(request.Database.ConnectionString, "InvalidConnectionString", "Database connection string is required.");
        if (conn.IsFailure)
            return conn.Error;

        var oauth = ValidateOAuth(request.OAuth);
        if (oauth.IsFailure)
            return oauth.Error;

        var admin = AdminClientHandlers.ValidateInput(
            request.AdminClient.ClientId, request.AdminClient.AllowedIpRanges, request.AdminClient.Description);
        if (admin.IsFailure)
            return admin.Error;

        var advanced = ValidateAdvanced(request.Advanced ?? new OnboardingAdvancedInput());
        if (advanced.IsFailure)
            return advanced.Error;

        var doc = BuildEnvDocument(provider.Value, conn.Value, oauth.Value, advanced.Value);
        return new ValidatedOnboardingInput(doc, admin.Value);
    }

    private static Result<ValidatedOAuth> ValidateOAuth(OnboardingOAuthInput oauth)
    {
        var meta = OnboardingOidcValidator.ValidateMetadataUri(oauth.MetadataAddress, oauth.RequireHttpsMetadata);
        if (meta.IsFailure)
            return meta.Error;

        var issuer = RequireNonEmpty(oauth.Issuer, "InvalidOAuthIssuer", "OAuth Issuer is required.");
        if (issuer.IsFailure)
            return issuer.Error;

        var audience = DefaultOrTrim(oauth.Audience, "dotvault-server");
        var rolesClaim = DefaultOrTrim(oauth.RolesClaim, "roles");
        var adminRole = DefaultOrTrim(oauth.AdminRole, "dotvault.Admin");
        var clientIdClaim = oauth.ClientIdClaim?.Trim() ?? string.Empty;

        return new ValidatedOAuth(
            meta.Value.AbsoluteUri, issuer.Value, audience, rolesClaim, adminRole, clientIdClaim, oauth.RequireHttpsMetadata);
    }

    private static Result<ValidatedAdvanced> ValidateAdvanced(OnboardingAdvancedInput adv)
    {
        if (adv.CacheSecretTtlMinutes is < 1 or > 1440)
            return Error.Validation("InvalidCacheTtl", "Cache SecretTtlMinutes must be between 1 and 1440.");

        if (adv.KmsKekLifetimeDays < 1)
            return Error.Validation("InvalidKekLifetime", "KMS KekLifetimeDays must be >= 1.");

        var fh = adv.ForwardedHeaders ?? new OnboardingForwardedHeadersInput();
        var proxies = ValidateProxies(fh.Enabled, fh.KnownProxies);
        if (proxies.IsFailure)
            return proxies.Error;

        var networks = ValidateNetworks(fh.Enabled, fh.KnownNetworks);
        if (networks.IsFailure)
            return networks.Error;

        var kmsPath = string.IsNullOrWhiteSpace(adv.KmsPath) ? null : adv.KmsPath.Trim();
        return new ValidatedAdvanced(
            adv.CacheSecretTtlMinutes, adv.KmsKekLifetimeDays, kmsPath, fh.Enabled, proxies.Value, networks.Value);
    }

    private static Result<IReadOnlyList<string>> ValidateProxies(bool enabled, IReadOnlyList<string>? rawProxies)
    {
        if (!enabled || rawProxies is null || rawProxies.Count == 0)
            return Result.Success<IReadOnlyList<string>>([]);

        var list = new List<string>(rawProxies.Count);
        foreach (var raw in rawProxies)
        {
            var trimmed = raw.Trim();
            if (!IPAddress.TryParse(trimmed, out _))
                return Error.Validation("InvalidKnownProxy", $"Invalid KnownProxy IP address: '{trimmed}'.");
            list.Add(trimmed);
        }

        return Result.Success<IReadOnlyList<string>>(list);
    }

    private static Result<IReadOnlyList<string>> ValidateNetworks(bool enabled, IReadOnlyList<string>? rawNetworks)
    {
        if (!enabled || rawNetworks is null || rawNetworks.Count == 0)
            return Result.Success<IReadOnlyList<string>>([]);

        var list = new List<string>(rawNetworks.Count);
        foreach (var raw in rawNetworks)
        {
            var trimmed = raw.Trim();
            if (!IPNetwork.TryParse(trimmed, out _))
                return Error.Validation("InvalidKnownNetwork", $"Invalid KnownNetwork CIDR: '{trimmed}'.");
            list.Add(trimmed);
        }

        return Result.Success<IReadOnlyList<string>>(list);
    }

    private OnboardingEnvDocument BuildEnvDocument(
        string provider,
        string connectionString,
        ValidatedOAuth oauth,
        ValidatedAdvanced adv) =>
        new(
            bootstrapContext.EnvironmentName,
            provider,
            connectionString,
            oauth.MetadataAddress,
            oauth.Issuer,
            oauth.Audience,
            oauth.RolesClaim,
            oauth.AdminRole,
            oauth.ClientIdClaim,
            oauth.RequireHttpsMetadata,
            adv.CacheSecretTtlMinutes,
            adv.KmsKekLifetimeDays,
            adv.KmsPath,
            adv.ForwardedHeadersEnabled,
            adv.KnownProxies,
            adv.KnownNetworks);

    private static Result<string> RequireNonEmpty(string? raw, string code, string message)
    {
        var trimmed = raw?.Trim();
        return string.IsNullOrEmpty(trimmed) ? Error.Validation(code, message) : Result.Success(trimmed);
    }

    private static string DefaultOrTrim(string? raw, string fallback) =>
        string.IsNullOrWhiteSpace(raw) ? fallback : raw.Trim();

    private sealed record ValidatedOAuth(
        string MetadataAddress,
        string Issuer,
        string Audience,
        string RolesClaim,
        string AdminRole,
        string ClientIdClaim,
        bool RequireHttpsMetadata);

    private sealed record ValidatedAdvanced(
        int CacheSecretTtlMinutes,
        int KmsKekLifetimeDays,
        string? KmsPath,
        bool ForwardedHeadersEnabled,
        IReadOnlyList<string> KnownProxies,
        IReadOnlyList<string> KnownNetworks);

    private sealed record ValidatedOnboardingInput(
        OnboardingEnvDocument EnvDocument,
        ValidatedAdminClientInput AdminClient);
}
