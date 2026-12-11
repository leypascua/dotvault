using System.Net;
using DotVault.Server.Auth;
using DotVault.Server.Common;
using DotVault.Server.Configuration;
using DotVault.Server.Data.Persistence;
using DotVault.Server.Features.AdminClients;
using DotVault.Server.Features.Clients;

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
    private const int MaxInitialContextClients = 25;
    private const int MaxContextDescriptionLength = 512;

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
        var steps = new List<OnboardingExecutionStep>
        {
            new("validate", "Validate configuration & inputs", DiagnosticSeverity.Success, "All inputs passed validation.")
        };
        var committed = false;

        try
        {
            var result = await RunCompletionPipelineAsync(envFilePath, input, steps, ct);
            committed = result.IsSuccess;
            return result;
        }
        finally
        {
            if (!committed)
                tokenStore.RevertCompletion();
        }
    }

    private async Task<Result<CompleteOnboardingResponse>> RunCompletionPipelineAsync(
        string envFilePath,
        ValidatedOnboardingInput input,
        List<OnboardingExecutionStep> steps,
        CancellationToken ct)
    {
        if (File.Exists(envFilePath))
            return Error.Conflict("AlreadyInitialized", $"Environment file already exists for '{bootstrapContext.EnvironmentName}'.");

        var seedResult = await PrepareAndSeedDatabaseAsync(input, steps, ct);
        if (seedResult.IsFailure)
            return seedResult.Error;

        var writeResult = WriteEnvAndFinalize(envFilePath, input.EnvDocument, steps);
        if (writeResult.IsFailure)
            return writeResult.Error;

        var tokens = seedResult.Value;
        return new CompleteOnboardingResponse(
            true, bootstrapContext.EnvironmentName, envFilePath, input.AdminClient.ClientId, true,
            input.InitialContext?.Name.Value, input.InitialContext?.Clients.Count ?? 0, steps,
            input.EnvDocument.AuthMode, input.EnvDocument.AuthRequestHeader,
            tokens.AdminToken?.Token, tokens.AdminToken?.ExpiresAtUtc, tokens.ContextTokens);
    }

    private Result WriteEnvAndFinalize(string envFilePath, OnboardingEnvDocument envDoc, List<OnboardingExecutionStep> steps)
    {
        var serialized = DotEnvWriter.SerializeOnboardingEnv(envDoc, clock.GetUtcNow());
        if (serialized.IsFailure)
            return serialized.Error;

        RestrictedFileWriter.WriteAllText(envFilePath, serialized.Value, overwrite: false);
        tokenStore.MarkCompleted();
        InstallationPreparationStore.TryDelete(bootstrapContext.ConfigurationDirectory);
        steps.Add(new OnboardingExecutionStep(
            "write-env",
            "Write restricted configuration & lock onboarding",
            DiagnosticSeverity.Success,
            $"Wrote '{envFilePath}' with restricted OS permissions and removed setup token."));
        return Result.Success();
    }

    private async Task<Result<SeededBearerTokens>> PrepareAndSeedDatabaseAsync(
        ValidatedOnboardingInput input,
        List<OnboardingExecutionStep> steps,
        CancellationToken ct)
    {
        var ready = await EnsureDatabaseReadyAsync(input.EnvDocument, steps, ct);
        if (ready.IsFailure)
            return ready.Error;

        var dbResult = OnboardingDatabaseValidator.CreateContext(
            input.EnvDocument.DatabaseProvider, input.EnvDocument.DatabaseConnectionString);
        if (dbResult.IsFailure)
            return dbResult.Error;

        await using var db = dbResult.Value;
        var now = clock.GetUtcNow().ToUniversalTime();
        var admin = await db.UpsertAdminClientAsync(
            input.AdminClient.ClientId, input.AdminClient.AllowedIpRanges, input.AdminClient.Description, now, ct);

        var isBearer = string.Equals(input.EnvDocument.AuthMode, AuthOptions.ModeBearer, StringComparison.OrdinalIgnoreCase);
        var adminToken = isBearer
            ? BearerTokenService.IssueInitialToken(admin, BearerTokenKind.Admin, input.EnvDocument.BearerDefaultTokenLifetimeDays, now)
            : null;
        var contextTokens = input.InitialContext is not null
            ? await SeedInitialContextAsync(db, input.InitialContext, isBearer, input.EnvDocument.BearerDefaultTokenLifetimeDays, now, ct)
            : null;

        await db.SaveChangesAsync(ct);
        steps.Add(BuildSeedStep(input));
        return new SeededBearerTokens(adminToken, contextTokens);
    }

    private static async Task<IReadOnlyList<OnboardingIssuedTokenDto>?> SeedInitialContextAsync(
        DotVaultDbContext db,
        ValidatedInitialContext initial,
        bool issueBearerTokens,
        int lifetimeDays,
        DateTimeOffset now,
        CancellationToken ct)
    {
        var context = await db.UpsertContextAsync(
            initial.Name.Value, initial.Name.Normalized, initial.Description, now, ct);

        var issued = issueBearerTokens ? new List<OnboardingIssuedTokenDto>(initial.Clients.Count) : null;
        foreach (var client in initial.Clients)
        {
            var outcome = await db.UpsertContextClientAsync(context.Id, client.ClientId, client.AllowedIpRanges, now, ct);
            if (issueBearerTokens)
            {
                var token = BearerTokenService.IssueInitialToken(outcome.Client, BearerTokenKind.Context, lifetimeDays, now);
                issued!.Add(new OnboardingIssuedTokenDto(outcome.Client.OAuthClientId, token.Token, token.ExpiresAtUtc));
            }
        }

        return issued;
    }

    private static OnboardingExecutionStep BuildSeedStep(ValidatedOnboardingInput input)
    {
        var detail = input.InitialContext is null
            ? $"Registered admin client '{input.AdminClient.ClientId}' (initial context skipped)."
            : $"Registered admin client '{input.AdminClient.ClientId}', context '{input.InitialContext.Name.Value}', and {input.InitialContext.Clients.Count} context client(s).";

        return new OnboardingExecutionStep("seed-db", "Seed administrator, context & clients", DiagnosticSeverity.Success, detail);
    }

    private static async Task<Result> EnsureDatabaseReadyAsync(
        OnboardingEnvDocument envDoc,
        List<OnboardingExecutionStep> steps,
        CancellationToken ct)
    {
        var probe = await OnboardingDatabaseValidator.TestAsync(
            new TestDatabaseRequest(envDoc.DatabaseProvider, envDoc.DatabaseConnectionString), ct);
        if (probe.IsFailure)
            return probe.Error;

        if (probe.Value.SchemaReady)
            return RecordDatabaseStep(steps, $"Verified {envDoc.DatabaseProvider} schema ({probe.Value.AppliedMigrationsCount} migration(s) applied).");

        if (probe.Value.WillCreateOnInitialize)
            return await InitializeNewSqliteStepAsync(envDoc.DatabaseConnectionString, probe.Value.PendingMigrations.Count, steps, ct);

        return BuildDatabaseNotReadyError(probe.Value);
    }

    private static Result RecordDatabaseStep(List<OnboardingExecutionStep> steps, string detail)
    {
        steps.Add(new OnboardingExecutionStep("prepare-db", "Prepare database & schema", DiagnosticSeverity.Success, detail));
        return Result.Success();
    }

    private static async Task<Result> InitializeNewSqliteStepAsync(
        string connectionString,
        int migrationCount,
        List<OnboardingExecutionStep> steps,
        CancellationToken ct)
    {
        var init = await OnboardingDatabaseValidator.InitializeNewSqliteAsync(connectionString, ct);
        return init.IsFailure
            ? init.Error
            : RecordDatabaseStep(steps, $"Created new SQLite database and applied {migrationCount} migration(s).");
    }

    private static Result BuildDatabaseNotReadyError(TestDatabaseResponse probe)
    {
        var detail = probe.PendingMigrations.Count > 0
            ? $"Database has {probe.PendingMigrations.Count} pending migration(s). Run '{probe.MigrationCommandHint}' first."
            : probe.Diagnostics.FirstOrDefault(d => d.Severity == DiagnosticSeverity.Error)?.Detail
              ?? "Could not connect to the configured database.";
        return Error.Validation("DatabaseNotReady", detail);
    }

    private Result<ValidatedOnboardingInput> ValidateRequest(CompleteOnboardingRequest request)
    {
        var db = ValidateDatabaseInput(request.Database);
        if (db.IsFailure) return db.Error;

        var auth = ValidateAuthInput(request);
        if (auth.IsFailure) return auth.Error;

        var admin = AdminClientHandlers.ValidateInput(
            request.AdminClient.ClientId, request.AdminClient.AllowedIpRanges, request.AdminClient.Description);
        if (admin.IsFailure) return admin.Error;

        var advanced = ValidateAdvanced(request.Advanced ?? new OnboardingAdvancedInput());
        if (advanced.IsFailure) return advanced.Error;

        var initialContext = ValidateInitialContext(request.InitialContext);
        if (initialContext.IsFailure) return initialContext.Error;

        var doc = BuildEnvDocument(db.Value.Provider, db.Value.ConnectionString, auth.Value, advanced.Value);
        return new ValidatedOnboardingInput(doc, admin.Value, initialContext.Value);
    }

    private static Result<ValidatedAuth> ValidateAuthInput(CompleteOnboardingRequest request)
    {
        var mode = NormalizeAuthMode(request.AuthMode);
        if (mode.IsFailure) return mode.Error;

        var header = AuthHeaderExtractor.ValidateHeaderName(request.AuthRequestHeader);
        if (header.IsFailure) return header.Error;

        if (string.Equals(mode.Value, AuthOptions.ModeBearer, StringComparison.OrdinalIgnoreCase))
        {
            var bearer = ValidateBearer(request.Bearer ?? new OnboardingBearerInput());
            return bearer.IsFailure
                ? bearer.Error
                : new ValidatedAuth(mode.Value, header.Value, EmptyOAuth, bearer.Value);
        }

        if (request.OAuth is null)
            return Error.Validation("OAuthRequired", "OAuth configuration is required when AuthMode is 'OAuth'.");

        var oauth = ValidateOAuth(request.OAuth);
        return oauth.IsFailure
            ? oauth.Error
            : new ValidatedAuth(mode.Value, header.Value, oauth.Value, DefaultBearer);
    }

    private static Result<string> NormalizeAuthMode(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || string.Equals(raw.Trim(), AuthOptions.ModeOAuth, StringComparison.OrdinalIgnoreCase))
            return AuthOptions.ModeOAuth;

        return string.Equals(raw.Trim(), AuthOptions.ModeBearer, StringComparison.OrdinalIgnoreCase)
            ? AuthOptions.ModeBearer
            : Error.Validation("InvalidAuthMode", "AuthMode must be 'OAuth' or 'Bearer'.");
    }

    private static Result<ValidatedBearer> ValidateBearer(OnboardingBearerInput input)
    {
        if (input.MaxTokenLifetimeDays is < 1 or > 3650)
            return Error.Validation("InvalidMaxTokenLifetime", "MaxTokenLifetimeDays must be between 1 and 3650.");

        if (input.DefaultTokenLifetimeDays < 1 || input.DefaultTokenLifetimeDays > input.MaxTokenLifetimeDays)
            return Error.Validation("InvalidDefaultTokenLifetime", "DefaultTokenLifetimeDays must be between 1 and MaxTokenLifetimeDays.");

        if (input.DefaultRotationGraceMinutes is < 0 or > 43200)
            return Error.Validation("InvalidRotationGrace", "DefaultRotationGraceMinutes must be between 0 and 43200.");

        return new ValidatedBearer(input.DefaultTokenLifetimeDays, input.MaxTokenLifetimeDays, input.DefaultRotationGraceMinutes, input.AllowSelfRotation);
    }

    private Result<(string Provider, string ConnectionString)> ValidateDatabaseInput(OnboardingDatabaseInput db)
    {
        var preparation = InstallationPreparationStore.TryReadForEnvironment(
            bootstrapContext.ConfigurationDirectory, bootstrapContext.EnvironmentName);
        var provider = OnboardingDatabaseValidator.ValidateAllowedProvider(db.Provider, preparation);
        if (provider.IsFailure)
            return provider.Error;

        var conn = RequireNonEmpty(db.ConnectionString, "InvalidConnectionString", "Database connection string is required.");
        return conn.IsFailure ? conn.Error : (provider.Value, conn.Value);
    }

    private static Result<ValidatedInitialContext?> ValidateInitialContext(OnboardingContextInput? raw)
    {
        if (raw is null)
            return Result.Success<ValidatedInitialContext?>(null);

        var name = InputNormalizer.NormalizeContextName(raw.Name);
        if (name.IsFailure)
            return name.Error;

        var description = raw.Description?.Trim();
        if (description?.Length > MaxContextDescriptionLength)
            return Error.Validation("InvalidDescription", $"Context description must not exceed {MaxContextDescriptionLength} characters.");

        var clients = ValidateContextClients(raw.Clients);
        if (clients.IsFailure)
            return clients.Error;

        return Result.Success<ValidatedInitialContext?>(new ValidatedInitialContext(
            name.Value, string.IsNullOrEmpty(description) ? null : description, clients.Value));
    }

    private static Result<IReadOnlyList<ValidatedContextClient>> ValidateContextClients(
        IReadOnlyList<OnboardingContextClientInput>? rawClients)
    {
        if (rawClients is null || rawClients.Count == 0)
            return Result.Success<IReadOnlyList<ValidatedContextClient>>([]);

        if (rawClients.Count > MaxInitialContextClients)
            return Error.Validation("TooManyInitialClients", $"At most {MaxInitialContextClients} context clients can be added during onboarding.");

        var seen = new HashSet<string>(StringComparer.Ordinal);
        var list = new List<ValidatedContextClient>(rawClients.Count);
        foreach (var entry in rawClients)
        {
            var clientId = ClientHandlers.ValidateClientId(entry.ClientId);
            if (clientId.IsFailure)
                return clientId.Error;

            if (!seen.Add(clientId.Value))
                return Error.Validation("DuplicateContextClient", $"Duplicate context client ID '{clientId.Value}' in onboarding request.");

            var ips = IpAllowlistMatcher.ValidateAndNormalize(entry.AllowedIpRanges);
            if (ips.IsFailure)
                return ips.Error;

            list.Add(new ValidatedContextClient(clientId.Value, ips.Value));
        }

        return Result.Success<IReadOnlyList<ValidatedContextClient>>(list);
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

        var pathBase = SubPathHostingHelper.NormalizePathBase(adv.PathBase);
        if (pathBase.IsFailure)
            return pathBase.Error;

        var kmsPath = string.IsNullOrWhiteSpace(adv.KmsPath) ? null : adv.KmsPath.Trim();
        return new ValidatedAdvanced(
            adv.CacheSecretTtlMinutes, adv.KmsKekLifetimeDays, kmsPath,
            fh.Enabled, proxies.Value, networks.Value, pathBase.Value);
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
        ValidatedAuth auth,
        ValidatedAdvanced adv) =>
        new(
            bootstrapContext.EnvironmentName,
            provider,
            connectionString,
            auth.OAuth.MetadataAddress,
            auth.OAuth.Issuer,
            auth.OAuth.Audience,
            auth.OAuth.RolesClaim,
            auth.OAuth.AdminRole,
            auth.OAuth.ClientIdClaim,
            auth.OAuth.RequireHttpsMetadata,
            adv.CacheSecretTtlMinutes,
            adv.KmsKekLifetimeDays,
            adv.KmsPath,
            adv.ForwardedHeadersEnabled,
            adv.KnownProxies,
            adv.KnownNetworks,
            adv.PathBase,
            auth.Mode,
            auth.RequestHeader,
            auth.Bearer.DefaultTokenLifetimeDays,
            auth.Bearer.MaxTokenLifetimeDays,
            auth.Bearer.DefaultRotationGraceMinutes,
            auth.Bearer.AllowSelfRotation);

    private static readonly ValidatedOAuth EmptyOAuth = new(string.Empty, string.Empty, "dotvault-server", "roles", "dotvault.Admin", string.Empty, true);
    private static readonly ValidatedBearer DefaultBearer = new(90, 365, 60, true);

    private static Result<string> RequireNonEmpty(string? raw, string code, string message)
    {
        var trimmed = raw?.Trim();
        return string.IsNullOrEmpty(trimmed) ? Error.Validation(code, message) : Result.Success(trimmed);
    }

    private static string DefaultOrTrim(string? raw, string fallback) =>
        string.IsNullOrWhiteSpace(raw) ? fallback : raw.Trim();

    private sealed record ValidatedBearer(
        int DefaultTokenLifetimeDays,
        int MaxTokenLifetimeDays,
        int DefaultRotationGraceMinutes,
        bool AllowSelfRotation);

    private sealed record ValidatedAuth(
        string Mode,
        string? RequestHeader,
        ValidatedOAuth OAuth,
        ValidatedBearer Bearer);

    private sealed record SeededBearerTokens(
        IssuedBearerToken? AdminToken,
        IReadOnlyList<OnboardingIssuedTokenDto>? ContextTokens);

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
        IReadOnlyList<string> KnownNetworks,
        string? PathBase);

    private sealed record ValidatedContextClient(string ClientId, string AllowedIpRanges);

    private sealed record ValidatedInitialContext(
        NormalizedIdentifier Name,
        string? Description,
        IReadOnlyList<ValidatedContextClient> Clients);

    private sealed record ValidatedOnboardingInput(
        OnboardingEnvDocument EnvDocument,
        ValidatedAdminClientInput AdminClient,
        ValidatedInitialContext? InitialContext);
}
