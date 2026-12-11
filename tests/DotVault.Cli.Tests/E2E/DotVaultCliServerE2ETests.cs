using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DotVault.Cli.Commands;
using DotVault.Cli.Configuration;
using DotVault.Cli.Core;
using DotVault.Cli.Crypto;
using DotVault.Client;
using DotVault.Server.Data.Persistence;
using DotVault.Server.Features.Secrets;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace DotVault.Cli.Tests.E2E;

[Collection("CliServerE2E")]
public sealed class DotVaultCliServerE2ETests : IAsyncLifetime
{
    private readonly LiveServerInstance _stagingServer = new("CliStaging", "https://staging.vault.test", "/DotVault", "staging-admin", "staging-secret-111");
    private readonly LiveServerInstance _prodServer = new("CliProd", "https://prod.vault.test", string.Empty, "prod-admin", "prod-secret-222");
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), $"dotvault-cli-e2e-{Guid.NewGuid():N}");

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(_tempDir);
        await _stagingServer.StartAsync();
        await _prodServer.StartAsync();
    }

    public Task DisposeAsync()
    {
        _stagingServer.Dispose();
        _prodServer.Dispose();
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, recursive: true);
        return Task.CompletedTask;
    }

    [Fact]
    public async Task MultiServerProfiles_Contexts_Clients_SecretsPush_AndEnvApply_WorkEndToEnd()
    {
        var cliConfigDir = Path.Combine(_tempDir, ".dotvault");
        var envVars = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        var recordedHostEnv = new List<(string Name, string Value, EnvironmentVariableTarget Target)>();
        using var routerHandler = new MultiServerBridgeHandler([_stagingServer, _prodServer]);
        using var httpClient = new HttpClient(routerHandler);

        // 1. Register two distinct server instances (staging under sub-path /DotVault, prod at root)
        var setStaging = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv,
            "profile", "set", "staging",
            "--endpoint", _stagingServer.PublicBaseUrl,
            "--token-url", _stagingServer.TokenUrl,
            "--client-id", _stagingServer.AdminClientId,
            "--client-secret", _stagingServer.AdminClientSecret,
            "--description", "Staging IIS sub-path instance",
            "--default");
        Assert.Equal(0, setStaging.ExitCode);
        Assert.DoesNotContain(_stagingServer.AdminClientSecret, setStaging.StdOut, StringComparison.Ordinal);

        var setProd = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv,
            "profile", "set", "prod",
            "--endpoint", _prodServer.PublicBaseUrl,
            "--token-url", _prodServer.TokenUrl,
            "--client-id", _prodServer.AdminClientId,
            "--client-secret", _prodServer.AdminClientSecret,
            "--description", "Production instance");
        Assert.Equal(0, setProd.ExitCode);

        // Verify profile list & test against both servers
        var listProfiles = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv, "profile", "list");
        Assert.Equal(0, listProfiles.ExitCode);
        Assert.Contains("staging", listProfiles.StdOut, StringComparison.Ordinal);
        Assert.Contains("prod", listProfiles.StdOut, StringComparison.Ordinal);
        Assert.DoesNotContain(_stagingServer.AdminClientSecret, listProfiles.StdOut, StringComparison.Ordinal);
        Assert.DoesNotContain(_prodServer.AdminClientSecret, listProfiles.StdOut, StringComparison.Ordinal);

        var testStaging = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv, "profile", "test");
        Assert.True(testStaging.ExitCode == 0, $"STDOUT:\n{testStaging.StdOut}\nSTDERR:\n{testStaging.StdErr}");
        Assert.Contains("Healthy", testStaging.StdOut, StringComparison.Ordinal);

        var testProd = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv, "profile", "test", "prod");
        Assert.Equal(0, testProd.ExitCode);
        Assert.Contains(_prodServer.PublicBaseUrl, testProd.StdOut, StringComparison.Ordinal);

        // 2. Context isolation across staging (default) vs prod (--profile & DOTVAULT_CLI_PROFILE)
        var initStagingCtx = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv,
            "context", "init", "Acme.OrdersApi", "--description", "Orders API on staging");
        Assert.Equal(0, initStagingCtx.ExitCode);
        Assert.Contains("staging", initStagingCtx.StdOut, StringComparison.Ordinal);

        var initProdCtx = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv,
            "context", "init", "ProdOnly.Service", "--profile", "prod");
        Assert.Equal(0, initProdCtx.ExitCode);
        Assert.Contains("prod", initProdCtx.StdOut, StringComparison.Ordinal);

        // Listing on staging must not include ProdOnly.Service
        var stagingContexts = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv, "context", "list", "--json");
        Assert.Equal(0, stagingContexts.ExitCode);
        Assert.Contains("Acme.OrdersApi", stagingContexts.StdOut, StringComparison.Ordinal);
        Assert.DoesNotContain("ProdOnly.Service", stagingContexts.StdOut, StringComparison.Ordinal);

        // Switching terminal via DOTVAULT_CLI_PROFILE targets prod without changing saved default
        envVars[ConnectionConfigResolver.ProfileEnvVar] = "prod";
        var prodContexts = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv, "context", "list", "--json");
        Assert.Equal(0, prodContexts.ExitCode);
        Assert.Contains("ProdOnly.Service", prodContexts.StdOut, StringComparison.Ordinal);
        Assert.DoesNotContain("Acme.OrdersApi", prodContexts.StdOut, StringComparison.Ordinal);
        envVars.Remove(ConnectionConfigResolver.ProfileEnvVar);

        // 3. Manage runtime clients on staging
        var addClient = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv,
            "clients", "add", "--context", "Acme.OrdersApi", "--client", "orders-app", "--ip", "10.0.0.5,192.168.1.0/24");
        Assert.Equal(0, addClient.ExitCode);
        Assert.Contains("Registered client 'orders-app'", addClient.StdOut, StringComparison.Ordinal);

        var upsertClient = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv,
            "clients", "add", "--context", "Acme.OrdersApi", "--client", "orders-app", "--ip", "10.10.0.0/16");
        Assert.Equal(0, upsertClient.ExitCode);
        Assert.Contains("Updated client 'orders-app'", upsertClient.StdOut, StringComparison.Ordinal);

        var showCtx = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv, "context", "show", "Acme.OrdersApi");
        Assert.Equal(0, showCtx.ExitCode);
        Assert.Contains("orders-app", showCtx.StdOut, StringComparison.Ordinal);
        Assert.Contains("10.10.0.0/16", showCtx.StdOut, StringComparison.Ordinal);

        // 4. Push secrets.json (dry-run + live push) and verify no plaintext leakage in CLI output
        const string secretConnStr = "Server=staging-sql;Password=TopSecretValue_42!;";
        var secretsJsonFile = Path.Combine(_tempDir, "secrets.json");
        File.WriteAllText(secretsJsonFile, $$"""
            {
              "context": "Acme.OrdersApi",
              "secrets": {
                "/": {
                  "API_URL": "https://ops.staging.internal"
                },
                "/ConnectionStrings": {
                  "OrdersDatabase": "{{secretConnStr}}"
                }
              }
            }
            """);

        var dryRunPush = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv,
            "secrets", "push", secretsJsonFile, "--env", "Staging", "--dry-run");
        Assert.Equal(0, dryRunPush.ExitCode);
        Assert.Contains("OrdersDatabase", dryRunPush.StdOut, StringComparison.Ordinal);
        Assert.DoesNotContain(secretConnStr, dryRunPush.StdOut, StringComparison.Ordinal);

        var realPush = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv,
            "secrets", "push", secretsJsonFile, "--env", "Staging");
        Assert.Equal(0, realPush.ExitCode);
        Assert.Contains("Pushed 2 secret(s)", realPush.StdOut, StringComparison.Ordinal);
        Assert.DoesNotContain(secretConnStr, realPush.StdOut, StringComparison.Ordinal);
        Assert.DoesNotContain(secretConnStr, realPush.StdErr, StringComparison.Ordinal);
        Assert.NotEmpty(routerHandler.CapturedBulkPushes);
        Assert.All(routerHandler.CapturedBulkPushes, p =>
        {
            Assert.Equal("application/vnd.dotvault.encrypted+json", p.MediaType);
            Assert.DoesNotContain(secretConnStr, p.RawBody, StringComparison.Ordinal);
        });

        // Verify decrypted value directly from the staging server API
        using (var verifyClient = _stagingServer.CreateAuthenticatedAdminClient())
        {
            var resp = await verifyClient.GetFromJsonAsync<SecretValueResponse>(
                "/DotVault/api/v1/contexts/Acme.OrdersApi/environments/Staging/secrets?path=%2FConnectionStrings&key=OrdersDatabase");
            Assert.NotNull(resp);
            Assert.Equal(secretConnStr, resp!.Value);
            Assert.Equal(1, resp.Version);
        }

        // 5. Remove client and test context delete safety guard
        var removeClient = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv,
            "clients", "remove", "--context", "Acme.OrdersApi", "--client", "orders-app");
        Assert.Equal(0, removeClient.ExitCode);

        var deleteWithoutForce = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv,
            "context", "delete", "Acme.OrdersApi");
        Assert.Equal(1, deleteWithoutForce.ExitCode);
        Assert.Contains("ConfirmationRequired", deleteWithoutForce.StdErr, StringComparison.Ordinal);

        var deleteWithForce = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv,
            "context", "delete", "Acme.OrdersApi", "--force");
        Assert.Equal(0, deleteWithForce.ExitCode);

        // 6. Prepare template via `env prep` and export encrypted `DV_{CTX}_{ENV}_CONF` via `env apply --encrypt-output`
        var envFile = Path.Combine(_tempDir, "orders-staging.env");
        var envPrep = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv,
            "env", "prep", "--context", "Acme.OrdersApi", "--env", "Staging", "--output", envFile);
        Assert.Equal(0, envPrep.ExitCode);
        Assert.True(File.Exists(envFile));
        var preppedContent = File.ReadAllText(envFile);
        Assert.Contains($"ENDPOINT_URL={_stagingServer.PublicBaseUrl}", preppedContent, StringComparison.Ordinal);
        Assert.Contains($"OAUTH_TOKEN_URL={_stagingServer.TokenUrl}", preppedContent, StringComparison.Ordinal);
        Assert.DoesNotContain(_stagingServer.AdminClientSecret, preppedContent, StringComparison.Ordinal);

        File.WriteAllText(envFile, $"""
            ENDPOINT_URL={_stagingServer.PublicBaseUrl}
            OAUTH_TOKEN_URL={_stagingServer.TokenUrl}
            OAUTH_CLIENT_ID=orders-app
            OAUTH_CLIENT_SECRET=my-runtime-client-secret-777
            """);

        var encryptedDir = Path.Combine(_tempDir, "encrypted-conf");
        var envApply = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv,
            "env", "apply", "--context", "Acme.OrdersApi", "--env", "Staging",
            "--source", envFile, "--encrypt-output", encryptedDir, "--scope", "User", "--delete-source");
        Assert.Equal(0, envApply.ExitCode);
        Assert.False(File.Exists(envFile));
        Assert.DoesNotContain("my-runtime-client-secret-777", envApply.StdOut, StringComparison.Ordinal);

        var expectedEnvx = Path.Combine(encryptedDir, "orders-staging.envx");
        Assert.True(File.Exists(expectedEnvx));
        Assert.DoesNotContain("my-runtime-client-secret-777", File.ReadAllText(expectedEnvx), StringComparison.Ordinal);
        Assert.Contains(recordedHostEnv, e =>
            e.Name == "DV_ACME_ORDERSAPI_STAGING_CONF" &&
            string.Equals(e.Value, expectedEnvx, StringComparison.OrdinalIgnoreCase) &&
            e.Target == EnvironmentVariableTarget.User);

        var clientSettings = new DotVaultClientSettingsBuilder()
            .FromEnvironment("Acme.OrdersApi", "Staging")
            .WithEnvironmentReader(k => k == "DV_ACME_ORDERSAPI_STAGING_CONF" ? expectedEnvx : null)
            .Build();
        Assert.Equal("orders-app", clientSettings.OAuthOptions!.ClientId);
        Assert.Equal("my-runtime-client-secret-777", clientSettings.OAuthOptions.ClientSecret);

        // 7. Switch active profile with `profile use` and remove staging profile
        var switchToProd = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv, "profile", "use", "prod");
        Assert.Equal(0, switchToProd.ExitCode);
        var showActive = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv, "profile", "show");
        Assert.Equal(0, showActive.ExitCode);
        Assert.Contains("prod (selected via default)", showActive.StdOut, StringComparison.Ordinal);

        var removeStaging = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv, "profile", "remove", "staging");
        Assert.Equal(0, removeStaging.ExitCode);
    }

    [Fact]
    public async Task SecretsPush_SupportsDotEnvWithCustomPath_JsonOutput_AndSurfacesSoftDeletedConflict()
    {
        var cliConfigDir = Path.Combine(_tempDir, ".dotvault-env-push");
        var envVars = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        var recordedHostEnv = new List<(string Name, string Value, EnvironmentVariableTarget Target)>();
        using var routerHandler = new MultiServerBridgeHandler([_stagingServer, _prodServer]);
        using var httpClient = new HttpClient(routerHandler);

        // Configure prod via --client-secret-stdin (secret never passed on command line)
        var setWithStdin = await RunCliWithStdInAsync(cliConfigDir, httpClient, envVars, recordedHostEnv,
            _prodServer.AdminClientSecret,
            "profile", "set", "prod",
            "--endpoint", _prodServer.PublicBaseUrl,
            "--token-url", _prodServer.TokenUrl,
            "--client-id", _prodServer.AdminClientId,
            "--client-secret-stdin",
            "--default");
        Assert.Equal(0, setWithStdin.ExitCode);

        var initCtx = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv, "context", "init", "Billing.Api");
        Assert.Equal(0, initCtx.ExitCode);

        var envSecretsPath = Path.Combine(_tempDir, "billing.env");
        File.WriteAllText(envSecretsPath, "BillingDb=\"Server=prod-sql;Password=NeverEchoMe!;\"");

        var pushJson = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv,
            "secrets", "push", envSecretsPath,
            "--context", "Billing.Api",
            "--env", "Production",
            "--path", "/ConnectionStrings",
            "--json");
        Assert.Equal(0, pushJson.ExitCode);
        Assert.DoesNotContain("NeverEchoMe!", pushJson.StdOut, StringComparison.Ordinal);
        using (var doc = JsonDocument.Parse(pushJson.StdOut))
        {
            Assert.Equal(1, doc.RootElement.GetProperty("updatedCount").GetInt32());
        }

        // Soft-delete the secret on the server and verify CLI surfaces 409 SecretDeleted cleanly
        using (var admin = _prodServer.CreateAuthenticatedAdminClient())
        {
            var delResp = await admin.DeleteAsync(
                "/api/v1/contexts/Billing.Api/environments/Production/secrets?path=%2FConnectionStrings&key=BillingDb");
            Assert.Equal(HttpStatusCode.NoContent, delResp.StatusCode);
        }

        var conflictPush = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv,
            "secrets", "push", envSecretsPath,
            "--context", "Billing.Api",
            "--env", "Production",
            "--path", "/ConnectionStrings");
        Assert.Equal(1, conflictPush.ExitCode);
        Assert.Contains("SecretDeleted", conflictPush.StdErr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task SecretsPush_SkipsUnchangedSecretsAndUpdatesOnlyModifiedEntries()
    {
        var cliConfigDir = Path.Combine(_tempDir, ".dotvault-idempotent-push");
        var envVars = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        var recordedHostEnv = new List<(string Name, string Value, EnvironmentVariableTarget Target)>();
        using var routerHandler = new MultiServerBridgeHandler([_stagingServer, _prodServer]);
        using var httpClient = new HttpClient(routerHandler);

        var setProd = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv,
            "profile", "set", "prod",
            "--endpoint", _prodServer.PublicBaseUrl,
            "--token-url", _prodServer.TokenUrl,
            "--client-id", _prodServer.AdminClientId,
            "--client-secret", _prodServer.AdminClientSecret,
            "--default");
        Assert.Equal(0, setProd.ExitCode);

        var initCtx = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv, "context", "init", "Orders.Api");
        Assert.Equal(0, initCtx.ExitCode);

        var secretsFile = Path.Combine(_tempDir, "orders.secrets.json");
        const string stableSecret = "SuperStableSecret_001!";
        const string initialToken = "InitialTokenValue_001!";
        const string updatedToken = "UpdatedTokenValue_002!";
        File.WriteAllText(secretsFile, $$"""
            {
              "context": "Orders.Api",
              "secrets": {
                "/": {
                  "STABLE_KEY": "{{stableSecret}}",
                  "ROTATING_TOKEN": "{{initialToken}}"
                }
              }
            }
            """);

        // 1. Initial push creates both secrets at v1
        var firstPush = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv,
            "secrets", "push", secretsFile, "--env", "Production");
        Assert.Equal(0, firstPush.ExitCode);
        Assert.Contains("Pushed 2 secret(s)", firstPush.StdOut, StringComparison.Ordinal);
        Assert.Contains("Created", firstPush.StdOut, StringComparison.Ordinal);

        // 2. Identical re-push creates 0 new versions (table and JSON modes)
        var secondPush = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv,
            "secrets", "push", secretsFile, "--env", "Production");
        Assert.Equal(0, secondPush.ExitCode);
        Assert.Contains("No changes detected; 2 secret(s) already up to date", secondPush.StdOut, StringComparison.Ordinal);
        Assert.Contains("Unchanged", secondPush.StdOut, StringComparison.Ordinal);

        var secondPushJson = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv,
            "secrets", "push", secretsFile, "--env", "Production", "--json");
        Assert.Equal(0, secondPushJson.ExitCode);
        using (var doc = JsonDocument.Parse(secondPushJson.StdOut))
        {
            Assert.Equal(0, doc.RootElement.GetProperty("updatedCount").GetInt32());
            Assert.Equal(2, doc.RootElement.GetProperty("unchangedCount").GetInt32());
        }

        // 3. Updating only ROTATING_TOKEN bumps it to v2 while STABLE_KEY remains at v1
        File.WriteAllText(secretsFile, $$"""
            {
              "context": "Orders.Api",
              "secrets": {
                "/": {
                  "STABLE_KEY": "{{stableSecret}}",
                  "ROTATING_TOKEN": "{{updatedToken}}"
                }
              }
            }
            """);

        var thirdPush = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv,
            "secrets", "push", secretsFile, "--env", "Production");
        Assert.Equal(0, thirdPush.ExitCode);
        Assert.Contains("Pushed 1 secret(s) (1 unchanged)", thirdPush.StdOut, StringComparison.Ordinal);
        Assert.Contains("Updated", thirdPush.StdOut, StringComparison.Ordinal);
        Assert.Contains("Unchanged", thirdPush.StdOut, StringComparison.Ordinal);
        Assert.DoesNotContain(stableSecret, thirdPush.StdOut, StringComparison.Ordinal);
        Assert.DoesNotContain(updatedToken, thirdPush.StdOut, StringComparison.Ordinal);

        using var admin = _prodServer.CreateAuthenticatedAdminClient();
        var stableVersions = await admin.GetFromJsonAsync<SecretVersionsResponse>(
            "/api/v1/contexts/Orders.Api/environments/Production/secrets/versions?path=/&key=STABLE_KEY");
        var rotatingVersions = await admin.GetFromJsonAsync<SecretVersionsResponse>(
            "/api/v1/contexts/Orders.Api/environments/Production/secrets/versions?path=/&key=ROTATING_TOKEN");
        Assert.Single(stableVersions!.Versions);
        Assert.Equal(2, rotatingVersions!.Versions.Count);
    }

    [Fact]
    public async Task EnvPrepAndEnvApply_PlaintextAndMasterKeyFlows_EnforceGuardsAndInteroperateWithClient()
    {
        var cliConfigDir = Path.Combine(_tempDir, ".dotvault-env-conf");
        var envVars = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        var recordedHostEnv = new List<(string Name, string Value, EnvironmentVariableTarget Target)>();
        using var routerHandler = new MultiServerBridgeHandler([_stagingServer, _prodServer]);
        using var httpClient = new HttpClient(routerHandler);

        var sourcePath = Path.Combine(_tempDir, "orders-prod.env");
        var prep1 = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv,
            "env", "prep", "--context", "Acme.OrdersApi", "--env", "Production", "--output", sourcePath);
        Assert.Equal(0, prep1.ExitCode);

        // Refuses to overwrite existing template without --force
        var prepExists = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv,
            "env", "prep", "--context", "Acme.OrdersApi", "--env", "Production", "--output", sourcePath);
        Assert.Equal(1, prepExists.ExitCode);
        Assert.Contains("FileAlreadyExists", prepExists.StdErr, StringComparison.Ordinal);

        File.WriteAllText(sourcePath, """
            ENDPOINT_URL=https://prod.vault.test
            OAUTH_TOKEN_URL=https://prod.vault.test/oauth/token
            OAUTH_CLIENT_ID=orders-prod-client
            OAUTH_CLIENT_SECRET=masterkey-protected-secret-999
            """);

        // Plaintext mode rejects --delete-source so DV_*_CONF never points to a deleted file
        var badDelete = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv,
            "env", "apply", "--context", "Acme.OrdersApi", "--env", "Production",
            "--source", sourcePath, "--delete-source");
        Assert.Equal(1, badDelete.ExitCode);
        Assert.Contains("DeleteSourceRequiresEncryptOutput", badDelete.StdErr, StringComparison.Ordinal);

        // Plaintext mode sets DV_{CTX}_{ENV}_CONF to absolute path of --source
        var plainApply = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv,
            "env", "apply", "--context", "Acme.OrdersApi", "--env", "Production",
            "--source", sourcePath, "--scope", "User");
        Assert.Equal(0, plainApply.ExitCode);
        Assert.Contains(recordedHostEnv, e =>
            e.Name == "DV_ACME_ORDERSAPI_PRODUCTION_CONF" &&
            string.Equals(e.Value, Path.GetFullPath(sourcePath), StringComparison.OrdinalIgnoreCase));

        // Generate 256-bit master key via `dotvault env keygen` (never echoed to stdout/stderr, refuses overwrite without --force)
        var keyFile = Path.Combine(_tempDir, "conf-master.key");
        var keygen = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv,
            "env", "keygen", "--output", keyFile);
        Assert.Equal(0, keygen.ExitCode);
        Assert.True(File.Exists(keyFile));
        var keyBase64 = File.ReadAllText(keyFile).Trim();
        Assert.Equal(32, Convert.FromBase64String(keyBase64).Length);
        Assert.DoesNotContain(keyBase64, keygen.StdOut, StringComparison.Ordinal);
        Assert.DoesNotContain(keyBase64, keygen.StdErr, StringComparison.Ordinal);

        var keygenExists = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv,
            "env", "keygen", "--output", keyFile);
        Assert.Equal(1, keygenExists.ExitCode);
        Assert.Contains("FileAlreadyExists", keygenExists.StdErr, StringComparison.Ordinal);

        // MasterKey mode + --dry-run writes nothing
        var mkDestDir = Path.Combine(_tempDir, "mk-conf");

        var dryRun = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv,
            "env", "apply", "--context", "Acme.OrdersApi", "--env", "Production",
            "--source", sourcePath, "--encrypt-output", mkDestDir, "--kms", "masterkey",
            "--master-key-file", keyFile, "--dry-run", "--delete-source");
        Assert.Equal(0, dryRun.ExitCode);
        Assert.False(Directory.Exists(mkDestDir));
        Assert.True(File.Exists(sourcePath));

        // MasterKey mode + --export sh + --delete-source encrypts .envx, deletes source, prints clean export line
        var mkExport = await RunCliAsync(cliConfigDir, httpClient, envVars, recordedHostEnv,
            "env", "apply", "--context", "Acme.OrdersApi", "--env", "Production",
            "--source", sourcePath, "--encrypt-output", mkDestDir, "--kms", "masterkey",
            "--master-key-file", keyFile, "--export", "sh", "--delete-source");
        Assert.Equal(0, mkExport.ExitCode);
        Assert.False(File.Exists(sourcePath));
        var expectedEnvx = Path.Combine(mkDestDir, "orders-prod.envx");
        Assert.True(File.Exists(expectedEnvx));
        Assert.Equal($"export DV_ACME_ORDERSAPI_PRODUCTION_CONF='{expectedEnvx}'", mkExport.StdOut.Trim());

        // Verify DotVault.Client decrypts the CLI-produced masterkey .envx
        var clientEnv = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["DV_ACME_ORDERSAPI_PRODUCTION_CONF"] = expectedEnvx,
            ["DV_PRODUCTION_MASTER_KEY_FILE"] = keyFile
        };
        var clientSettings = new DotVaultClientSettingsBuilder()
            .FromEnvironment("Acme.OrdersApi", "Production")
            .WithEnvironmentReader(k => clientEnv.GetValueOrDefault(k))
            .Build();
        Assert.Equal("https://prod.vault.test/", clientSettings.HostUri!.AbsoluteUri);
        Assert.Equal("orders-prod-client", clientSettings.OAuthOptions!.ClientId);
        Assert.Equal("masterkey-protected-secret-999", clientSettings.OAuthOptions.ClientSecret);
    }

    private static Task<CliRunResult> RunCliAsync(
        string configDir,
        HttpClient httpClient,
        Dictionary<string, string?> envVars,
        List<(string Name, string Value, EnvironmentVariableTarget Target)> hostEnvWrites,
        params string[] args) =>
        RunCliWithStdInAsync(configDir, httpClient, envVars, hostEnvWrites, stdinSecret: null, args);

    private static async Task<CliRunResult> RunCliWithStdInAsync(
        string configDir,
        HttpClient httpClient,
        Dictionary<string, string?> envVars,
        List<(string Name, string Value, EnvironmentVariableTarget Target)> hostEnvWrites,
        string? stdinSecret,
        params string[] args)
    {
        var stdOut = new StringWriter();
        var stdErr = new StringWriter();
        var output = new ConsoleOutput(stdOut, stdErr);
        var store = new CliProfileStore(configDir);
        var resolver = new ConnectionConfigResolver(store, key => envVars.GetValueOrDefault(key));

        await using var sp = CliHost.BuildServiceProvider(
            output: output,
            httpClient: httpClient,
            configureOverrides: services =>
            {
                services.AddSingleton(store);
                services.AddSingleton(resolver);
                services.AddSingleton<IConsolePrompt>(new NonInteractivePrompt(stdinSecret));
                services.AddSingleton<IEnvironmentVariableWriter>(new RecordingEnvWriter(hostEnvWrites));
            });

        var exitCode = await sp.RunConsoleApplicationAsync(args);
        return new CliRunResult(exitCode, stdOut.ToString(), stdErr.ToString());
    }

    private sealed record CliRunResult(int ExitCode, string StdOut, string StdErr);

    private sealed class NonInteractivePrompt(string? stdinLine = null) : IConsolePrompt
    {
        public bool IsInteractive => false;
        public string? ReadLineFromStdIn() => stdinLine;
        public string? ReadSecret(string prompt) => null;
        public bool Confirm(string prompt) => false;
    }

    private sealed class RecordingEnvWriter(List<(string, string, EnvironmentVariableTarget)> sink) : IEnvironmentVariableWriter
    {
        public void Set(string name, string value, EnvironmentVariableTarget target) => sink.Add((name, value, target));
    }

    private sealed class MultiServerBridgeHandler(IReadOnlyList<LiveServerInstance> instances) : HttpMessageHandler
    {
        public List<(string? MediaType, string RawBody)> CapturedBulkPushes { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var uri = request.RequestUri!;
            var instance = instances.FirstOrDefault(i =>
                string.Equals(i.Host, uri.Host, StringComparison.OrdinalIgnoreCase));

            if (instance is null)
                return new HttpResponseMessage(HttpStatusCode.NotFound);

            if (string.Equals(uri.AbsoluteUri, instance.TokenUrl, StringComparison.OrdinalIgnoreCase))
                return await instance.HandleTokenRequestAsync(request, cancellationToken);

            if (uri.AbsolutePath.EndsWith("/secrets/bulk", StringComparison.OrdinalIgnoreCase) && request.Content is not null)
            {
                var rawBody = await request.Content.ReadAsStringAsync(cancellationToken);
                CapturedBulkPushes.Add((request.Content.Headers.ContentType?.MediaType, rawBody));
            }

            return await instance.ForwardToServerAsync(request, cancellationToken);
        }
    }

    private sealed class LiveServerInstance : WebApplicationFactory<Program>
    {
        private readonly RSA _rsa = RSA.Create(2048);
        private readonly RsaSecurityKey _signingKey;
        private readonly string _discoveryJson;
        private readonly string _jwksJson;
        private readonly string _envName;
        private readonly string _tempDir;
        private readonly string _dbPath;
        private readonly string _pathBase;

        public LiveServerInstance(string envName, string origin, string pathBase, string adminClientId, string adminClientSecret)
        {
            _envName = envName;
            Host = new Uri(origin).Host;
            _pathBase = pathBase;
            PublicBaseUrl = $"{origin.TrimEnd('/')}{pathBase}";
            TokenUrl = $"{origin.TrimEnd('/')}/oauth/token";
            Issuer = $"{origin.TrimEnd('/')}/issuer";
            AdminClientId = adminClientId;
            AdminClientSecret = adminClientSecret;

            _signingKey = new RsaSecurityKey(_rsa) { KeyId = $"cli-e2e-{Guid.NewGuid():N}" };
            var pubJwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(
                new RsaSecurityKey(_rsa.ExportParameters(false)) { KeyId = _signingKey.KeyId });
            var jwksUri = $"{Issuer}/jwks.json";
            _discoveryJson = JsonSerializer.Serialize(new { issuer = Issuer, jwks_uri = jwksUri });
            _jwksJson = JsonSerializer.Serialize(new
            {
                keys = new[] { new { kty = pubJwk.Kty, use = "sig", kid = pubJwk.Kid, alg = SecurityAlgorithms.RsaSha256, n = pubJwk.N, e = pubJwk.E } }
            });
            _tempDir = Path.Combine(Path.GetTempPath(), $"dotvault-cli-srv-{Guid.NewGuid():N}");
            Directory.CreateDirectory(_tempDir);
            _dbPath = Path.Combine(_tempDir, "dotvault.db");
            WriteServerConfig();
        }

        public string Host { get; }
        public string PublicBaseUrl { get; }
        public string TokenUrl { get; }
        public string Issuer { get; }
        public string AdminClientId { get; }
        public string AdminClientSecret { get; }

        public async Task StartAsync()
        {
            var opts = new DbContextOptionsBuilder<SqliteDotVaultDbContext>()
                .UseSqlite($"Data Source={_dbPath}")
                .Options;
            await using (var db = new SqliteDotVaultDbContext(opts))
                await db.Database.MigrateAsync();

            var envKey = $"DOTVAULT_SERVER_{_envName.ToUpperInvariant()}_CONFIGURATION";
            var prevAspNet = Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT");
            var prevCfg = Environment.GetEnvironmentVariable(envKey);
            try
            {
                Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", _envName);
                Environment.SetEnvironmentVariable(envKey, _tempDir);
                _ = Server;
            }
            finally
            {
                Environment.SetEnvironmentVariable("ASPNETCORE_ENVIRONMENT", prevAspNet);
                Environment.SetEnvironmentVariable(envKey, prevCfg);
            }
        }

        private void WriteServerConfig()
        {
            File.WriteAllText(Path.Combine(_tempDir, $".env.{_envName}"), string.Join(Environment.NewLine,
                "DOTVAULT_SERVER_INITIALIZED=true",
                "DOTVAULT_SERVER_DB_PROVIDER=Sqlite",
                $"DOTVAULT_SERVER_DB_CONNECTION_STRING=Data Source={_dbPath}",
                $"DOTVAULT_SERVER_PATH_BASE={_pathBase}",
                $"DOTVAULT_SERVER_OAUTH_METADATA_ADDRESS={Issuer}/.well-known/openid-configuration",
                $"DOTVAULT_SERVER_OAUTH_ISSUER={Issuer}",
                "DOTVAULT_SERVER_OAUTH_AUDIENCE=dotvault-api",
                "DOTVAULT_SERVER_OAUTH_ROLES_CLAIM=roles",
                "DOTVAULT_SERVER_OAUTH_ADMIN_ROLE=dotvault.admin",
                "DOTVAULT_SERVER_OAUTH_CLIENT_ID_CLAIM=azp",
                "DOTVAULT_SERVER_OAUTH_REQUIRE_HTTPS_METADATA=false",
                $"DOTVAULT_SERVER_KMS_PATH={_tempDir}"));

            var serverAppSettings = Path.GetFullPath(Path.Combine(
                AppContext.BaseDirectory, "..", "..", "..", "..", "..", "src", "DotVault.Server", "appsettings.json"));
            File.Copy(serverAppSettings, Path.Combine(_tempDir, "appsettings.json"), overwrite: true);
        }

        public HttpClient CreateAuthenticatedAdminClient()
        {
            var client = CreateClient();
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", MintAdminToken());
            return client;
        }

        public async Task<HttpResponseMessage> HandleTokenRequestAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var body = await request.Content!.ReadAsStringAsync(ct);
            var form = body.Split('&', StringSplitOptions.RemoveEmptyEntries)
                .Select(p => p.Split('=', 2))
                .ToDictionary(p => Uri.UnescapeDataString(p[0]), p => p.Length > 1 ? Uri.UnescapeDataString(p[1]) : string.Empty);

            if (form.GetValueOrDefault("grant_type") != "client_credentials" ||
                form.GetValueOrDefault("client_id") != AdminClientId ||
                form.GetValueOrDefault("client_secret") != AdminClientSecret)
            {
                return new HttpResponseMessage(HttpStatusCode.Unauthorized)
                {
                    Content = new StringContent("""{"error":"invalid_client","error_description":"Bad credentials"}""", Encoding.UTF8, "application/json")
                };
            }

            var payload = JsonSerializer.Serialize(new
            {
                access_token = MintAdminToken(),
                token_type = "Bearer",
                expires_in = 600
            });
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(payload, Encoding.UTF8, "application/json")
            };
        }

        public async Task<HttpResponseMessage> ForwardToServerAsync(HttpRequestMessage request, CancellationToken ct)
        {
            using var forwarded = new HttpRequestMessage(request.Method, request.RequestUri!.PathAndQuery);
            foreach (var header in request.Headers)
                forwarded.Headers.TryAddWithoutValidation(header.Key, header.Value);

            if (request.Content is not null)
            {
                var bytes = await request.Content.ReadAsByteArrayAsync(ct);
                forwarded.Content = new ByteArrayContent(bytes);
                if (request.Content.Headers.ContentType is not null)
                    forwarded.Content.Headers.ContentType = request.Content.Headers.ContentType;
            }

            using var testClient = CreateClient();
            return await testClient.SendAsync(forwarded, ct);
        }

        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseEnvironment(_envName);
            builder.ConfigureServices(services =>
            {
                services.Configure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, opt =>
                {
                    opt.BackchannelHttpHandler = new StaticOidcBackchannel(_discoveryJson, _jwksJson);
                });
            });
        }

        private sealed class StaticOidcBackchannel(string discoveryJson, string jwksJson) : HttpMessageHandler
        {
            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                var path = request.RequestUri?.AbsolutePath ?? string.Empty;
                var json = path.EndsWith("openid-configuration", StringComparison.OrdinalIgnoreCase)
                    ? discoveryJson
                    : jwksJson;
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(json, Encoding.UTF8, "application/json")
                });
            }
        }

        private string MintAdminToken()
        {
            var handler = new JsonWebTokenHandler();
            var descriptor = new SecurityTokenDescriptor
            {
                Issuer = Issuer,
                Audience = "dotvault-api",
                NotBefore = DateTime.UtcNow.AddMinutes(-1),
                Expires = DateTime.UtcNow.AddMinutes(10),
                SigningCredentials = new SigningCredentials(_signingKey, SecurityAlgorithms.RsaSha256),
                Claims = new Dictionary<string, object>
                {
                    ["sub"] = AdminClientId,
                    ["azp"] = AdminClientId,
                    ["roles"] = new[] { "dotvault.admin" }
                }
            };
            return handler.CreateToken(descriptor);
        }

        protected override void Dispose(bool disposing)
        {
            base.Dispose(disposing);
            if (!disposing) return;
            _rsa.Dispose();
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(_tempDir))
                Directory.Delete(_tempDir, recursive: true);
        }
    }
}
