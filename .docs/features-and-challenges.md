# Features & Known Challenges

Tracks implementation status across milestones and captures recurring technical pitfalls with their chosen mitigations.

## Feature Status Matrix

### Milestone 1 — `DotVault.Server` (Initial Working Server)

| Area | Status | Notes |
|---|---|---|
| Solution wiring (`DotVault.slnx`) & `DotVault.Server.Tests` | `Implemented` | Slice 1: `DotVault.slnx`, repo-local `nuget.config`, approved MIT/Apache packages, `Error`, `Result`/`Result<T>`, `InputNormalizer`, `ResultHttpExtensions`, 33 unit tests passing. |
| Layered Configuration & `${VAR:-default}` Bootstrap | `Implemented` | Slice 2: `DotEnvLoader`, `PlaceholderExpander`, `DotVaultServerOptions` + validator, `ConfigurationBootstrap`, canonical `appsettings.json`, 9 new tests (42 total). |
| Envelope Encryption (`EnvelopeCipher`) & DPAPI KMS Adapter | `Implemented` | Slice 3: AES-256-GCM with AAD, `IKeyManagementProvider`, `DPAPIEncodedKeyProvider` auto-provisioning `.keys/keks.db`, 90-day KEK rotation & concurrency lock, dynamic registration, 10 new tests (52 total). |
| EF Core Persistence & Dual-Provider Migrations | `Implemented` | Slice 4: entities, `DotVaultDbContext`, `SqliteDotVaultDbContext` / `SqlServerDotVaultDbContext` + design-time factories, `Queries`/`Commands` extension methods, `InitialCreate` migrations for SQLite & SQL Server, migration & query tests (54 total). |
| OAuth/OIDC JWT Auth, IP Allowlisting & Memory Cache | `Implemented` | Slice 5: `OAuthSetup` (JWKS + role normalization + `ForwardedHeaders`), `IpAllowlistMatcher`, `SecretReadAccessFilter`, `SecretMemoryCache` (O(1) invalidation & KEK-expiry checks), 15 new tests (69 total). |
| Minimal API Endpoints (`/api/v1/...`, `/health`) & E2E Suite | `Implemented` | Slice 6+: Contexts, Clients, Secret commands (KEK-aware idempotent upsert & atomic bulk push skipping unchanged values under valid active KEKs while inserting new versions when plaintext changes or KEK has rotated, soft-delete, recover, purge) & queries (versions, single & path reads with lazy DEK re-wrapping), `Program.cs` wiring, `WebApplicationFactory<Program>` + local RSA OIDC/JWKS E2E tests. |

### Milestone 2 — `DotVault.Client` (Multi-Target Client SDK & Configuration Integrations)

| Area | Status | Notes |
|---|---|---|
| Multi-Target Scaffolding (`net472;net8.0`), Validation, `DV_*`, `DV_{CTX}_{ENV}_CONF` & `LOCAL_SECRETS` | `Implemented` | Slice 1+: `DotVaultException`, internal `ClientResult`, `ClientInputNormalizer`, `EnvironmentConfigResolver` (strict `<empty> \| Local \| Development` guard; atomic 3-tier `DV_{CTX}_{ENV}_*` -> `DV_{CTX}_*` -> `DV_{ENV}_*` OAuth credential fallback; fail-closed `DV_{CTX}_{ENV}_CONF` `.env`/`.envx` loader with Windows DPAPI `LocalMachine` and cross-platform `masterkey-a256cbc-hs256`), `LocalSecretsFileReader`, `PlaceholderExpander`. |
| OAuth Auto-Refresh, HTTP Transport & Zero-Dep Retry | `Implemented` | Slice 2: `TokenManager` (`SemaphoreSlim` coalescing, pre-expiry buffer capped at half-lifetime, single `401` refresh-and-retry, no-op in local mode), `DotVaultHttpTransport` (exponential backoff + jitter, `Retry-After`, `ProblemDetails` parsing). |
| `Infisical.Sdk`-Inspired Client Facade & Opt-In Cache | `Implemented` | Slice 3: `DotVaultClientSettingsBuilder`, `DotVaultClient`, `AuthClient`/`OAuthAuthClient`, `SecretsClient` (`GetAsync`, `ListAsync`, `SetSecretsAsEnvironmentVariables`, `InvalidateCache`), opt-in `SecretCache`. |
| Legacy `.NET Framework` `DotVaultConfigurationBuilder` (`net472`) | `Implemented` | Slice 4+: `ProcessRawXml` `${KEY}` / `${KEY:-default}` expansion across XML attributes (skipping `configBuilders`), text, and CDATA nodes (ignoring comments/PIs) so `<system.serviceModel>` (`<client>`, `<services>`, `<bindings>`, `<behaviors>`) and custom `ConfigurationSection` types expand before typed XML deserialization (`Uri`, `TimeSpan`, `int`, etc.); `ProcessConfigurationSection` retains `<connectionStrings>` name replacement and skips redundant fetches; `SharedClientRegistry` pooling and deadlock-free sync-over-async tested natively on `net472`. |
| Modern `.NET` `IConfigurationProvider`, DI & Live Server E2E (`net8.0+`) | `Implemented` | Slice 5: `AddDotVault(...)` (path-to-section mapping, optional `PeriodicTimer` polling reload retaining last-known-good on errors), `AddDotVaultClient(...)` singleton DI, live `DotVaultClient` -> `DotVault.Server` E2E tests. |

### Milestone 3 — `DotVault.Server` First-Run Onboarding & `AdminClients`

| Area | Status | Notes |
|---|---|---|
| `AdminClient` Entity, Dual Migrations & Dual Admin Auth | `Implemented` | Slice 1: `AdminClients` table + `AddAdminClients` migrations (SQLite & SQL Server), unified `AdminAccessEvaluator` (`AdminRole` OR `AdminClient + IP`) in `DotVaultAdmin` policy & `SecretReadAccessFilter`, `/api/v1/admin-clients` CRUD with last-client self-lockout guard. |
| Narrow ACL Writer, `.env` Serializer, Mode Detector & Setup Token Gate | `Implemented` | Slice 2: Race-free `RestrictedFileWriter` (Windows NTFS ACLs for AppDomain identity + `BUILTIN\Administrators` + `NT AUTHORITY\SYSTEM`, `0600` on Unix), `DotEnvWriter`, `StartupModeResolver`, `OnboardingTokenStore` (256-bit token file or `DOTVAULT_SERVER_ONBOARDING_TOKEN`, constant-time SHA-256 compare, 5-attempt per-IP lockout). |
| Isolated Onboarding Host Pipeline & `/api/onboarding/*` Endpoints | `Implemented` | Slice 3+: Clean `Program.cs` branch isolating Onboarding Mode from Normal Mode (`404` after setup), structured `success`/`info`/`warning`/`error` diagnostics with remediation across DB/migration checks (implicit creation/migration of **non-existent** SQLite files on Step 6), live OIDC discovery + JWKS signing-key verification, transient `POST /api/onboarding/test-client-credentials` (`client_credentials` + JWT/claim/IP validation without saving secrets), atomic idempotent upsert of `AdminClient` + optional initial `VaultContext` & `ContextClients`, restricted `.env.{Env}` + `DOTVAULT_SERVER_INITIALIZED=true` write, token deletion, execution step log, and background `IHostApplicationLifetime.StopApplication()` restart trigger. |
| Vanilla TS + Bulma CDN + Vite Onboarding SPA (`src/DotVault.UI.OnBoarding`) | `Implemented` | Slice 4+: 6-step zero-framework wizard with progress bar, clickable step pills, structured diagnostic cards (`success`/`info`/`warning`/`error` + remediation), SQLite-only unprepared / `SqlServer`-locked prepared provider gating, optional Step 5 First Context & repeatable Context Clients (`DV_*` prefix preview, CIDR presets, live credential tester, "Skip for now"), Step 6 pre-flight readiness checklist, live execution/restart tracker, and copyable `DotVault.Client` Quick Start snippet. Compiled into `src/DotVault.Server/wwwroot/onboarding` during Release MSBuild (`BuildOnboardingUi`). |
| Reusable CLI Core (`src/DotVault.Cli.Core`), IIS Pre-Onboarding CLI & Fail-Fast Schema Gate | `Implemented` | `System.CommandLine` `3.0.1` reusable harness shared by `DotVault.Server` and `DotVault.Cli`; `DotVault.Server` dual-mode CLI (`prepare`, `install`, `database migrate`) enforcing DDL vs. runtime DML separation, OIDC discovery/JWKS validation, non-secret `.dotvault-prepared.json` handoff, auto-deletion of temporary install `.env`, Onboarding provider locking, and Normal Mode `DatabaseSchemaVerificationHostedService` fail-fast schema verification. |

### Milestone 4 — `DotVault.Cli` (`dotvault` Multi-Server Operator CLI)

| Area | Status | Notes |
|---|---|---|
| Standalone Operator CLI (`src/DotVault.Cli` -> `dotvault.[exe\|dll]`) | `Implemented` | Reuses `DotVault.Cli.Core` (`System.CommandLine` `3.0.1`). Multi-server named profiles (`profile set/list/show/use/remove/test`, `--profile`, `DOTVAULT_CLI_PROFILE`, Windows DPAPI `CurrentUser` + narrow-ACL `~/.dotvault/profiles.json`, sub-path endpoint support), `context` (`init`/`list`/`show`/`delete` with confirmation guard), `clients` (`add`/`list`/`remove`), `secrets push` (`secrets.json` & `.env`, idempotent unchanged/updated/rotated status reporting, `--dry-run`, `--json`, zero plaintext output), and `env prep` / `env keygen` / `env apply` (`.env` template generation, file-only 256-bit master key generation, and single `DV_{CTX}_{ENV}_CONF` export pointing to plaintext `.env` or DPAPI/MasterKey `.envx` via `--encrypt-output`, `--export powershell\|cmd\|sh`, `--delete-source`). Covered by unit + dual-server `WebApplicationFactory<Program>` E2E + CLI-to-Client interop tests in `tests/DotVault.Cli.Tests`. |

### Milestone 5 — Cross-Platform Master-Key KMS & Self-Contained Docker Compose Stack

| Area | Status | Notes |
|---|---|---|
| Cross-Platform Master-Key KMS (`MasterKeyEncodedKeyProvider` + shared `SqliteKekStore`) | `Implemented` | Extracted `SqliteKekStore` shared by `DPAPIEncodedKeyProvider` and `MasterKeyEncodedKeyProvider`; AES-256-GCM KEK row encryption with AAD `master-kek:{kekId}`, mutually exclusive `DOTVAULT_SERVER_KMS_MASTER_KEY` / `DOTVAULT_SERVER_KMS_MASTER_KEY_FILE` fail-fast startup validation, parameterized `appsettings.json` (preserving DPAPI default), and cross-platform unit tests. |
| Container Image & Self-Contained Docker Compose Dev Stack | `Implemented` | Multi-stage `docker/DotVault.Server.Dockerfile` (Node Vite UI -> .NET 10 SDK -> non-root `USER app` runtime) with fail-closed `docker/dotvault-entrypoint.sh` CA bundle merge, `.dockerignore`, `docker-compose.yml` (`var-init` -> SQL Server 2022 + DB init + `database migrate` + pre-seeded `mock-oauth2-server` on `/auth/` + Caddy 2 `tls internal` -> `dotvault-server` in Normal Mode), `.env.example`, and gitignored `./var/` persistence. |
| Application-Layer Wire Payload Encryption (`RSA-OAEP-256+A256CBC-HS256`) | `Implemented` | Zero-maintenance wire encryption over HTTP(S) (`application/vnd.dotvault.encrypted+json`) with zero new NuGet packages across `DotVault.Server`, `DotVault.Client` (`net472;net8.0`), and `DotVault.Cli` (`net10.0`). Ephemeral per-request 2048-bit RSA JWK (`X-DotVault-Transport-Key`) for reads (client fails closed by default; `AllowPlaintextTransport()` opt-out), in-memory auto-rotating `ServerTransportKeyRing` (`GET /api/v1/transport-key`, `24h` rotation / `15m` grace, CLI single refresh-and-retry on `409 UnknownTransportKey`) for writes, and configurable `DotVault:Server:TransportEncryption:Mode` (`Optional` default, `Required` strict enforcement). |

### Deferred (Future Milestones)

| Feature | Status | Notes |
|---|---|---|
| Additional `DotVault.Cli` subcommands (`admin-clients`, single-secret `set`/`get`/`list`/`versions`/`delete`/`recover`/`purge`) | `Deferred` | Server endpoints are ready; can be added into existing command groups without breaking changes. |
| External Enterprise KMS Adapters (HashiCorp Vault / OpenBao / Azure Key Vault) | `Deferred` | Built-in cross-platform `MasterKeyEncodedKeyProvider` covers Linux/Windows/containers; external HSM/KMS adapters can plug into `IKeyManagementProvider` via `KeyManagement:Type`. |

---

## Known Challenges & Mitigations

### 1. Windows DPAPI vs SQLite File Storage
- **Challenge:** Windows DPAPI (`ProtectedData.Protect`) encrypts a `byte[]` buffer, whereas SQLite requires direct random-access file I/O on disk. Decrypting an entire SQLite file to a temp path creates disk leakage and locking hazards.
- **Mitigation:** Store KEK rows in a standard SQLite file (`.keys/keks.db`) via `Microsoft.Data.Sqlite`, encrypting each row's raw 32-byte key material column (`ProtectedKeyBytes`) with `DataProtectionScope.LocalMachine` and fixed domain-separation entropy. Synchronize KEK creation/rotation with a `SemaphoreSlim(1, 1)` double-checked lock. (See [ADR-001](decisions.md).)

### 2. Dual-Provider EF Core Migrations (SQLite + SQL Server)
- **Challenge:** Maintaining a single `Migrations/` folder and `ModelSnapshot` for both SQLite and SQL Server fails because column types and annotations diverge (`TEXT`/`BLOB` vs `nvarchar`/`varbinary`).
- **Mitigation:** Keep `DotVaultDbContext` as the sole runtime context type referenced by application code and connection strings, and derive two thin migration-only contexts (`SqliteDotVaultDbContext`, `SqlServerDotVaultDbContext`) with separate `Migrations/Sqlite` and `Migrations/SqlServer` folders. Apply migrations manually via CLI. (See [ADR-006](decisions.md).)

### 3. In-Memory Cache vs Lazy 90-Day KEK Rotation
- **Challenge:** Caching decrypted secrets for 15 minutes could serve a secret whose KEK just expired without triggering the required lazy DEK re-wrapping.
- **Mitigation:** Store `(KekId, KekExpiresAtUtc)` alongside each cached entry. On cache hit, verify `KekExpiresAtUtc > utcNow` and `KekId == currentActiveKekId`; if expired or rotated, treat it as a cache miss so the handler reloads from DB, re-wraps the DEK, saves, and refreshes the cache. Invalidate all entries for a `(Context, Environment)` scope in O(1) via `CancellationChangeToken` on any write/delete/recover/purge.

### 4. IP Allowlisting & Sub-Path Hosting Behind Reverse Proxies / IIS Virtual Applications
- **Challenge:** On dual-stack Windows sockets, `HttpContext.Connection.RemoteIpAddress` frequently arrives as an IPv4-mapped IPv6 address (e.g., `::ffff:10.0.0.5`), breaking naive IPv4 CIDR comparisons. Behind IIS/Nginx/reverse proxies—especially under a sub-path such as `https://stage.host.com/DotVault`—`RemoteIpAddress` is the proxy IP and `Request.PathBase` can be missing or dropped by root-relative redirects, `Location` headers, and hardcoded SPA asset/API URLs; blindly trusting `X-Forwarded-*` allows IP/prefix spoofing.
- **Mitigation:** Normalize mapped addresses via `ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip` before matching `IPAddress`/`IPNetwork`. Keep `ForwardedHeaders` (`XForwardedFor | XForwardedProto | XForwardedPrefix`) disabled by default; when enabled, strictly honor only explicitly configured `KnownProxies` and `KnownNetworks` in both Onboarding Mode and Normal Mode. Support optional `PathBase` (`DOTVAULT_SERVER_PATH_BASE` / `DotVault:Server:PathBase` / `ASPNETCORE_PATHBASE`) with explicit `UseRouting()` after `UseForwardedHeaders()` + `UsePathBase(...)`, prepend `Request.PathBase` to redirects and `201 Created` `Location` headers, compile the onboarding SPA with Vite `base: './'`, and resolve SPA API/health/Quick-Start URLs dynamically from `window.location.pathname`.

### 5. Avoiding Context-Existence Enumeration by Unauthorized Clients
- **Challenge:** Returning `404 Not Found` before checking client authorization on secret-read endpoints lets an unauthorized bearer token probe which contexts exist.
- **Mitigation:** For non-admin callers on `GET .../secrets`, evaluate context lookup + client registration + IP allowlist inside `SecretReadAccessFilter` and return `403 Forbidden` whenever the client is not authorized for that context (whether the context doesn't exist or the client isn't registered on it).

### 6. Windows-Only DPAPI Platform Boundary
- **Challenge:** `System.Security.Cryptography.ProtectedData` throws `PlatformNotSupportedException` on Linux/macOS.
- **Mitigation:** Guard `DPAPIEncodedKeyProvider` initialization with `OperatingSystem.IsWindows()` so non-Windows startup fails fast with a clear message instructing operators to configure an alternate `IKeyManagementProvider`.

### 7. `.NET Framework 4.7.2` Compatibility & ASP.NET Classic Sync-over-Async (`DotVault.Client`)
- **Challenge:** Multi-targeting `net472;net8.0` exposes missing BCL APIs on `net472` (`IsExternalInit`, `Random.Shared`, `ReadAsStringAsync(ct)`, `Dictionary(IEnumerable<...>)`), `System.Configuration.ConfigurationBuilder` hooks (`ProcessRawXml` and `ProcessConfigurationSection`) are synchronous and can deadlock ASP.NET Classic's `AspNetSynchronizationContext`, and sections with strongly-typed attributes (such as `<system.serviceModel>` `<client>` / `<services>` `Uri` addresses or `<bindings>` `TimeSpan`/`int` values) fail XML deserialization if `${...}` placeholders are only expanded in `ProcessConfigurationSection`.
- **Mitigation:** Keep `DotVault.Client` a strict dependency leaf with minimal `#if NETFRAMEWORK` / `#if NET8_0_OR_GREATER` isolation (referencing only built-in GAC `System.Xml` on `net472`, with no `System.ServiceModel` dependency), override `ProcessRawXml(XmlNode)` to expand `${...}` placeholders before typed section deserialization (applying `configBuilders` to `<section>` elements like `<client>`, `<services>`, `<bindings>`, or custom sections rather than `<sectionGroup>` elements like `<system.serviceModel>`), use `.ConfigureAwait(false)` throughout all async internals, execute legacy section loads inside `Task.Run(...).GetAwaiter().GetResult()`, and run native `net472` tests verifying both a hostile single-threaded `SynchronizationContext` and end-to-end `ConfigurationManager.OpenMappedExeConfiguration` loading.

### 8. Cross-Principal IIS Pre-Onboarding (DevOps DDL Principal vs. IIS AppPool DML Principal)
- **Challenge:** On IIS, DevOps runs `DotVault.Server prepare` / `install` / `database migrate` under a DDL-privileged Windows/SQL account, while the web host later runs under a dedicated `IIS AppPool` identity with least-privilege DML-only SQL permissions. If `install` wrote `.dotvault-prepared.json`, `.onboarding-token`, or `.keys/keks.db` with a current-user-only NTFS DACL, `IIS AppPool` would hit `Access Denied` on startup or KEK rotation.
- **Mitigation:** Keep `.dotvault-prepared.json` strictly zero-secret (provider + non-secret prefill defaults only) and write it preserving the DevOps-hardened `DOTVAULT_SERVER_CONFIG_DIR` inherited NTFS ACLs so `IIS AppPool` can read and delete it. Auto-delete the temporary `.env` containing DDL credentials immediately upon successful `install`, and leave `.onboarding-token`, `.env.{Env}`, and `.keys/keks.db` creation exclusively to the runtime host identity. (See [ADR-013](decisions.md).)

### 9. Docker Linux Bind-Mount UIDs, Non-Root TLS CA Trust, and Fail-Closed SQL Server Init
- **Challenge:** Running `sqlserver` (UID `10001`), non-root `dotvault-server` (`USER app`, UID `1654`), and `caddy` (creating `/data/caddy` with mode `0700 root:root` to protect `root.key`) against host `./var/` bind mounts causes permission errors if directories aren't pre-chowned or if non-root `dotvault-server` tries to read Caddy's `root.crt` directly from `/data/caddy/...`. Additionally, `DotVault.Server database migrate` intentionally fails closed if the target SQL Server database does not yet exist.
- **Mitigation:** Run a network-isolated `var-init` (`alpine:3.21`) one-shot container to create `./var/*` directories and `chown` `sqlserver` (`10001:0`) and `dotvault` (`1654:1654`). Keep `/data/caddy` at `0700` (protecting `root.key`) while Caddy's healthcheck atomically exports only the public Root CA cert (`0644`) to `./var/caddy/data/root.crt`; `docker/dotvault-entrypoint.sh` fails closed if `DOTVAULT_SERVER_EXTRA_CA_CERT` is unreadable, otherwise merges it with system CAs into `/tmp/dotvault-ca-bundle.crt` (`SSL_CERT_FILE`) without requiring root. Run an idempotent `sqlserver-db-init` container (`CREATE DATABASE` if missing) before `dotvault-init` (`database migrate`) so `DatabaseMigrateCommand` remains strictly fail-closed. (See [ADR-015](decisions.md).)

### 10. `.NET Framework 4.7.2` Cryptographic API Gaps for Wire Encryption (`DotVault.Client`)
- **Challenge:** `.NET Framework 4.7.2` lacks `AesGcm`, `ExportSubjectPublicKeyInfo`/`ImportSubjectPublicKeyInfo`, and `CryptographicOperations.FixedTimeEquals`, and `RSA.Create()` on `net472` returns `RSACryptoServiceProvider` (which does not support `RSAEncryptionPadding.OaepSHA256`).
- **Mitigation:** Use `new RSACng(2048)` on `net472` (`RSA.Create(2048)` on `net8.0+`), exchange public keys as standard RFC 7517 RSA JWKs (`ExportParameters(false)` / `ImportParameters`), encrypt payloads with built-in Encrypt-then-MAC (`AES-256-CBC` + `HMAC-SHA256` with HMAC-derived subkeys and length-prefixed AAD), and provide a `NoInlining | NoOptimization` constant-time tag comparator and buffer-zeroing helper on `net472`. (See [ADR-016](decisions.md).)
