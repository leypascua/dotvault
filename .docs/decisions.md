# Architectural Decision Log (ADRs)

Records settled design decisions, their rationale, and their consequences. Add a new numbered entry whenever making a non-obvious architectural trade-off.

## Summary

| ID | Decision | Status |
|---|---|---|
| [ADR-001](#adr-001-column-level-dpapi-in-sqlite-kek-store) | Column-level Windows DPAPI encryption inside SQLite `.keys/keks.db` | Accepted |
| [ADR-002](#adr-002-lazy-kek-rotation-re-wraps-dek) | Lazy KEK rotation re-wraps DEK instead of re-encrypting secret payload | Accepted |
| [ADR-003](#adr-003-hierarchical-secrets-with-integer-versions-and-soft-delete) | `(Context, Environment, Path, Key)` hierarchy with integer versions & soft-delete/recover/purge | Accepted |
| [ADR-004](#adr-004-oauth-admin-role-plus-per-context-client-id-and-ip-allowlist) | OAuth `roles` for Admin management + per-context Client ID & IP/CIDR allowlist for reads | Accepted |
| [ADR-005](#adr-005-no-repository-pattern) | No repository pattern; `DotVaultDbContext` extension methods + delegates/`FakeItEasy` | Accepted |
| [ADR-006](#adr-006-manual-ef-core-migrations-with-dual-provider-contexts) | Manual EF Core CLI migrations with thin SQLite / SQL Server migration contexts | Accepted |
| [ADR-007](#adr-007-internal-dotenv-and-placeholder-expander) | Zero-dependency internal `.env` loader and `${VAR:-default}` expander | Accepted |
| [ADR-008](#adr-008-approved-oss-package-baseline) | Approved MIT / Apache-2.0 package baseline with explicit approval gate | Accepted |
| [ADR-009](#adr-009-infisical-inspired-client-sdk-with-dotvaultexception-and-zero-dep-retry) | `Infisical.Sdk`-inspired `DotVault.Client` with `DotVaultException` and zero-dependency retry | Accepted |
| [ADR-010](#adr-010-environment-gated-local-secrets-file-mode) | Strict environment-gated `DV_{CONTEXT_NAME}_{ENVIRONMENT_NAME}_LOCAL_SECRETS` offline mode | Accepted |
| [ADR-011](#adr-011-isolated-first-run-onboarding-with-one-time-setup-token-and-narrow-acls) | Isolated first-run onboarding pipeline with one-time setup token, narrow NTFS ACLs, and graceful shutdown | Accepted |
| [ADR-012](#adr-012-dual-admin-authorization-adminrole-or-adminclient-plus-ip) | Dual admin authorization (`AdminRole` OR registered `AdminClient` + CIDR) | Accepted |
| [ADR-013](#adr-013-iis-pre-onboarding-cli-provider-locking-and-fail-fast-schema-gate) | Reusable CLI core (`prepare`, `install`, `database migrate`), SQLite-only unprepared onboarding, and Normal Mode fail-fast schema gate | Accepted |
| [ADR-014](#adr-014-standalone-multi-server-operator-cli-dotvault) | Standalone multi-server operator CLI (`dotvault`) with isolated DPAPI profiles and `DV_*` env provisioning | Accepted |
| [ADR-015](#adr-015-cross-platform-master-key-kek-provider-and-self-contained-docker-compose-dev-stack) | Cross-platform `MasterKeyEncodedKeyProvider` (AES-256-GCM) and self-contained Docker Compose dev stack | Accepted |

---

### ADR-001: Column-Level DPAPI in SQLite KEK Store
- **Context:** `DPAPIEncodedKeyProvider` must secure a SQLite KEK store on the filesystem using Windows DPAPI (`LocalMachine`, no user profile required), auto-provisioned at launch.
- **Decision:** Store KEK metadata in `.keys/keks.db` via `Microsoft.Data.Sqlite` and encrypt each row's raw 32-byte key material (`ProtectedKeyBytes`) with `ProtectedData.Protect(..., DataProtectionScope.LocalMachine)`.
- **Consequences:** Preserves atomic SQLite transactions and concurrency safety without decrypting whole DB files to temp disk or adding native SQLCipher dependencies. Ties `DPAPIEncodedKeyProvider` to Windows machines (other platforms swap in another `IKeyManagementProvider`).

### ADR-002: Lazy KEK Rotation Re-Wraps DEK
- **Context:** KEKs expire 90 days after creation, and secrets retrieved under an older/expired KEK must be re-encoded with the latest KEK before returning the plaintext value.
- **Decision:** Unwrap the version's existing DEK using the historical KEK, re-wrap that same DEK with the active KEK, persist `(WrappedDek, KekId, RewrappedAtUtc)`, and return the decrypted plaintext.
- **Consequences:** Standard envelope encryption: fast, avoids mutating `SecretVersion.Ciphertext`, and keeps version payload immutable. Historical KEKs must never be deleted from the KEK store.

### ADR-003: Hierarchical Secrets with Integer Versions and Soft-Delete
- **Context:** Future `DotVault.Client` (`ConfigurationBuilder` sections like `/` and `/ConnectionStrings`) and `DotVault.Cli` organize secrets by Context, Environment, Path, and Key, while Azure Key Vault-style auditing and recovery require history and soft-delete.
- **Decision:** Model `VaultContext -> Secret(Environment, Path, Key) -> SecretVersion(1, 2, 3...)` with arbitrary validated Environment strings, `DeletedAtUtc` soft-delete, `recover`, and admin-only `purge` (requiring prior soft-delete).
- **Consequences:** Clean human-readable versions and safe accidental-delete recovery. Upserting a soft-deleted secret returns `409 Conflict` to prevent silent resurrection.

### ADR-004: OAuth Admin Role Plus Per-Context Client ID and IP Allowlist
- **Context:** Management actions (creating contexts, registering clients, pushing/deleting secrets) need administrative authority, while self-hosted runtime apps need tightly scoped read access to their own context from known hosts.
- **Decision:** Validate all tokens via OIDC discovery/JWKS; require configurable `AdminRole` (default `dotvault.Admin` from `RolesClaim`) for management; allow runtime reads for `AdminRole` OR a registered `(Context, ClientId)` (`azp` / `client_id`) whose caller IP matches `AllowedIpRanges`.
- **Consequences:** Enables fine-grained per-app runtime access without requiring per-context OAuth roles in the IdP. Requires careful `ForwardedHeaders` configuration behind reverse proxies.

### ADR-005: No Repository Pattern
- **Context:** EF Core's `DbContext` already implements unit-of-work and repository semantics; wrapping it in custom repository interfaces adds boilerplate and hides EF query capabilities.
- **Decision:** Inject `DotVault.Server.Data.Persistence.DotVaultDbContext` directly and organize queries/commands as static extension methods (`DotVaultDbContextQueries`, `DotVaultDbContextCommands`). Use delegates or `FakeItEasy` where unit-testing logic that calls persistence.
- **Consequences:** Less indirection and faster comprehension; I/O behavior is verified primarily through SQLite-backed `WebApplicationFactory<Program>` integration/E2E tests.

### ADR-006: Manual EF Core Migrations with Dual-Provider Contexts
- **Context:** Server must support both SQLite and SQL Server without auto-migrating production databases on startup, and EF Core cannot safely share a single `ModelSnapshot` across both providers.
- **Decision:** No startup `Database.MigrateAsync()` in Normal Mode (note ADR-011's narrow onboarding exception for creating a brand-new, non-existent SQLite `.db` file). Provide `SqliteDotVaultDbContext` and `SqlServerDotVaultDbContext` inheriting from `DotVaultDbContext` with separate migration directories; map DI `DotVaultDbContext` to the configured provider context at runtime.
  ```powershell
  # SQLite
  dotnet ef migrations add <Name> --project src/DotVault.Server --context SqliteDotVaultDbContext --output-dir Data/Persistence/Migrations/Sqlite
  dotnet ef database update --project src/DotVault.Server --context SqliteDotVaultDbContext

  # SQL Server
  dotnet ef migrations add <Name> --project src/DotVault.Server --context SqlServerDotVaultDbContext --output-dir Data/Persistence/Migrations/SqlServer
  dotnet ef database update --project src/DotVault.Server --context SqlServerDotVaultDbContext
  ```
- **Consequences:** Operators control schema upgrades explicitly via `dotnet ef database update`; dual-provider migrations stay clean and collision-free.

### ADR-007: Internal `.env` and Placeholder Expander
- **Context:** Startup must load `.env` and `.env.{EnvironmentName}` and expand `${VAR}` / `${VAR:-default}` across configuration values without adding unnecessary OSS packages. Local `dotnet run` workflows for both `DotVault.Server` and `DotVault.Cli` also benefit from picking up the repository-root `.env` without weakening Production/Release isolation.
- **Decision:** Implement minimal, unit-tested `DotEnvLoader` and `PlaceholderExpander` directly in `DotVault.Server`, plus a shared `DevelopmentDotEnvBootstrap` in `DotVault.Cli.Core` (used by `DotVault.Server` and `DotVault.Cli`). Configuration precedence (low to high) is a contract: `appsettings.json` < `appsettings.{Environment}.json` < `.env` < `.env.{Environment}` < process env vars; custom config root is resolved from `DOTVAULT_SERVER_{ENVIRONMENT}_CONFIGURATION`; any unresolved `${VAR}` without a `:-default` fails fast at startup. Strictly when compiled in `Debug` (`#if DEBUG`) **and** running in `Development` (`ASPNETCORE_ENVIRONMENT` / `DOTNET_ENVIRONMENT`; default remains fail-closed `Production`), `DevelopmentDotEnvBootstrap` walks upward for `DotVault.slnx` and merges `.env` / `.env.Development` across `[workspaceRoot, baseDirectory, currentDirectory, configuredDirectory]` into unset process environment variables (so project/config `.env` files override repo-root `.env` and real process env vars always win). Both `DotVault.Server.csproj` and `DotVault.Cli.csproj` copy project-local `.env`/`.env.Development` to `$(TargetDir)` only in `Debug` builds (`CopyProjectEnvironmentFiles`), and `DotVault.Cli/Properties/launchSettings.json` sets `DOTNET_ENVIRONMENT=Development` for `dotnet run`.
- **Consequences:** Zero external dependency overhead, full control over fail-fast missing-variable diagnostics and precedence rules, seamless `dotnet run` ergonomics for both server and CLI against repo-root `.env`, and compile-time + runtime fail-closed isolation in `Release` and non-`Development` environments.

### ADR-008: Approved OSS Package Baseline
- **Context:** All third-party OSS packages require user approval and must use MIT, BSD, Apache-2.0, or LGPL licenses.
- **Decision:** Approved initial package set:
  - `DotVault.Cli.Core`: `System.CommandLine` `3.0.1` (MIT), `Microsoft.Extensions.DependencyInjection.Abstractions` `10.0.14` (MIT).
  - `DotVault.Cli`: `Microsoft.Extensions.DependencyInjection` `10.0.14` (MIT), `System.Security.Cryptography.ProtectedData` `10.0.13` (MIT).
  - `DotVault.Cli.Tests`: `Microsoft.NET.Test.Sdk` (MIT), `xunit` (Apache-2.0), `xunit.runner.visualstudio` (Apache-2.0), `Microsoft.AspNetCore.Mvc.Testing` (MIT).
  - `DotVault.Server`: `Microsoft.EntityFrameworkCore.Sqlite` (MIT), `Microsoft.EntityFrameworkCore.SqlServer` (MIT), `Microsoft.EntityFrameworkCore.Design` (MIT, `PrivateAssets="all"`), `Microsoft.AspNetCore.Authentication.JwtBearer` (MIT), `System.Security.Cryptography.ProtectedData` (MIT), `System.Security.Cryptography.Pkcs` `10.0.15` (MIT — explicit transitive security pin resolving NU1902/NU1903 from `Microsoft.Data.SqlClient`).
  - `DotVault.Server.Tests`: `Microsoft.NET.Test.Sdk` (MIT), `xunit` (Apache-2.0), `xunit.runner.visualstudio` (Apache-2.0), `FakeItEasy` (Apache-2.0), `Microsoft.AspNetCore.Mvc.Testing` (MIT).
  - `DotVault.Client`: `System.Text.Json` `8.0.5` (MIT, `net472` only), `Microsoft.NETFramework.ReferenceAssemblies.net472` `1.0.3` (MIT, `PrivateAssets="all"`, `net472` only), `Microsoft.Extensions.Configuration` `8.0.0` (MIT, `net8.0` only), `Microsoft.Extensions.DependencyInjection.Abstractions` `8.0.0` (MIT, `net8.0` only).
  - `DotVault.Client.Tests`: `Microsoft.NET.Test.Sdk` (MIT), `xunit` (Apache-2.0), `xunit.runner.visualstudio` (Apache-2.0), plus `FakeItEasy` (Apache-2.0) and `Microsoft.AspNetCore.Mvc.Testing` (MIT) on `net10.0`, and `Microsoft.NETFramework.ReferenceAssemblies.net472` (MIT, `PrivateAssets="all"`) on `net472`.
  - `DotVault.UI.OnBoarding`: `vite` (MIT, devDependency), `typescript` (Apache-2.0, devDependency), Bulma CSS `1.0.4` (MIT via jsDelivr CDN with SRI SHA-384 hash).
- **Consequences:** Any package outside this list requires explicit user approval before being added to any `.csproj` or `package.json`.

### ADR-009: `Infisical.Sdk`-Inspired Client SDK with `DotVaultException` and Zero-Dependency Retry
- **Context:** `DotVault.Client` must serve both legacy `.NET Framework 4.7.2+` (`web.config`/`app.config`) and modern `.NET 8+` consumers with minimal dependencies and an intuitive initialization pattern modeled on `Infisical.Sdk`.
- **Decision:** Multi-target `net472;net8.0` in a single dependency-leaf project. Expose `DotVaultClientSettingsBuilder` -> `DotVaultClient` -> `.Auth()` / `.Secrets()` (runtime reads only), throw structured `DotVaultException` at the public boundary (while keeping internal `ClientResult<T>` for parsing/validation), and implement a built-in transient retry loop (`408`/`429` honoring `Retry-After`/`5xx`/network; single forced refresh on `401`; never retrying `400`/`403`/`404`/`409`) instead of taking a Polly dependency.
- **Consequences:** Familiar ergonomic SDK surface with tiny dependency footprint and safe fail-fast behavior on auth/not-found errors.

### ADR-010: Environment-Gated Local Secrets File Mode
- **Context:** Local developers need to run apps offline using a local `secrets.json` file without calling a live `DotVault.Server` or OAuth IdP, while production and staging deployments must never be bypassed by stray environment variables.
- **Decision:** Honor `DV_{CONTEXT_NAME}_{ENVIRONMENT_NAME}_LOCAL_SECRETS` (or `DV_{CONTEXT_NAME}_LOCAL_SECRETS` when environment is empty, sanitized via `UPPER_SNAKE`) **only** when the resolved `EnvironmentName` is `<empty>`, `Local`, or `Development` (case-insensitive). Completely ignore it for `Staging`, `Production`, or any other environment name.
- **Consequences:** Seamless zero-code offline local workflows (`LoginAsync` becomes a no-op, `AddDotVault` polling detects file edits) with a strict fail-closed guard outside local/dev environments.

### ADR-011: Isolated First-Run Onboarding with One-Time Setup Token and Narrow ACLs
- **Context:** Self-hosted servers need a simple first-run onboarding UX without exposing an unauthenticated setup-race takeover window, re-opening setup on broken config, or shipping a separate web host.
- **Decision:** Enter Onboarding Mode only when `.env.{EnvironmentName}` is absent, `DOTVAULT_INITIALIZED` is not `true`, and required startup settings are absent. Mount a strictly isolated host pipeline serving `/api/onboarding/*` and the Vite-built Vanilla TS SPA from `wwwroot/onboarding` (built automatically in Release builds). Guard all probes/mutations with a 256-bit one-time setup token (`X-DotVault-Setup-Token`, written to narrow-ACL `.onboarding-token` or supplied via `DOTVAULT_ONBOARDING_TOKEN`, per-IP 5-attempt lockout). Require pre-migrated DB for SQL Server and existing SQLite files (preserving ADR-006 on normal startup and upgrades), while implicitly creating and migrating a brand-new non-existent SQLite `.db` file during Step 5 initialization, write `.env.{EnvironmentName}` (including `DOTVAULT_INITIALIZED=true`) atomically via `RestrictedFileWriter` (protected Windows NTFS ACLs for current process identity, `BUILTIN\Administrators`, and `NT AUTHORITY\SYSTEM`; `0600` on Unix), delete `.onboarding-token`, and schedule `IHostApplicationLifetime.StopApplication()` after flushing `200 OK` so IIS/supervisors cold-start Normal Mode on the next request. In Normal Mode, onboarding routes/assets are never registered (`404`).
- **Consequences:** Single-deployment onboarding with strong protection against setup takeover, zero exposure post-setup, and seamless headless/CI bypass.

### ADR-012: Dual Admin Authorization (`AdminRole` OR `AdminClient` + IP)
- **Context:** Some self-hosted OAuth/OIDC IdPs or M2M client-credentials flows do not easily issue custom `roles` claims, and first-run onboarding needs to bootstrap a specific initial administrator OAuth client ID.
- **Decision:** Add an `AdminClients` table (`OAuthClientId`, required `AllowedIpRanges` CIDR, `Description?`) managed via `/api/v1/admin-clients` and seeded during onboarding. Evaluate admin authority through a single `AdminAccessEvaluator` (`AdminRole` claim OR registered `AdminClient` whose `AllowedIpRanges` matches the caller IP) used by both the `DotVaultAdmin` authorization policy and `SecretReadAccessFilter`.
- **Consequences:** Operators can administer DotVault via either IdP role claims or IP-restricted M2M admin clients, with self-lockout protection preventing the last `AdminClient` from deleting itself without `AdminRole`.

### ADR-013: IIS Pre-Onboarding CLI, Provider Locking, and Fail-Fast Schema Gate
- **Context:** On IIS hosts receiving compiled binaries, there is no `.NET SDK`, no `dotnet-ef`, and no source tree, while least-privilege security requires separating the DevOps principal (DDL rights for EF Core migrations) from the IIS AppPool / runtime SQL Server login (DML-only rights). Additionally, Normal Mode should fail fast rather than serve runtime SQL errors if a deployment has unapplied or incompatible migrations.
- **Decision:** Extract a reusable `System.CommandLine` (`3.0.1`) command infrastructure into `src/DotVault.Cli.Core` (shared by `DotVault.Server` and `DotVault.Cli`). Add dual-mode CLI dispatch in `DotVault.Server/Program.cs` exposing `prepare` (generates narrow-ACL temporary `.env`), `install` (validates paths, applies DDL migrations, verifies optional runtime DML connectivity and mandatory OIDC discovery/JWKS, writes non-secret `.dotvault-prepared.json` inheriting DevOps-hardened directory ACLs for `IIS AppPool`, and auto-deletes the temporary `.env`), and `database migrate` (Day-2 DDL upgrades). In Onboarding Mode, allow **only `Sqlite`** when unprepared (fail-closed UI + API), and **lock** to the prepared provider (`SqlServer`) with non-secret pre-fills when prepared. In Normal Mode, register `DatabaseSchemaVerificationHostedService` to fail fast on startup if migrations are pending, unknown newer migrations exist, or the DB is unreachable.
- **Consequences:** Zero-SDK Day-0 and Day-2 IIS operations with strict DDL/DML separation, zero DDL credentials left on disk, no cross-principal NTFS lockouts, and immediate detection of schema drift on startup.

### ADR-014: Standalone Multi-Server Operator CLI (`dotvault`)
- **Context:** Operators need a standalone CLI (`dotvault.exe` / `dotvault.dll`) installed on a single workstation or CI agent capable of controlling multiple independent `DotVault.Server` instances (e.g., `dev`, `staging`, `prod`, including sub-path hosted IIS instances) without cross-instance credential leakage or referencing server/EF Core assemblies.
- **Decision:** Build `src/DotVault.Cli` (`<AssemblyName>dotvault</AssemblyName>`) strictly atop `DotVault.Cli.Core` using noun-verb command groups (`profile`, `context`, `clients`, `secrets`, `env`). Model multi-server switching via `dotvault profile` (analogous to `docker context`, avoiding collision with DotVault's `VaultContext` domain noun) storing named isolated profiles in narrow-ACL `~/.dotvault/profiles.json` (`DOTVAULT_CLI_CONFIG_DIR`) with per-profile Windows DPAPI `CurrentUser` encryption of OAuth `client_secret` values. Enforce strict target precedence (`CLI flags > DOTVAULT_* env vars > single selected profile`, supporting `--profile` and `DOTVAULT_PROFILE` without falling back across profiles), display the resolved target profile/endpoint on mutations, and separate host `DV_*` environment provisioning (`env apply`) from CLI profile configuration (`profile`) and bulk secret upload (`secrets push`).
- **Consequences:** Clean multi-server ergonomics from a single binary, zero plaintext secrets on disk (Windows) or in stdout/stderr, full compatibility with `DotVault.Client`'s `DV_*` and `secrets.json` contracts, and natural extensibility for future subcommands (`admin-clients`, single-secret lifecycle commands).

### ADR-015: Cross-Platform Master-Key KEK Provider and Self-Contained Docker Compose Dev Stack
- **Context:** `DPAPIEncodedKeyProvider` (ADR-001) ties `DotVault.Server` to Windows machines, blocking Linux hosts and container-based local development. Additionally, developers need a clone-to-CLI self-contained stack with real HTTPS, SQL Server, and OIDC without TLS bypasses or weakening fail-closed server startup invariants (ADR-006, ADR-013).
- **Decision:** Extract shared SQLite KEK storage and 90-day concurrency-safe rotation into internal `SqliteKekStore` and add a zero-dependency cross-platform `MasterKeyEncodedKeyProvider` (`DotVault.KeyManagement.MasterKeyEncodedKeyProvider,DotVault.Server`) that protects each 256-bit KEK row in `.keys/keks.db` with AES-256-GCM (`EnvelopeCipher`) using a 256-bit master key from either `DOTVAULT_KMS_MASTER_KEY` or `DOTVAULT_KMS_MASTER_KEY_FILE` (mutually exclusive, fail-fast validated at startup) and AAD `master-kek:{kekId}`. Parameterize `appsettings.json` `KeyManagement` with `DPAPIEncodedKeyProvider` as the backwards-compatible default. Provide a multi-stage non-root `docker/DotVault.Server.Dockerfile` + `docker/dotvault-entrypoint.sh` (merging `DOTVAULT_EXTRA_CA_CERT` into `/tmp/dotvault-ca-bundle.crt` via `SSL_CERT_FILE`) and `docker-compose.yml` orchestrating `var-init`, SQL Server 2022 + idempotent DB init + `DotVault.Server database migrate`, pre-seeded `ghcr.io/navikt/mock-oauth2-server` at `/auth/`, Caddy 2 (`tls internal`, exporting only public `root.crt` to `./var/caddy/data/root.crt` while keeping `root.key` inside `0700` `/data/caddy`), and `dotvault-server` in Normal Mode with `OAUTH_REQUIRE_HTTPS_METADATA=true` and `ForwardedHeaders` restricted strictly to `dotvault_net`.
- **Consequences:** Identical envelope crypto and 90-day KEK rotation on Linux, macOS, and Windows with zero new NuGet packages; authentic HTTPS/OIDC/SQL Server local development with all runtime state isolated under gitignored `./var/`. `mock-oauth2-server` is strictly for local dev/testing (never production).
