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
- **Decision:** Validate all tokens via OIDC discovery/JWKS; require configurable `AdminRole` (default `dotvault.admin` from `RolesClaim`) for management; allow runtime reads for `AdminRole` OR a registered `(Context, ClientId)` (`azp` / `client_id`) whose caller IP matches `AllowedIpRanges`.
- **Consequences:** Enables fine-grained per-app runtime access without requiring per-context OAuth roles in the IdP. Requires careful `ForwardedHeaders` configuration behind reverse proxies.

### ADR-005: No Repository Pattern
- **Context:** EF Core's `DbContext` already implements unit-of-work and repository semantics; wrapping it in custom repository interfaces adds boilerplate and hides EF query capabilities.
- **Decision:** Inject `DotVault.Server.Data.Persistence.DotVaultDbContext` directly and organize queries/commands as static extension methods (`DotVaultDbContextQueries`, `DotVaultDbContextCommands`). Use delegates or `FakeItEasy` where unit-testing logic that calls persistence.
- **Consequences:** Less indirection and faster comprehension; I/O behavior is verified primarily through SQLite-backed `WebApplicationFactory<Program>` integration/E2E tests.

### ADR-006: Manual EF Core Migrations with Dual-Provider Contexts
- **Context:** Server must support both SQLite and SQL Server without auto-migrating production databases on startup, and EF Core cannot safely share a single `ModelSnapshot` across both providers.
- **Decision:** No startup `Database.MigrateAsync()`. Provide `SqliteDotVaultDbContext` and `SqlServerDotVaultDbContext` inheriting from `DotVaultDbContext` with separate migration directories; map DI `DotVaultDbContext` to the configured provider context at runtime.
- **Consequences:** Operators control schema upgrades explicitly via `dotnet ef database update`; dual-provider migrations stay clean and collision-free.

### ADR-007: Internal `.env` and Placeholder Expander
- **Context:** Startup must load `.env` and `.env.{EnvironmentName}` and expand `${VAR}` / `${VAR:-default}` across configuration values without adding unnecessary OSS packages.
- **Decision:** Implement minimal, unit-tested `DotEnvLoader` and `PlaceholderExpander` directly in `DotVault.Server`.
- **Consequences:** Zero external dependency overhead, full control over fail-fast missing-variable diagnostics and precedence rules.

### ADR-008: Approved OSS Package Baseline
- **Context:** All third-party OSS packages require user approval and must use MIT, BSD, Apache-2.0, or LGPL licenses.
- **Decision:** Approved initial package set:
  - `DotVault.Server`: `Microsoft.EntityFrameworkCore.Sqlite` (MIT), `Microsoft.EntityFrameworkCore.SqlServer` (MIT), `Microsoft.EntityFrameworkCore.Design` (MIT, `PrivateAssets="all"`), `Microsoft.AspNetCore.Authentication.JwtBearer` (MIT), `System.Security.Cryptography.ProtectedData` (MIT), `System.Security.Cryptography.Pkcs` `10.0.15` (MIT — explicit transitive security pin resolving NU1902/NU1903 from `Microsoft.Data.SqlClient`).
  - `DotVault.Server.Tests`: `Microsoft.NET.Test.Sdk` (MIT), `xunit` (Apache-2.0), `xunit.runner.visualstudio` (Apache-2.0), `FakeItEasy` (Apache-2.0), `Microsoft.AspNetCore.Mvc.Testing` (MIT).
  - `DotVault.Client`: `System.Text.Json` `8.0.5` (MIT, `net472` only), `Microsoft.NETFramework.ReferenceAssemblies.net472` `1.0.3` (MIT, `PrivateAssets="all"`, `net472` only), `Microsoft.Extensions.Configuration` `8.0.0` (MIT, `net8.0` only), `Microsoft.Extensions.DependencyInjection.Abstractions` `8.0.0` (MIT, `net8.0` only).
  - `DotVault.Client.Tests`: `Microsoft.NET.Test.Sdk` (MIT), `xunit` (Apache-2.0), `xunit.runner.visualstudio` (Apache-2.0), plus `FakeItEasy` (Apache-2.0) and `Microsoft.AspNetCore.Mvc.Testing` (MIT) on `net10.0`, and `Microsoft.NETFramework.ReferenceAssemblies.net472` (MIT, `PrivateAssets="all"`) on `net472`.
- **Consequences:** Any package outside this list requires explicit user approval before being added to any `.csproj`.

### ADR-009: `Infisical.Sdk`-Inspired Client SDK with `DotVaultException` and Zero-Dependency Retry
- **Context:** `DotVault.Client` must serve both legacy `.NET Framework 4.7.2+` (`web.config`/`app.config`) and modern `.NET 8+` consumers with minimal dependencies and an intuitive initialization pattern modeled on `Infisical.Sdk`.
- **Decision:** Multi-target `net472;net8.0` in a single dependency-leaf project. Expose `DotVaultClientSettingsBuilder` -> `DotVaultClient` -> `.Auth()` / `.Secrets()` (runtime reads only), throw structured `DotVaultException` at the public boundary (while keeping internal `ClientResult<T>` for parsing/validation), and implement a built-in transient retry loop (`408`/`429` honoring `Retry-After`/`5xx`/network; single forced refresh on `401`; never retrying `400`/`403`/`404`/`409`) instead of taking a Polly dependency.
- **Consequences:** Familiar ergonomic SDK surface with tiny dependency footprint and safe fail-fast behavior on auth/not-found errors.

### ADR-010: Environment-Gated Local Secrets File Mode
- **Context:** Local developers need to run apps offline using a local `secrets.json` file without calling a live `DotVault.Server` or OAuth IdP, while production and staging deployments must never be bypassed by stray environment variables.
- **Decision:** Honor `DV_{CONTEXT_NAME}_{ENVIRONMENT_NAME}_LOCAL_SECRETS` (or `DV_{CONTEXT_NAME}_LOCAL_SECRETS` when environment is empty, sanitized via `UPPER_SNAKE`) **only** when the resolved `EnvironmentName` is `<empty>`, `Local`, or `Development` (case-insensitive). Completely ignore it for `Staging`, `Production`, or any other environment name.
- **Consequences:** Seamless zero-code offline local workflows (`LoginAsync` becomes a no-op, `AddDotVault` polling detects file edits) with a strict fail-closed guard outside local/dev environments.
