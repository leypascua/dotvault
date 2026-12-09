# AGENTS.md

**DotVault** — Open-source (MIT) self-hosted alternative to Azure Key Vault for small self-hosted apps.
An ASP.NET Core Minimal API server stores envelope-encrypted secrets (organized by `Context / Environment / Path / Key` with immutable integer versions and soft-delete) in SQLite or SQL Server via EF Core, wraps data encryption keys (DEKs) through a pluggable Key Management Service adapter (initial Windows DPAPI + SQLite KEK store with 90-day rotation and lazy re-wrapping), caches decrypted secrets in memory, and enforces OAuth/OIDC JWT authentication with role-based admin access and per-context client/IP allowlists.
**.NET 10, EF Core 10, ASP.NET Core Minimal API, xUnit, FakeItEasy.** Solution: `DotVault.slnx`.

## Start here: the knowledgebase

Authoritative, git-tracked documentation lives in **`.docs/`** (note: `specs/**` is gitignored planning scratch space, not the permanent knowledgebase). **Begin non-trivial tasks with `.docs/README.md`**, then read the relevant note:

- Index & maintenance rules — `.docs/README.md`
- Domain ontology, glossary & lifecycles — `.docs/domain-ontology.md`
- Features (status map) & known challenges — `.docs/features-and-challenges.md`
- Architectural decisions (ADRs) — `.docs/decisions.md`
- Coding standards & testing guide — `.docs/code-style.md`

## Architecture (one screen)

| Project | Target | Status | Role |
|---|---|---|---|
| `src/DotVault.Server` | `net10.0` | Implemented (Milestones 1 & 3) | Minimal API host, config bootstrap, EF Core persistence (`Contexts`, `ContextClients`, `AdminClients`, `Secrets`, `SecretVersions`), envelope crypto, DPAPI KMS adapter, dual OAuth/IP auth (`AdminRole` OR `AdminClient + IP`), memory cache, `/api/v1` endpoints, and isolated first-run onboarding pipeline. |
| `src/DotVault.UI.OnBoarding` | Vite + TS | Implemented (Milestone 3) | Zero-framework Vanilla TypeScript + Bulma CSS (CDN w/ SRI) 6-step first-run onboarding SPA (including optional first context/clients, live DB/OIDC/JWKS/credential diagnostics, and execution progress) compiled into `src/DotVault.Server/wwwroot/onboarding` on Release builds. |
| `src/DotVault.Client` | `net472;net8.0` | Implemented (Milestone 2) | Dependency-leaf runtime read SDK (`Infisical.Sdk`-inspired builder, OAuth auto-refresh, `DV_*` & local secrets mode, opt-in cache, zero-dep retry), `.NET Framework` `DotVaultConfigurationBuilder`, and `.NET 8+` `AddDotVault` / `AddDotVaultClient`. |
| `src/DotVault.Cli` | `net10.0` | Scaffolded (Deferred) | Operator CLI (`context`, `clients`, `secrets push`, `config`). |
| `tests/DotVault.Server.Tests` | `net10.0` | Active (111 passing) | Unit + `WebApplicationFactory<Program>` integration/E2E suite for `DotVault.Server` (including onboarding, sub-path/PathBase & proxy hosting, diagnostics, NTFS ACLs, and `AdminClient` auth). |
| `tests/DotVault.Client.Tests` | `net472;net10.0` | Active (61 `net472` + 65 `net10.0` passing) | Unit, native `.NET Framework` `ConfigurationBuilder`, modern `IConfigurationProvider`/DI, and live `DotVault.Server` E2E tests. |

**Invariants — do not break these:**

1. **`DotVault.Client` remains a dependency-light, `.NET Framework 4.7.x+` compatible leaf.** Never reference `DotVault.Server` or unguarded modern-only BCL APIs from `DotVault.Client`.
2. **Main DB never auto-migrates at startup.** Apply EF Core migrations explicitly via CLI. By contrast, `DPAPIEncodedKeyProvider` **does** auto-provision `.keys/keks.db` and an initial active KEK on launch.
3. **Envelope encryption format and historical KEKs are persisted data contracts.** Preserve wire layout (`[0x01][Nonce:12][Tag:16][Ciphertext:N]`) and AAD binding; **never delete expired KEKs** (they remain required to unwrap existing DEKs for lazy re-wrapping).
4. **Reflective KMS adapter type names are configuration contracts.** Keep `DotVault.KeyManagement.DPAPIEncodedKeyProvider,DotVault.Server` resolvable via `Type.GetType(...)`.
5. **Configuration precedence and fail-fast placeholders are contracts.** Precedence (low to high): `appsettings.json` < `appsettings.{Environment}.json` < `.env` < `.env.{Environment}` < process env vars; custom config root via `DOTVAULT_SERVER_{ENVIRONMENT}_CONFIGURATION`; fail fast on unresolved `${VAR}` without a `:-default`.
6. **Secret versions are immutable history; soft-delete precedes purge.** Never overwrite an existing `SecretVersion`'s `Ciphertext` (only `WrappedDek`, `KekId`, and `RewrappedAtUtc` update during lazy KEK re-wrapping). Active secrets cannot be purged; soft-deleted secrets return `409 Conflict` on upsert until recovered or purged.
7. **In-memory caching never bypasses auth and always respects KEK expiry.** Authorization and IP allowlisting run before cache reads; cache hits with a stale `KekId` or expired `KekExpiresAtUtc` must miss and trigger lazy re-wrapping; mutations invalidate O(1) via scope `CancellationChangeToken`.
8. **Authentication and IP allowlisting fail closed.** Only `GET /health` is anonymous. Non-admin runtime reads require both a registered `(Context, ClientId)` and matching IP/CIDR (`403` on failure, avoiding context-existence leaks). Ignore `X-Forwarded-For` unless `ForwardedHeaders:Enabled` with explicit `KnownProxies`/`KnownNetworks`.
9. **No repository pattern and minimal abstractions.** Use `DotVault.Server.Data.Persistence.DotVaultDbContext` directly via static `Queries`/`Commands` extension methods. Introduce interfaces only at true external boundaries (`IKeyManagementProvider`, ASP.NET Core auth).
10. **OSS package gate.** Ask explicit user approval before adding any NuGet package. Only MIT, BSD, Apache-2.0, and LGPL licenses are allowed. See `.docs/decisions.md` (ADR-008) for the currently approved list.

## Build, run, test

SDK **10.0.403** (`net10.0`, `net8.0`, `net472`, Windows x64) + Node **v24.20.0** (Release builds automatically compile `src/DotVault.UI.OnBoarding` via MSBuild `BuildOnboardingUi`; pass `-p:SkipOnboardingUiBuild=true` to bypass). Repo-local `nuget.config` pins package restore to `nuget.org`. Baseline verified **2026-12-09**: Release build **0 warnings / 0 errors**, **237 passed / 0 failed / 0 skipped** (`DotVault.Server.Tests` 111, `DotVault.Client.Tests` `net472` 61 + `net10.0` 65). From repository root:

```powershell
dotnet build DotVault.slnx -c Release
dotnet test DotVault.slnx -c Release --no-build
```

### EF Core migrations (manual CLI)

Dual-provider migrations use thin provider-specific contexts (`SqliteDotVaultDbContext`, `SqlServerDotVaultDbContext`) inheriting from `DotVaultDbContext`:

```powershell
# SQLite
dotnet ef migrations add <Name> --project src/DotVault.Server --context SqliteDotVaultDbContext --output-dir Data/Persistence/Migrations/Sqlite
dotnet ef database update --project src/DotVault.Server --context SqliteDotVaultDbContext

# SQL Server
dotnet ef migrations add <Name> --project src/DotVault.Server --context SqlServerDotVaultDbContext --output-dir Data/Persistence/Migrations/SqlServer
dotnet ef database update --project src/DotVault.Server --context SqlServerDotVaultDbContext
```

## Writing code

Optimize for clarity, locality of behavior, KISS, and YAGNI for both humans and LLMs. Full rules and examples live in `.docs/code-style.md`.

- **CQS & SRP; max 20 executable lines per method** (excluding signature, braces, and blank lines). Extract named helpers instead of commented inline phases.
- **Return `Result` / `Result<T>` + `Error` for expected failures** (validation, not found, conflict, auth/forbidden, crypto/KMS failure). Reserve exceptions strictly for unrecoverable faults (fatal startup misconfiguration, unrecoverable I/O).
- **No repository pattern.** Organize DB logic as `DotVaultDbContextQueries` and `DotVaultDbContextCommands` extension methods. Pass delegates or use `FakeItEasy` to unit-test logic without adding artificial interfaces.
- **High-value testing only.** Unit test pure logic (`.env` parsing, placeholders, normalization, IP/CIDR matching, AES-GCM crypto, cache/KEK expiry rules). Use `WebApplicationFactory<Program>` E2E tests for HTTP, DB, and DPAPI/filesystem boundaries. Skip mundane getter/setter tests.
- **Zero-warning hygiene.** Keep `<Nullable>enable</Nullable>` and `<ImplicitUsings>enable</ImplicitUsings>` clean; do not suppress warnings. Generated EF Core migrations are exempt from mechanical method-size cleanup.

## Security rules (non-negotiable)

- **Never log, trace, or include in exception or `ProblemDetails` messages:** decrypted secret values, DEKs, KEKs, DPAPI blobs, JWT tokens, connection strings, or whole configuration objects.
- **Zero plaintext key material** (`CryptographicOperations.ZeroMemory`) in `finally` blocks immediately after wrap/unwrap/encrypt/decrypt operations.
- **Never echo plaintext secret values in write/push API responses.**
- **Never read or modify local `.env`, `.env.*`, `appsettings.*.json`, or `.keys/keks.db` files unless explicitly instructed.** Tracked `appsettings.json` may be inspected for defaults. Never copy local credentials or secrets into docs or tests.
- **Fail closed everywhere.** Never weaken JWT signature/issuer/audience/lifetime checks, bypass TLS certificate validation, trust unconfigured proxy headers, or delete expired KEKs.

## Working with `.docs/`

**Update `.docs/` in the same change as code.** When a slice ships, update project/feature status in `AGENTS.md` and `.docs/features-and-challenges.md`, record non-obvious design choices in `.docs/decisions.md`, and keep `.docs/domain-ontology.md` aligned with actual entities and invariants. Link facts instead of duplicating them.

## Delegation & working agreements

- Handle focused single-area tasks directly; use `explore` for unfamiliar codebase searches and `general` for independent parallel work. Pass file paths rather than pasting large files.
- Commit or push only when explicitly asked. Preserve pre-existing changes, including untracked work.
- Never run destructive DB resets or operations against live/external environments without explicit scope.
- Verify .NET 10 / EF Core / ASP.NET Core API details against the installed SDK or Microsoft Learn rather than guessing.
