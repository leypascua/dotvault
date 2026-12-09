# DotVault

Open-source (**MIT**) self-hosted alternative to Azure Key Vault for small self-hosted `.NET` applications.

DotVault runs an ASP.NET Core Minimal API server (`.NET 10`) that stores envelope-encrypted secrets (`Context / Environment / Path / Key` with immutable integer versions and soft-delete) in SQLite or SQL Server via EF Core, wraps data encryption keys (DEKs) through a pluggable Key Management Service adapter (Windows DPAPI + SQLite KEK store with 90-day rotation and lazy re-wrapping), caches decrypted secrets in memory, and enforces OAuth/OIDC JWT authentication with role/client admin access and per-context client/IP allowlists.

## Solution & Projects

Solution file: `DotVault.slnx`

| Project | Target | Status | Role |
|---|---|---|---|
| `src/DotVault.Server` | `net10.0` | Implemented | Minimal API host, layered config bootstrap, EF Core persistence (`Contexts`, `ContextClients`, `AdminClients`, `Secrets`, `SecretVersions`), AES-256-GCM envelope crypto, Windows DPAPI KEK store, OAuth/OIDC + IP allowlist auth, memory cache, `/api/v1` endpoints, and isolated first-run onboarding pipeline. |
| `src/DotVault.UI.OnBoarding` | Vite + TS | Implemented | Zero-framework Vanilla TypeScript + Bulma CSS (CDN w/ SRI) 6-step first-run onboarding SPA (diagnostics, admin client, optional first context/clients, `DotVault.Client` Quick Start snippet) compiled into `src/DotVault.Server/wwwroot/onboarding` on Release builds. |
| `src/DotVault.Client` | `net472;net8.0` | Implemented | Dependency-leaf runtime read SDK (`Infisical.Sdk`-inspired builder, OAuth auto-refresh, `DV_*` & local secrets mode, opt-in cache, zero-dep transient retry), `.NET Framework` `DotVaultConfigurationBuilder`, and `.NET 8+` `AddDotVault(...)` / `AddDotVaultClient(...)`. |
| `src/DotVault.Cli` | `net10.0` | Deferred | Scaffolded operator CLI (`context`, `clients`, `secrets push`, `config`). |
| `tests/DotVault.Server.Tests` | `net10.0` | Active | Unit + `WebApplicationFactory<Program>` integration/E2E suite for `DotVault.Server` (including onboarding, sub-path/proxy hosting, diagnostics, NTFS ACLs, and `AdminClient` auth). |
| `tests/DotVault.Client.Tests` | `net472;net10.0` | Active | Unit, native `.NET Framework` `ConfigurationBuilder`, modern `IConfigurationProvider`/DI, and live `DotVault.Server` E2E tests. |

## Prerequisites, Build & Test

- **.NET 10 SDK** (Windows x64 required at runtime for `DPAPIEncodedKeyProvider`; `.NET Framework 4.7.2` reference assemblies are restored via NuGet)
- **Node.js** (required for Release builds, which compile `src/DotVault.UI.OnBoarding` via MSBuild target `BuildOnboardingUi`)

From repository root:

```powershell
dotnet build DotVault.slnx -c Release
dotnet test DotVault.slnx -c Release --no-build
```

- Pass `-p:SkipOnboardingUiBuild=true` to bypass rebuilding `src/DotVault.UI.OnBoarding` when working exclusively on C#.
- Repo-local `nuget.config` pins NuGet restore exclusively to `nuget.org` so restores remain deterministic regardless of machine-level private feeds.

## Configuration Precedence

`DotVault.Server` loads configuration in the following order (low to high):

1. `appsettings.json`
2. `appsettings.{Environment}.json`
3. `.env`
4. `.env.{Environment}`
5. Process environment variables

- Set `DOTVAULT_SERVER_{ENVIRONMENT}_CONFIGURATION` to override the directory containing `.env*` and `appsettings.*.json`.
- Any `${VAR}` placeholder in configuration values is expanded at startup (`${VAR:-default}` supplies a fallback); unresolved placeholders without a default **fail fast** at startup.

## First-Run Onboarding & Sub-Path Hosting

When `.env.{Environment}` is absent, `DOTVAULT_INITIALIZED` is not `true`, and required startup settings are unset, `DotVault.Server` boots in an isolated **Onboarding Mode**:

- Visit `/` (redirects to `/onboarding/`) and enter the one-time 256-bit setup token written to `.onboarding-token` (narrow NTFS ACL / `0600`) or supplied via `DOTVAULT_ONBOARDING_TOKEN`.
- For SQLite, if the target `.db` file does not yet exist, onboarding creates and migrates it automatically; existing SQLite databases and SQL Server always require pre-applied CLI migrations.
- On completion, onboarding writes `.env.{Environment}` (including `DOTVAULT_INITIALIZED=true`), deletes `.onboarding-token`, and triggers graceful shutdown so IIS/supervisors cold-start Normal Mode on the next request. In Normal Mode, onboarding routes and static assets are never mounted (`404`).
- **Sub-path hosting** (e.g., `https://stage.host.com/DotVault` under IIS Virtual Applications or reverse proxies): configure `DOTVAULT_PATH_BASE` (`DotVault:Server:PathBase` / `ASPNETCORE_PATHBASE`) or enable `ForwardedHeaders` (`DOTVAULT_FORWARDED_HEADERS_ENABLED=true`) with explicit `KnownProxies`/`KnownNetworks` so `X-Forwarded-For`, `X-Forwarded-Proto`, and `X-Forwarded-Prefix` are honored fail-closed.

## EF Core Migrations (Manual CLI)

Normal server startup **never** auto-migrates the main database (by contrast, `DPAPIEncodedKeyProvider` auto-provisions `.keys/keks.db` and an initial active KEK on launch). Apply EF Core migrations explicitly using the thin provider-specific migration contexts (`SqliteDotVaultDbContext`, `SqlServerDotVaultDbContext`):

```powershell
# SQLite
dotnet ef migrations add <Name> --project src/DotVault.Server --context SqliteDotVaultDbContext --output-dir Data/Persistence/Migrations/Sqlite
dotnet ef database update --project src/DotVault.Server --context SqliteDotVaultDbContext

# SQL Server
dotnet ef migrations add <Name> --project src/DotVault.Server --context SqlServerDotVaultDbContext --output-dir Data/Persistence/Migrations/SqlServer
dotnet ef database update --project src/DotVault.Server --context SqlServerDotVaultDbContext
```

## Documentation (`.docs/`)

Authoritative design and contributor documentation lives in [`.docs/README.md`](.docs/README.md):

- [Domain Ontology & Glossary](.docs/domain-ontology.md) — Core entities, secret/KEK lifecycles, input normalization, envelope wire layout, and KMS reflection contract.
- [Features & Known Challenges](.docs/features-and-challenges.md) — Milestone status matrix and technical mitigations (DPAPI, dual migrations, cache vs KEK expiry, sub-path/proxy hosting, `.NET Framework 4.7.2`).
- [Architectural Decision Log](.docs/decisions.md) — ADRs (`ADR-001`–`ADR-012`), config precedence, migration strategy, and approved OSS package list.
- [Coding Standards & Testing Guide](.docs/code-style.md) — CQS/SRP, 20-line method cap, `Result<T>`/`Error` pattern, `DotVaultDbContext` extensions, security checklist, and testing strategy.

## License

MIT
