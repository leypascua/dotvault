# DotVault

Open-source (**MIT**) self-hosted alternative to Azure Key Vault for small self-hosted `.NET` applications.

DotVault runs an ASP.NET Core Minimal API server (`.NET 10`) that stores envelope-encrypted secrets (`Context / Environment / Path / Key` with immutable integer versions and soft-delete) in SQLite or SQL Server via EF Core, wraps data encryption keys (DEKs) through a pluggable Key Management Service adapter (Windows DPAPI + SQLite KEK store with 90-day rotation and lazy re-wrapping), caches decrypted secrets in memory, and enforces OAuth/OIDC JWT authentication with role/client admin access and per-context client/IP allowlists.

## Solution & Projects

Solution file: `DotVault.slnx`

| Project | Target | Status | Role |
|---|---|---|---|
| `src/DotVault.Cli.Core` | `net10.0` | Implemented | Reusable `System.CommandLine` (`3.0.1`) command builder, DI discovery, output abstraction, and dual-mode dispatcher shared by `DotVault.Server` and `DotVault.Cli`. |
| `src/DotVault.Server` | `net10.0` | Implemented | Minimal API host, layered config bootstrap, EF Core persistence (`Contexts`, `ContextClients`, `AdminClients`, `Secrets`, `SecretVersions`), fail-fast startup schema verification, AES-256-GCM envelope crypto, Windows DPAPI KEK store, OAuth/OIDC + IP allowlist auth, memory cache, `/api/v1` endpoints, isolated first-run onboarding pipeline, and `prepare` / `install` / `database migrate` CLI subcommands. |
| `src/DotVault.UI.OnBoarding` | Vite + TS | Implemented | Zero-framework Vanilla TypeScript + Bulma CSS (CDN w/ SRI) 6-step first-run onboarding SPA (provider lock, diagnostics, admin client, optional first context/clients, `DotVault.Client` Quick Start snippet) compiled into `src/DotVault.Server/wwwroot/onboarding` on Release builds. |
| `src/DotVault.Client` | `net472;net8.0` | Implemented | Dependency-leaf runtime read SDK (`Infisical.Sdk`-inspired builder, OAuth auto-refresh, `DV_*` & local secrets mode, opt-in cache, zero-dep transient retry), `.NET Framework` `DotVaultConfigurationBuilder`, and `.NET 8+` `AddDotVault(...)` / `AddDotVaultClient(...)`. |
| `src/DotVault.Cli` | `net10.0` | Implemented | Standalone operator CLI (`dotvault.exe` / `dotvault.dll`) reusing `DotVault.Cli.Core`: multi-server `profile` management (DPAPI `CurrentUser` + narrow ACLs), `context` CRUD, `clients` CRUD, `secrets push` (`secrets.json` & `.env`), and `env apply` (`DV_*` provisioning / script export). |
| `tests/DotVault.Server.Tests` | `net10.0` | Active | Unit + `WebApplicationFactory<Program>` integration/E2E suite for `DotVault.Server` (including onboarding, sub-path/proxy hosting, diagnostics, NTFS ACLs, and `AdminClient` auth). |
| `tests/DotVault.Client.Tests` | `net472;net10.0` | Active | Unit, native `.NET Framework` `ConfigurationBuilder`, modern `IConfigurationProvider`/DI, and live `DotVault.Server` E2E tests. |
| `tests/DotVault.Cli.Tests` | `net10.0` | Active | Unit + multi-server `WebApplicationFactory<Program>` E2E tests for `DotVault.Cli` (`dotvault`). |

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

## First-Run Onboarding, IIS Pre-Onboarding CLI & Sub-Path Hosting

When `.env.{Environment}` is absent, `DOTVAULT_INITIALIZED` is not `true`, and required startup settings are unset, `DotVault.Server` boots in an isolated **Onboarding Mode**:

- **SQLite (direct onboarding):** When interactive CLI preparation has not been run, Onboarding Mode offers **only SQLite** (fail-closed rejection of SQL Server). A non-existent `.db` file is created and migrated automatically on completion.
- **SQL Server / IIS (DDL vs. DML separation):** Before opening `/onboarding/` on an IIS host, a DevOps user with SQL Server DDL privileges (`CREATE`/`ALTER`/`DROP`) runs the built-in CLI subcommands directly from the deployed `DotVault.Server` binaries (no SDK or source required):
  ```powershell
  # 1. Generate a restricted-ACL temporary install config
  .\DotVault.Server.exe prepare --env Production --output dotvault.install.env

  # 2. Edit dotvault.install.env with config dir, DDL connection string, optional runtime check, and OIDC discovery URL

  # 3. Validate paths, apply EF Core migrations, verify optional runtime DML login & OIDC/JWKS,
  #    write non-secret .dotvault-prepared.json handoff marker, and auto-delete dotvault.install.env
  .\DotVault.Server.exe install --config dotvault.install.env
  ```
  Once prepared for `SqlServer`, Onboarding Mode **locks** Database Provider to `SqlServer`, pre-fills verified non-secret defaults, and prompts for the least-privilege runtime (DML-only) connection string.
- Visit `/` (redirects to `/onboarding/`) and enter the one-time 256-bit setup token written to `.onboarding-token` (narrow NTFS ACL / `0600`) or supplied via `DOTVAULT_ONBOARDING_TOKEN`.
- On completion, onboarding writes `.env.{Environment}` (including `DOTVAULT_INITIALIZED=true`), deletes `.onboarding-token` and `.dotvault-prepared.json`, and triggers graceful shutdown so IIS/supervisors cold-start Normal Mode on the next request. In Normal Mode, onboarding routes and static assets are never mounted (`404`).
- **Normal Mode startup schema gate:** Normal Mode verifies schema compatibility at startup (read-only `__EFMigrationsHistory` check) and fails fast if migrations are pending or if the database is ahead of the deployed binary.
- **Sub-path hosting** (e.g., `https://stage.host.com/DotVault` under IIS Virtual Applications or reverse proxies): configure `DOTVAULT_PATH_BASE` (`DotVault:Server:PathBase` / `ASPNETCORE_PATHBASE`) or enable `ForwardedHeaders` (`DOTVAULT_FORWARDED_HEADERS_ENABLED=true`) with explicit `KnownProxies`/`KnownNetworks` so `X-Forwarded-For`, `X-Forwarded-Proto`, and `X-Forwarded-Prefix` are honored fail-closed.

## Operator CLI (`dotvault`)

`src/DotVault.Cli` builds `dotvault.exe` / `dotvault.dll` to manage one or multiple `DotVault.Server` instances (e.g., `dev`, `staging`, `prod`) from a single workstation or CI runner using named profiles (similar to `docker context`):

```powershell
# 1. Register multiple server instances (supports sub-path endpoints; secrets stored with Windows DPAPI CurrentUser)
dotvault profile set staging --endpoint https://stage.host.com/DotVault --token-url https://idp.example.com/token --client-id dotvault-admin --client-secret-stdin --default
dotvault profile set prod    --endpoint https://vault.prod.internal    --token-url https://idp.prod.internal/token --client-id dotvault-admin-prod --client-secret-stdin

# Switch active default, inspect, or test connectivity/auth
dotvault profile list
dotvault profile use prod
dotvault profile test staging

# 2. Target a specific server instance per command (--profile) or per shell ($env:DOTVAULT_PROFILE)
dotvault context init GreeNova.OpsBackend --description "Operations backend" --profile staging
dotvault context list --profile staging
dotvault clients add --context GreeNova.OpsBackend --client ops-backend --ip "10.0.0.5,192.168.1.0/24" --profile staging
dotvault context show GreeNova.OpsBackend --profile staging

# 3. Push secrets from secrets.json or .env (--dry-run validates without sending or printing values)
dotvault secrets push .\secrets.json --env Staging --dry-run
dotvault secrets push .\secrets.json --env Staging --profile staging

# 4. Provision DV_* host/user environment variables (or export a PowerShell/cmd/sh script) for DotVault.Client apps
dotvault env apply --context GreeNova.OpsBackend --env Staging --source .\ops-staging.env --scope User --delete-source
dotvault env apply --context GreeNova.OpsBackend --env Production --source .\ops-prod.env --scope Machine --export powershell
```

## EF Core Migrations (Deployed Binary CLI & Design-Time)

Normal server startup **never** auto-migrates the main database (by contrast, `DPAPIEncodedKeyProvider` auto-provisions `.keys/keks.db` and an initial active KEK on launch).

For **Day-2 upgrades on deployed IIS hosts** (no SDK required, executed by a DDL-privileged principal):

```powershell
.\DotVault.Server.exe database migrate --provider SqlServer --connection "<ddl-connection-string>"
# Or using a temporary .env file deleted automatically after success:
.\DotVault.Server.exe database migrate --config migrate.env --delete-config
```

For **authoring new migrations in development** using the thin provider-specific migration contexts (`SqliteDotVaultDbContext`, `SqlServerDotVaultDbContext`):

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
