# DotVault

Open-source (**MIT**) self-hosted alternative to Azure Key Vault for small self-hosted `.NET` applications.

DotVault runs an ASP.NET Core Minimal API server (`.NET 10`) that stores envelope-encrypted secrets (`Context / Environment / Path / Key` with immutable integer versions and soft-delete) in SQLite or SQL Server via EF Core, wraps data encryption keys (DEKs) through a pluggable Key Management Service adapter (Windows DPAPI or cross-platform AES-256-GCM Master-Key KEK store with 90-day rotation and lazy re-wrapping), caches decrypted secrets in memory, and enforces OAuth/OIDC JWT authentication with role/client admin access and per-context client/IP allowlists.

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

- **.NET 10 SDK** (Windows x64 required at runtime for `DPAPIEncodedKeyProvider`; Linux/macOS/Windows supported via `MasterKeyEncodedKeyProvider`; `.NET Framework 4.7.2` reference assemblies are restored via NuGet)
- **Node.js** (required for Release builds, which compile `src/DotVault.UI.OnBoarding` via MSBuild target `BuildOnboardingUi`)
- **Docker / Docker Compose** (optional, for the self-contained local development stack)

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
- **Local `dotnet run` (Debug + Development only):** When compiled in `Debug` and running in `Development` (`ASPNETCORE_ENVIRONMENT` or `DOTNET_ENVIRONMENT`, set automatically by `Properties/launchSettings.json` in both `DotVault.Server` and `DotVault.Cli`), both hosts walk up to `DotVault.slnx` and load `.env` / `.env.Development` from the repository root at lowest `.env` precedence before project/config `.env` files, without overwriting existing process environment variables. `Release` builds and non-`Development` environments never load repository-root `.env` files.

## Key Management Providers

`DotVault.Server` ships with two built-in `IKeyManagementProvider` implementations sharing `.keys/keks.db` and concurrency-safe 90-day KEK rotation:

| Provider (`DOTVAULT_KMS_TYPE`) | Supported OS | Configuration |
|---|---|---|
| `DotVault.KeyManagement.DPAPIEncodedKeyProvider,DotVault.Server` *(default)* | Windows | Uses Windows DPAPI (`DataProtectionScope.LocalMachine`). Optional `DOTVAULT_KMS_PATH`. |
| `DotVault.KeyManagement.MasterKeyEncodedKeyProvider,DotVault.Server` | Linux, Windows, macOS | Protects each KEK row with AES-256-GCM (AAD `master-kek:{kekId}`). Supply **either** `DOTVAULT_KMS_MASTER_KEY` (base64 32-byte key) **or** `DOTVAULT_KMS_MASTER_KEY_FILE` (path to UTF-8 file containing the base64 32-byte key) — configuring both or neither fails fast at startup. Optional `DOTVAULT_KMS_PATH`. |

Generate a 256-bit (32-byte) base64 master key:

```bash
# Linux / macOS
openssl rand -base64 32
```

```powershell
# Windows (PowerShell)
$bytes = [byte[]]::new(32)
[System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
[Convert]::ToBase64String($bytes)
```

## Wire Payload Encryption (In-Transit Defense-in-Depth)

In addition to HTTPS/TLS, `DotVault.Server`, `DotVault.Client`, and `DotVault.Cli` encrypt secret read responses and secret write payloads at the application layer (`application/vnd.dotvault.encrypted+json`, `RSA-OAEP-256+A256CBC-HS256`) with zero client/CLI key management:

- **Reads (`DotVault.Client`):** Automatically generates an ephemeral 2048-bit RSA keypair per request, sends its public JWK in `X-DotVault-Transport-Key`, decrypts the encrypted response in memory, and fails closed on plaintext responses by default (call `.AllowPlaintextTransport()` on `DotVaultClientSettingsBuilder` only if targeting an older server).
- **Writes (`DotVault.Cli`):** Automatically fetches `GET /api/v1/transport-key` from the server's in-memory auto-rotating `ServerTransportKeyRing` (`24h` rotation, `15m` grace) and encrypts `secrets push` request bodies (with automatic single refresh-and-retry on `409 UnknownTransportKey`).
- **Server configuration:**
  - `DOTVAULT_TRANSPORT_ENCRYPTION_MODE` (`Optional` default | `Required`): In `Optional` mode, encrypted reads/writes are served whenever requested (automatic for `DotVault.Client` and `DotVault.Cli`) while preserving plaintext fallback for raw HTTP callers; set `Required` to reject unencrypted secret reads/writes with `400 TransportEncryptionRequired`.
  - `DOTVAULT_TRANSPORT_KEY_ROTATION_HOURS` (default `24`) and `DOTVAULT_TRANSPORT_KEY_GRACE_MINUTES` (default `15`).

## OAuth / OIDC Setup

All `/api/v1/*` endpoints require a signed **JWT** Bearer access token (`Authorization: Bearer <token>`). `DotVault.Server` validates tokens locally via OIDC discovery and JWKS (`MapInboundClaims = false`, so standard short JWT claim names are preserved); opaque access tokens are rejected.

### Identity Provider Requirements

- **OIDC Discovery & JWKS:** The discovery document (`/.well-known/openid-configuration`) and its `jwks_uri` must be reachable from `DotVault.Server` without authentication (and without HTTP redirects during onboarding validation). Advertising `token_endpoint` is recommended for onboarding credential tests.
- **Signed JWT Access Tokens:** Access tokens must be signed with a public key published at `jwks_uri`.
- **Client Credentials Flow:** `DotVault.Client` and `DotVault.Cli` request tokens using OAuth 2.0 `client_credentials` with `client_secret_post` form fields (`grant_type=client_credentials`, `client_id`, `client_secret`, and optional `scope`). Both also accept a pre-acquired Bearer token (and `DotVault.Client` accepts a custom token provider delegate).

### Server Configuration

Configure under `DotVault:Server:Auth:OAuth` in `appsettings.json` or via `.env` / environment variables:

| Environment Variable | Config Path (`DotVault:Server:Auth:OAuth:*`) | Default | Description |
|---|---|---|---|
| `OAUTH_METADATA_ADDRESS` | `MetadataAddress` | *(required)* | Absolute URL to the OIDC discovery document (`/.well-known/openid-configuration`). |
| `OAUTH_ISSUER` | `Issuer` | *(required)* | Exact expected JWT `iss` claim (including or omitting any trailing slash). |
| `OAUTH_AUDIENCE` | `Audience` | `dotvault-server` | Expected JWT `aud` claim value. |
| `OAUTH_ROLES_CLAIM` | `RolesClaim` | `roles` | JWT claim name carrying role(s) for role-based admin authorization. |
| `OAUTH_ADMIN_ROLE` | `AdminRole` | `dotvault.Admin` | Exact role value (**case-sensitive**) granting full admin access. |
| `OAUTH_CLIENT_ID_CLAIM` | `ClientIdClaim` | *(empty)* | Optional primary JWT claim name used to resolve the OAuth client ID before falling back to `azp` / `client_id`. |
| `OAUTH_REQUIRE_HTTPS_METADATA` | `RequireHttpsMetadata` | `true` | Require HTTPS for discovery and JWKS endpoints. Keep `true` in production. |

### Expected JWT Claims

| Claim | Required | Validation / Resolution Rules |
|---|---|---|
| `iss` | Always | Must match `OAUTH_ISSUER` exactly. |
| `aud` | Always | Must contain `OAUTH_AUDIENCE` (either as a string or inside an array). |
| `exp` / `nbf` | Always | Standard JWT lifetime validation against server UTC time. |
| Roles (`OAUTH_ROLES_CLAIM`, default `roles`) | Role-based Admins | Must contain `OAUTH_ADMIN_ROLE` (default `dotvault.Admin`, **case-sensitive**). Accepts a standard JSON array (`"roles": ["dotvault.Admin"]`), repeated claims, a single string value, or a JSON-encoded string array (`"[\"dotvault.Admin\"]"`). |
| Client ID (`OAUTH_CLIENT_ID_CLAIM` -> `azp` -> `client_id`) | `AdminClient` & `ContextClient` | Resolved in order: configured `OAUTH_CLIENT_ID_CLAIM` (if set and non-empty), then `azp`, then `client_id`. Other claims (such as `appid` or `sub`) are **not** checked automatically—set `OAUTH_CLIENT_ID_CLAIM` explicitly if your IdP places the client ID there. |
| `scope` | Optional (IdP-defined) | Not enforced by `DotVault.Server`. Configure scopes on `DotVault.Client` (`DV_*_OAUTH_SCOPES`) or `DotVault.Cli` (`--scopes` / `DOTVAULT_OAUTH_SCOPES`) only if your IdP requires them to issue the expected `aud` or role claims. |

### Authorization Model

- **Admin Access** (required for `/api/v1/contexts`, `/api/v1/admin-clients`, `/api/v1/contexts/{context}/clients`, secret write/bulk-push/delete/recover/purge/versions, and cross-context secret reads):
  Granted when **either**:
  1. **Admin Role:** The token carries `OAUTH_ADMIN_ROLE` (default `dotvault.Admin`) in `OAUTH_ROLES_CLAIM` (no IP restriction), **or**
  2. **Registered `AdminClient` + IP Allowlist:** The resolved client ID is registered in `AdminClients` (seeded during onboarding or managed via `/api/v1/admin-clients`) **and** the caller IP matches its `AllowedIpRanges` (exact IPv4/IPv6 or CIDR). This enables M2M admin automation even when an IdP does not emit custom role claims.
- **Runtime Secret Reads** (`GET /api/v1/contexts/{context}/environments/{environment}/secrets`):
  Granted to any **Admin** above, **or** to a `ContextClient` registered on `{context}` whose resolved client ID matches and whose caller IP matches `AllowedIpRanges`. Unauthorized callers receive `403 Forbidden` (avoiding context-existence enumeration).
- **Reverse Proxies:** When running behind a reverse proxy, enable `DOTVAULT_FORWARDED_HEADERS_ENABLED=true` with explicit `KnownProxies` / `KnownNetworks` so IP allowlists evaluate the real client IP rather than the proxy IP (fail-closed by default).

### Example Decoded JWT Payloads

Role-based Admin token:

```json
{
  "iss": "https://idp.example.com",
  "aud": "dotvault-server",
  "azp": "dotvault-admin",
  "roles": ["dotvault.Admin"],
  "exp": 1900000000
}
```

Runtime `ContextClient` (or IP-restricted `AdminClient`) M2M token:

```json
{
  "iss": "https://idp.example.com",
  "aud": ["dotvault-server"],
  "azp": "ops-backend",
  "client_id": "ops-backend",
  "exp": 1900000000
}
```

## Docker Compose Local Development

Run a self-contained HTTPS dev stack (SQL Server 2022 + EF Core schema migration + pre-seeded `mock-oauth2-server` at `/auth/` + Caddy 2 internal CA + non-root `DotVault.Server` in Normal Mode) with all persistent runtime data isolated under gitignored `./var/`:

1. **Create `.env` from `.env.example`** and set a strong `MSSQL_SA_PASSWORD` and a generated `DOTVAULT_KMS_MASTER_KEY`:
   ```bash
   cp .env.example .env
   # Edit .env and set MSSQL_SA_PASSWORD and DOTVAULT_KMS_MASTER_KEY (openssl rand -base64 32)
   ```
2. **Add the dev hostname to your hosts file** (`/etc/hosts` on Linux/WSL2, and `C:\Windows\System32\drivers\etc\hosts` if testing from Windows):
   ```text
   127.0.0.1 dotvault.dev.greenova.de
   ```
3. **Build and start the stack:**
   ```bash
   docker compose build
   docker compose up -d
   ```
   Startup runs automatically in order: `var-init` -> `sqlserver` -> `sqlserver-db-init` -> `dotvault-init` (`database migrate`) + `oidc` + `caddy` -> `dotvault-server`.
4. **Trust Caddy's generated local Root CA** (exported with read-only public permissions to `./var/caddy/data/root.crt`; private key remains protected in `./var/caddy/data/caddy/`):
   ```bash
   # Ubuntu / Debian / WSL2 Linux
   sudo cp ./var/caddy/data/root.crt /usr/local/share/ca-certificates/dotvault-caddy-local.crt
   sudo update-ca-certificates
   ```
   ```powershell
   # Windows (Elevated PowerShell)
   certutil -addstore -f "ROOT" .\var\caddy\data\root.crt
   ```
5. **Verify and connect with `dotvault` CLI:**
   ```bash
   curl https://dotvault.dev.greenova.de/health
   curl https://dotvault.dev.greenova.de/auth/.well-known/openid-configuration

   dotvault profile set dev \
     --endpoint https://dotvault.dev.greenova.de \
     --token-url https://dotvault.dev.greenova.de/auth/token \
     --client-id dotvault-admin --client-secret dev-secret --default
   dotvault profile test
   ```
   - `client_id=dotvault-admin` (or scope `dotvault.admin`) receives `roles: ["dotvault.Admin"]` for immediate Admin CLI access.
   - Any other `client_id` using `client_credentials` receives a non-admin token (`azp: <client_id>`) so you can register it with `dotvault clients add` and test `ContextClient` + IP allowlist rules.
   - **Dev-only warning:** `mock-oauth2-server` accepts any non-empty `client_secret` by design and must never be used in production.
   - To wipe all local runtime data cleanly: `docker compose down && rm -rf ./var`.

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

# 3. Push secrets from secrets.json (copy secrets.json.example as a template) or .env (--dry-run validates without sending or printing values)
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
- [Architectural Decision Log](.docs/decisions.md) — ADRs (`ADR-001`–`ADR-015`), config precedence, migration strategy, and approved OSS package list.
- [Coding Standards & Testing Guide](.docs/code-style.md) — CQS/SRP, 20-line method cap, `Result<T>`/`Error` pattern, `DotVaultDbContext` extensions, security checklist, and testing strategy.

## License

MIT
