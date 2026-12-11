# DotVault

Open-source (**MIT**) self-hosted alternative to Azure Key Vault for small self-hosted `.NET` applications.

DotVault runs an ASP.NET Core Minimal API server (`.NET 10`) that stores envelope-encrypted secrets (`Context / Environment / Path / Key` with immutable integer versions and soft-delete) in SQLite or SQL Server via EF Core, wraps data encryption keys (DEKs) through a pluggable Key Management Service adapter (Windows DPAPI or cross-platform AES-256-GCM Master-Key KEK store with 90-day rotation and lazy re-wrapping), caches decrypted secrets in memory, and enforces OAuth/OIDC JWT authentication with role/client admin access and per-context client/IP allowlists.

## Solution & Projects

Solution file: `DotVault.slnx`

| Project | Target | Status | Role |
|---|---|---|---|
| `src/DotVault.Cli.Core` | `net10.0` | Implemented | Reusable `System.CommandLine` (`3.0.1`) command builder, DI discovery, output abstraction, and dual-mode dispatcher shared by `DotVault.Server` and `DotVault.Cli`. |
| `src/DotVault.Server` | `net10.0` | Implemented | Minimal API host, layered config bootstrap, EF Core persistence (`Contexts`, `ContextClients`, `AdminClients`, `Secrets`, `SecretVersions`), fail-fast startup schema verification, AES-256-GCM envelope crypto, Windows DPAPI KEK store, OAuth/OIDC + IP allowlist auth, memory cache, `/api/v1` endpoints, isolated first-run onboarding pipeline, and `prepare` / `install` / `database migrate` CLI subcommands. |
| `src/DotVault.UI.OnBoarding` | Vite + TS | Implemented | Zero-framework, zero-CDN Vanilla TypeScript + dual Light/Dark CSS 6-step first-run onboarding SPA (provider lock, diagnostics, OAuth/Bearer auth cards, admin client, optional first context/clients, one-time credential handoff, `DotVault.Client` Quick Start snippet) compiled into `src/DotVault.Server/wwwroot/onboarding` on Release builds. |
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
- See [Environment Variables](#environment-variables) for the complete list of `DOTVAULT_SERVER_*`, `DOTVAULT_CLI_*`, and `DV_*` variables across server, CLI, and client.

## Key Management Providers

`DotVault.Server` ships with two built-in `IKeyManagementProvider` implementations sharing `.keys/keks.db` and concurrency-safe 90-day KEK rotation (see [KMS Environment Variables](#key-management-kms)):

| Provider (`DOTVAULT_SERVER_KMS_TYPE`) | Supported OS | Configuration |
|---|---|---|
| `DotVault.KeyManagement.DPAPIEncodedKeyProvider,DotVault.Server` *(default)* | Windows | Uses Windows DPAPI (`DataProtectionScope.LocalMachine`). Optional `DOTVAULT_SERVER_KMS_PATH`. |
| `DotVault.KeyManagement.MasterKeyEncodedKeyProvider,DotVault.Server` | Linux, Windows, macOS | Protects each KEK row with AES-256-GCM (AAD `master-kek:{kekId}`). Supply **either** `DOTVAULT_SERVER_KMS_MASTER_KEY` (base64 32-byte key) **or** `DOTVAULT_SERVER_KMS_MASTER_KEY_FILE` (path to UTF-8 file containing the base64 32-byte key) — configuring both or neither fails fast at startup. Optional `DOTVAULT_SERVER_KMS_PATH`. |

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
- **Server configuration** (see [DotVault.Server Environment Variables](#dotvaultserver)):
  - `DOTVAULT_SERVER_TRANSPORT_ENCRYPTION_MODE` (`Optional` default | `Required`): In `Optional` mode, encrypted reads/writes are served whenever requested (automatic for `DotVault.Client` and `DotVault.Cli`) while preserving plaintext fallback for raw HTTP callers; set `Required` to reject unencrypted secret reads/writes with `400 TransportEncryptionRequired`.
  - `DOTVAULT_SERVER_TRANSPORT_KEY_ROTATION_HOURS` (default `24`) and `DOTVAULT_SERVER_TRANSPORT_KEY_GRACE_MINUTES` (default `15`).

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
| `DOTVAULT_SERVER_OAUTH_METADATA_ADDRESS` | `MetadataAddress` | *(required)* | Absolute URL to the OIDC discovery document (`/.well-known/openid-configuration`). |
| `DOTVAULT_SERVER_OAUTH_ISSUER` | `Issuer` | *(required)* | Exact expected JWT `iss` claim (including or omitting any trailing slash). |
| `DOTVAULT_SERVER_OAUTH_AUDIENCE` | `Audience` | `dotvault-server` | Expected JWT `aud` claim value. |
| `DOTVAULT_SERVER_OAUTH_ROLES_CLAIM` | `RolesClaim` | `roles` | JWT claim name carrying role(s) for role-based admin authorization. |
| `DOTVAULT_SERVER_OAUTH_ADMIN_ROLE` | `AdminRole` | `dotvault.Admin` | Exact role value (**case-sensitive**) granting full admin access. |
| `DOTVAULT_SERVER_OAUTH_CLIENT_ID_CLAIM` | `ClientIdClaim` | *(empty)* | Optional primary JWT claim name used to resolve the OAuth client ID before falling back to `azp` / `client_id`. |
| `DOTVAULT_SERVER_OAUTH_REQUIRE_HTTPS_METADATA` | `RequireHttpsMetadata` | `true` | Require HTTPS for discovery and JWKS endpoints. Keep `true` in production. |

### Expected JWT Claims

| Claim | Required | Validation / Resolution Rules |
|---|---|---|
| `iss` | Always | Must match `DOTVAULT_SERVER_OAUTH_ISSUER` exactly. |
| `aud` | Always | Must contain `DOTVAULT_SERVER_OAUTH_AUDIENCE` (either as a string or inside an array). |
| `exp` / `nbf` | Always | Standard JWT lifetime validation against server UTC time. |
| Roles (`DOTVAULT_SERVER_OAUTH_ROLES_CLAIM`, default `roles`) | Role-based Admins | Must contain `DOTVAULT_SERVER_OAUTH_ADMIN_ROLE` (default `dotvault.Admin`, **case-sensitive**). Accepts a standard JSON array (`"roles": ["dotvault.Admin"]`), repeated claims, a single string value, or a JSON-encoded string array (`"[\"dotvault.Admin\"]"`). |
| Client ID (`DOTVAULT_SERVER_OAUTH_CLIENT_ID_CLAIM` -> `azp` -> `client_id`) | `AdminClient` & `ContextClient` | Resolved in order: configured `DOTVAULT_SERVER_OAUTH_CLIENT_ID_CLAIM` (if set and non-empty), then `azp`, then `client_id`. Other claims (such as `appid` or `sub`) are **not** checked automatically—set `DOTVAULT_SERVER_OAUTH_CLIENT_ID_CLAIM` explicitly if your IdP places the client ID there. |
| `scope` | Optional (IdP-defined) | Not enforced by `DotVault.Server`. Configure scopes on `DotVault.Client` (`DV_*_OAUTH_SCOPES`) or `DotVault.Cli` (`--scopes` / `DOTVAULT_CLI_OAUTH_SCOPES`) only if your IdP requires them to issue the expected `aud` or role claims. |

### Authorization Model

- **Admin Access** (required for `/api/v1/contexts`, `/api/v1/admin-clients`, `/api/v1/contexts/{context}/clients`, secret write/bulk-push/delete/recover/purge/versions, and cross-context secret reads):
  Granted when **either**:
  1. **Admin Role:** The token carries `DOTVAULT_SERVER_OAUTH_ADMIN_ROLE` (default `dotvault.Admin`) in `DOTVAULT_SERVER_OAUTH_ROLES_CLAIM` (no IP restriction), **or**
  2. **Registered `AdminClient` + IP Allowlist:** The resolved client ID is registered in `AdminClients` (seeded during onboarding or managed via `/api/v1/admin-clients`) **and** the caller IP matches its `AllowedIpRanges` (exact IPv4/IPv6 or CIDR). This enables M2M admin automation even when an IdP does not emit custom role claims.
- **Runtime Secret Reads** (`GET /api/v1/contexts/{context}/environments/{environment}/secrets`):
  Granted to any **Admin** above, **or** to a `ContextClient` registered on `{context}` whose resolved client ID matches and whose caller IP matches `AllowedIpRanges`. Unauthorized callers receive `403 Forbidden` (avoiding context-existence enumeration).
- **Reverse Proxies:** When running behind a reverse proxy, enable `DOTVAULT_SERVER_FORWARDED_HEADERS_ENABLED=true` with explicit `KnownProxies` / `KnownNetworks` so IP allowlists evaluate the real client IP rather than the proxy IP (fail-closed by default).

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
  "azp": "orders-api",
  "client_id": "orders-api",
  "exp": 1900000000
}
```

## Docker Compose Local Development

Run a self-contained HTTPS stack (Caddy 2 internal CA + non-root `DotVault.Server` with SQLite + Built-in Bearer Tokens) that starts in **First-Run Onboarding Mode** on a fresh run so you can test the complete E2E lifecycle (onboarding -> 1st use -> secret & token rotation) with all persistent runtime state isolated under gitignored `./var/`:

1. **Add the dev hostname to your hosts file** (`/etc/hosts` on Linux/WSL2, and `C:\Windows\System32\drivers\etc\hosts` if testing from Windows):
   ```text
   127.0.0.1 dotvault.dev.example
   ```
2. **Build and start the stack** (no `.env` file required; copy `.env.example` to `.env` only if you want to override host, ports, setup token, or supply your own `DOTVAULT_SERVER_KMS_MASTER_KEY`):
   ```bash
   docker compose up -d --build
   ```
   Startup runs in order: `var-init` (creates `./var/dotvault/{config,keys,data}` and auto-generates `./var/dotvault/keys/master.key` with mode `0600` if neither `DOTVAULT_SERVER_KMS_MASTER_KEY` nor `DOTVAULT_SERVER_KMS_MASTER_KEY_FILE` is set) -> `caddy` (`tls internal`, exports public `./var/caddy/data/root.crt`) -> `dotvault-server` (boots in **Onboarding Mode** when `./var/dotvault/config/.env.{Environment}` is absent).
3. **Trust Caddy's generated local Root CA** (exported with read-only public permissions to `./var/caddy/data/root.crt`; private key remains protected in `./var/caddy/data/caddy/`):
   ```bash
   # Ubuntu / Debian / WSL2 Linux
   sudo cp ./var/caddy/data/root.crt /usr/local/share/ca-certificates/dotvault-caddy-local.crt
   sudo update-ca-certificates
   ```
   ```powershell
   # Windows (Elevated PowerShell)
   certutil -addstore -f "ROOT" .\var\caddy\data\root.crt
   ```
4. **Complete First-Run Onboarding:**
   - Read the one-time setup token (unless you set `DOTVAULT_SERVER_ONBOARDING_TOKEN`):
     ```bash
     docker compose exec dotvault-server cat /var/dotvault/config/.onboarding-token
     ```
   - Open `https://dotvault.dev.example/` (redirects to `/onboarding/`):
     - **Step 1:** Paste the setup token.
     - **Step 2 (Database):** Keep `Sqlite` with the pre-filled persistent path `Data Source=/var/dotvault/config/dotvault.db` and click **Test Connection & Verify Schema**.
     - **Step 3 (Authentication Mode):** Choose **Built-in Bearer Tokens** (optionally set a custom `AuthRequestHeader` or adjust token/KEK lifetimes for rotation testing).
     - **Step 4 (First Admin Client):** Enter an admin client ID (e.g., `dotvault-admin`); `AllowedIpRanges` is pre-filled from Caddy's forwarded caller IP.
     - **Step 5 (First Context & Clients):** Optionally create an initial context and runtime client, or skip and create them via CLI.
     - **Step 6 (Review & Initialize):** Click **Initialize DotVault**, copy your one-time Admin Bearer Token (and the ready-to-run `dotvault profile set` command). The container exits cleanly and Docker (`restart: unless-stopped`) automatically cold-starts `dotvault-server` into **Normal Mode** (`/health` turns `Healthy`).
5. **Test 1st use & secret/token rotation with `dotvault` CLI:**
   ```bash
   curl https://dotvault.dev.example/health

   # Paste the `dotvault profile set ...` command from Onboarding Step 6, then verify:
   dotvault profile test
   dotvault context init Acme.Demo --description "Demo app"
   dotvault clients add --context Acme.Demo --client demo-app --ip "<your-forwarded-ip>/32" --output-env ./demo-app.env
   dotvault secrets push ./secrets.json.example --env Development
   dotvault env apply --context Acme.Demo --env Development --source ./demo-app.env --scope User
   dotvault env rotate-token --context Acme.Demo --env Development --grace-minutes 60
   ```
   - To wipe all local runtime data and re-run onboarding cleanly from scratch: `docker compose down && rm -rf ./var`.

## First-Run Onboarding, IIS Pre-Onboarding CLI & Sub-Path Hosting

When `.env.{Environment}` is absent, `DOTVAULT_SERVER_INITIALIZED` is not `true`, and required startup settings are unset, `DotVault.Server` boots in an isolated **Onboarding Mode**:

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
- Visit `/` (redirects to `/onboarding/`) and enter the one-time 256-bit setup token written to `.onboarding-token` (narrow NTFS ACL / `0600`) or supplied via `DOTVAULT_SERVER_ONBOARDING_TOKEN`.
- On completion, onboarding writes `.env.{Environment}` (including `DOTVAULT_SERVER_INITIALIZED=true`), deletes `.onboarding-token` and `.dotvault-prepared.json`, and triggers graceful shutdown so IIS/supervisors cold-start Normal Mode on the next request. In Normal Mode, onboarding routes and static assets are never mounted (`404`).
- **Normal Mode startup schema gate:** Normal Mode verifies schema compatibility at startup (read-only `__EFMigrationsHistory` check) and fails fast if migrations are pending or if the database is ahead of the deployed binary.
- **Sub-path hosting** (e.g., `https://stage.host.com/DotVault` under IIS Virtual Applications or reverse proxies): configure `DOTVAULT_SERVER_PATH_BASE` (`DotVault:Server:PathBase` / `ASPNETCORE_PATHBASE`) or enable `ForwardedHeaders` (`DOTVAULT_SERVER_FORWARDED_HEADERS_ENABLED=true`) with explicit `KnownProxies`/`KnownNetworks` so `X-Forwarded-For`, `X-Forwarded-Proto`, and `X-Forwarded-Prefix` are honored fail-closed (see [Bootstrap, Hosting & Onboarding](#bootstrap-hosting--onboarding)).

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

# 2. Target a specific server instance per command (--profile) or per shell ($env:DOTVAULT_CLI_PROFILE)
dotvault context init Acme.OrdersApi --description "Orders API" --profile staging
dotvault context list --profile staging
dotvault clients add --context Acme.OrdersApi --client orders-api --ip "10.0.0.5,192.168.1.0/24" --profile staging
dotvault context show Acme.OrdersApi --profile staging

# 3. Push secrets from secrets.json (copy secrets.json.example as a template) or .env (--dry-run validates without sending or printing values)
dotvault secrets push .\secrets.json --env Staging --dry-run
dotvault secrets push .\secrets.json --env Staging --profile staging

# 4. Prepare a .env template, optionally generate a 256-bit master key file, and export DV_{CTX}_{ENV}_CONF for DotVault.Client apps
#    (uses Windows DPAPI LocalMachine by default with --encrypt-output, or --kms masterkey cross-platform)
dotvault env prep --context Acme.OrdersApi --env Staging --output .\orders-staging.env --profile staging
dotvault env apply --context Acme.OrdersApi --env Staging --source .\orders-staging.env --encrypt-output C:\ProgramData\DotVault\OrdersApi-Stage --scope Machine --delete-source
dotvault env keygen --output /run/secrets/dotvault_master_key
dotvault env apply --context Acme.OrdersApi --env Production --source .\orders-prod.env --encrypt-output /etc/dotvault/conf --kms masterkey --master-key-file /run/secrets/dotvault_master_key --export sh --delete-source
dotvault env apply --context Acme.OrdersApi --env Development --source .\orders-dev.env --scope User

# 5. Built-in Bearer mode (no external OIDC IdP): `clients add` writes a ready-to-go restricted .env file by default,
#    and a separate OS scheduled task / cron job can self-rotate `.envx` in place with ZERO admin credentials
dotvault profile set prod-bearer --endpoint https://vault.prod.example --bearer-token-file .\admin.token --auth-header X-DOTVAULT-Authorization --default
dotvault clients add --context Acme.OrdersApi --client orders-api-prod --ip 10.0.5.0/24 --ttl-days 90 --output-env .\orders-prod.env
dotvault env apply --context Acme.OrdersApi --env Production --source .\orders-prod.env --encrypt-output C:\ProgramData\DotVault\OrdersApi-Prod --scope Machine --delete-source
dotvault env rotate-token --context Acme.OrdersApi --env Production --grace-minutes 60
dotvault clients rotate-token --context Acme.OrdersApi --client orders-api-prod --grace-minutes 0
```

See [DotVault.Cli Environment Variables](#dotvaultcli) for `DOTVAULT_CLI_*` overrides and [DotVault.Client Environment Variables](#dotvaultclient) for `DV_{CTX}_{ENV}_CONF` and `DV_*` variables.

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

## Environment Variables

Complete reference for DotVault's `DOTVAULT_SERVER_*` (server), `DOTVAULT_CLI_*` (operator CLI), and `DV_*` (runtime client SDK) environment variables.

### DotVault.Server

`DotVault.Server` reads these variables from `.env`, `.env.{Environment}`, and process environment variables (see [Configuration Precedence](#configuration-precedence)). Any `DotVault:Server:*` or `ConnectionStrings:*` setting can also be overridden using standard ASP.NET Core double-underscore syntax (`DotVault__Server__*`). For `DOTVAULT_SERVER_OAUTH_*` settings, see [OAuth / OIDC Server Configuration](#server-configuration).

#### Bootstrap, Hosting & Onboarding

| Variable | Config Path | Default | Description |
|---|---|---|---|
| `DOTVAULT_SERVER_{ENVIRONMENT}_CONFIGURATION` | *(bootstrap only)* | App base / content root | External directory containing `.env*`, `appsettings.{Env}.json`, `.onboarding-token`, `.dotvault-prepared.json`, and default `.keys/keks.db`. `{ENVIRONMENT}` is uppercased from `ASPNETCORE_ENVIRONMENT` / `DOTNET_ENVIRONMENT` (default `PRODUCTION`). Fails fast if the directory does not exist. |
| `DOTVAULT_SERVER_INITIALIZED` | *(bootstrap only)* | `false` | Set to `true` to boot directly into Normal Mode when `.env.{Environment}` is absent (e.g., containers or env-only deployments). Written automatically by onboarding. |
| `DOTVAULT_SERVER_ONBOARDING_TOKEN` | *(onboarding only)* | Auto-generated `.onboarding-token` | Pre-configured setup token for Onboarding Mode (`>= 16` characters); overrides generating `.onboarding-token`. |
| `DOTVAULT_SERVER_PATH_BASE` | `DotVault:Server:PathBase` | *(empty)* | Optional URL sub-path prefix (e.g., `/DotVault`) for IIS Virtual Applications or reverse proxies. Takes precedence over `ASPNETCORE_PATHBASE`. |
| `DOTVAULT_SERVER_FORWARDED_HEADERS_ENABLED` | `DotVault:Server:Auth:ForwardedHeaders:Enabled` | `false` | Enables `X-Forwarded-For`, `X-Forwarded-Proto`, and `X-Forwarded-Prefix` (fail-closed; requires explicit `KnownProxies` / `KnownNetworks`). |
| `DotVault__Server__Auth__ForwardedHeaders__KnownProxies__{n}` | `DotVault:Server:Auth:ForwardedHeaders:KnownProxies:{n}` | *(empty)* | Zero-indexed (`__0`, `__1`, ...) trusted reverse-proxy IP addresses when forwarded headers are enabled. |
| `DotVault__Server__Auth__ForwardedHeaders__KnownNetworks__{n}` | `DotVault:Server:Auth:ForwardedHeaders:KnownNetworks:{n}` | *(empty)* | Zero-indexed (`__0`, `__1`, ...) trusted reverse-proxy CIDRs (e.g., `172.28.0.0/24`) when forwarded headers are enabled. |
| `DOTVAULT_SERVER_EXTRA_CA_CERT` | *(Docker entrypoint only)* | *(empty)* | Path inside the container to an additional PEM root CA certificate merged with system CAs into `SSL_CERT_FILE`. Fails closed if missing or unreadable. |

#### Authentication Mode, Custom Proxy Header & Built-in Bearer Tokens

| Variable | Config Path | Default | Description |
|---|---|---|---|
| `DOTVAULT_SERVER_AUTH_MODE` | `DotVault:Server:Auth:Mode` | `OAuth` | Strictly single-mode authentication: `OAuth` (external OIDC/JWKS JWTs) or `Bearer` (built-in SHA-256-hashed opaque tokens `dv_a_`/`dv_c_` bound to `AllowedIpRanges`, no IdP required). Selectable in Onboarding and `prepare`/`install`. |
| `DOTVAULT_SERVER_AUTH_REQUEST_HEADER` | `DotVault:Server:Auth:RequestHeader` | *(empty)* | Optional custom HTTP header (e.g., `X-DOTVAULT-Authorization`) checked ahead of `Authorization` in **both** `OAuth` and `Bearer` modes when a reverse proxy relies on `Authorization`. Expects `Bearer <token>`. |
| `DOTVAULT_SERVER_BEARER_DEFAULT_TOKEN_LIFETIME_DAYS` | `DotVault:Server:Auth:Bearer:DefaultTokenLifetimeDays` | `90` | Default bearer token lifetime in days (`1`–`MaxTokenLifetimeDays`) used on client creation, onboarding bootstrap, and rotation. |
| `DOTVAULT_SERVER_BEARER_MAX_TOKEN_LIFETIME_DAYS` | `DotVault:Server:Auth:Bearer:MaxTokenLifetimeDays` | `365` | Upper bound (`1`–`3650`) enforced on requested `--ttl-days` / `tokenLifetimeDays`. |
| `DOTVAULT_SERVER_BEARER_ROTATION_GRACE_MINUTES` | `DotVault:Server:Auth:Bearer:DefaultRotationGraceMinutes` | `60` | Default overlap window in minutes (`0`–`43200`) during which the previous token remains valid after rotation (`0` = immediate revocation). |
| `DOTVAULT_SERVER_BEARER_ALLOW_SELF_ROTATION` | `DotVault:Server:Auth:Bearer:AllowSelfRotation` | `true` | Allows `ContextClient` tokens to call `POST /api/v1/auth/rotate-token` (subject to `AllowedIpRanges`) for zero-admin scheduled rotation via `dotvault env rotate-token`. |

#### Database & Caching

| Variable | Config Path | Default | Description |
|---|---|---|---|
| `DOTVAULT_SERVER_DB_PROVIDER` | `DotVault:Server:Database:Provider` | `Sqlite` | Database provider: `Sqlite` or `SqlServer`. Also read by `DotVault.Server database migrate` (fallback to `--provider` / `--config`) and `install`. |
| `DOTVAULT_SERVER_DB_CONNECTION_STRING` | `ConnectionStrings:DotVault.Server.Data.Persistence.DotVaultDbContext` | *(required in Normal Mode)* | Database connection string fallback used when `IConfiguration` (`ConnectionStrings:<ProviderContext>` / `ConnectionStrings:DotVault.Server.Data.Persistence.DotVaultDbContext`) is empty in both runtime DI and EF Core design-time factories, and as a fallback inside `database migrate --config` files. |
| `DOTVAULT_SERVER_CACHE_SECRET_TTL_MINUTES` | `DotVault:Server:Cache:SecretTtlMinutes` | `15` | In-memory decrypted secret TTL in minutes (`1`–`1440`; dynamically clamped to active KEK expiration). |

#### Key Management (KMS)

| Variable | Config Path | Default | Description |
|---|---|---|---|
| `DOTVAULT_SERVER_KMS_TYPE` | `DotVault:Server:KeyManagement:Type` | `DotVault.KeyManagement.DPAPIEncodedKeyProvider,DotVault.Server` | Assembly-qualified `IKeyManagementProvider` type. Built-in cross-platform alternative: `DotVault.KeyManagement.MasterKeyEncodedKeyProvider,DotVault.Server`. |
| `DOTVAULT_SERVER_KMS_KEK_LIFETIME_DAYS` | `DotVault:Server:KeyManagement:KekLifetimeDays` | `90` | KEK rotation lifetime in days (`>= 1`). |
| `DOTVAULT_SERVER_KMS_PATH` | `DotVault:Server:KeyManagement:Options:Path` | Config directory (or `AppContext.BaseDirectory`) | Base directory where `.keys/keks.db` is stored. |
| `DOTVAULT_SERVER_KMS_MASTER_KEY` | `DotVault:Server:KeyManagement:Options:MasterKey` | *(empty)* | Base64-encoded 256-bit (32-byte) master key for `MasterKeyEncodedKeyProvider`. Mutually exclusive with `DOTVAULT_SERVER_KMS_MASTER_KEY_FILE` (fails fast if both or neither are set). |
| `DOTVAULT_SERVER_KMS_MASTER_KEY_FILE` | `DotVault:Server:KeyManagement:Options:MasterKeyFile` | *(empty)* | Path to a UTF-8 file containing the base64 32-byte master key for `MasterKeyEncodedKeyProvider`. Mutually exclusive with `DOTVAULT_SERVER_KMS_MASTER_KEY`. |

#### Wire Payload Transport Encryption

| Variable | Config Path | Default | Description |
|---|---|---|---|
| `DOTVAULT_SERVER_TRANSPORT_ENCRYPTION_MODE` | `DotVault:Server:TransportEncryption:Mode` | `Optional` | `Optional` (encrypts when requested, plaintext fallback allowed) or `Required` (rejects unencrypted secret reads/writes with `400 TransportEncryptionRequired`). |
| `DOTVAULT_SERVER_TRANSPORT_KEY_ROTATION_HOURS` | `DotVault:Server:TransportEncryption:KeyRotationHours` | `24` | Rotation interval in hours (`1`–`720`) for the server's in-memory write-transport RSA keypair. |
| `DOTVAULT_SERVER_TRANSPORT_KEY_GRACE_MINUTES` | `DotVault:Server:TransportEncryption:KeyGraceMinutes` | `15` | Grace window in minutes (`0`–`1440`) accepting write payloads encrypted with the previous rotated key. |

#### Server CLI (`prepare` / `install` / `database migrate`)

| Variable | Scope | Required | Description |
|---|---|---|---|
| `DOTVAULT_SERVER_INSTALL_DB_CONNECTION_STRING` | `database migrate` (process env & `--config`), `install` (`dotvault.install.env`) | Yes (unless `--connection` is passed to `database migrate`) | Elevated DDL-privileged connection string used to apply EF Core migrations. Never persisted by `install`. |
| `DOTVAULT_SERVER_RUNTIME_DB_CONNECTION_STRING` | `install` (`dotvault.install.env` only) | Optional | Least-privilege DML connection string verified for connectivity and read access after migration. Never persisted. |
| `DOTVAULT_SERVER_CONFIG_DIR` | `install` (`dotvault.install.env` only) | Yes | External configuration directory where `.env.{Environment}` and `.dotvault-prepared.json` live (must match `DOTVAULT_SERVER_{ENVIRONMENT}_CONFIGURATION`). |
| `DOTVAULT_SERVER_ENVIRONMENT` | `install` (`dotvault.install.env` only) | Yes | Target ASP.NET Core environment name (e.g., `Production`, `Staging`). |

### DotVault.Client

Used by `DotVaultClientSettingsBuilder.FromEnvironment(...)`, `.NET Framework` `DotVaultConfigurationBuilder`, and `.NET 8+` `AddDotVault(...)` (and provisioned by `dotvault env apply`):

- **Segment sanitization:** `{CTX}` (context name) and `{ENV}` (environment name) are uppercased with `.` and `-` replaced by `_` (for example, `Acme.OrdersApi` -> `ACME_ORDERSAPI`, `pre-prod` -> `PRE_PROD`). If the sanitized variable is unset, the unsanitized uppercase form is checked as a fallback.
- **Environment resolution:** `{ENV}` resolves from explicit code/XML configuration -> `ASPNETCORE_ENVIRONMENT` -> `DOTNET_ENVIRONMENT`. For remote lookups it defaults to `Production`; for `LOCAL_SECRETS` an unset environment remains empty. On legacy `.NET Framework` / IIS 10+ hosts serving multiple environments (e.g., `Development` and `Staging` on the same server), omit `environment` in `Web.config` and set `DOTNET_ENVIRONMENT` (or `ASPNETCORE_ENVIRONMENT`) per IIS Application Pool (`applicationHost.config` `<environmentVariables>`).
- **Precedence (high to low):**
  - `ENDPOINT_URL`, `AUTH_HEADER`, `OAUTH_TOKEN_URL`, `OAUTH_SCOPES`: explicit code/XML override -> direct `DV_{CTX}_{ENV}_*` env var -> key inside `DV_{CTX}_{ENV}_CONF` -> `DV_{ENV}_*`.
  - `AUTH_BEARER_TOKEN` (Bearer mode, mutually exclusive with `OAUTH_*` — fails closed with `AmbiguousAuthOptions` if both are configured): explicit `WithAccessToken(...)` -> Tier 1 (`DV_{CTX}_{ENV}_AUTH_BEARER_TOKEN` -> `DV_{CTX}_{ENV}_CONF`) -> Tier 2 (`DV_{CTX}_AUTH_BEARER_TOKEN`) -> Tier 3 (`DV_{ENV}_AUTH_BEARER_TOKEN`). When loaded from `DV_{CTX}_{ENV}_CONF`, `DotVault.Client` automatically reloads `.env`/`.envx` on `401 Unauthorized` or file change for zero-downtime token cycling.
  - `OAUTH_CLIENT_ID` & `OAUTH_CLIENT_SECRET` (**atomic pair**): explicit code/XML override -> Tier 1 (`DV_{CTX}_{ENV}_*` env var -> `DV_{CTX}_{ENV}_CONF`) -> Tier 2 (`DV_{CTX}_*`) -> Tier 3 (`DV_{ENV}_*`). If *either* `OAUTH_CLIENT_ID` or `OAUTH_CLIENT_SECRET` is set at a higher tier, resolution stops at that tier and fails fast if the other half is missing (credentials are never mixed across tiers).
- **Encrypted `.envx` configuration files (`DV_{CTX}_{ENV}_CONF`):**
  - Files ending in `.envx` are decrypted fail-closed and verified against `{CTX}|{ENV}` scope (`dpapi-local-machine` on Windows or `masterkey-a256cbc-hs256` cross-platform); plaintext `.env` files are parsed directly.
  - On Windows IIS, `dotvault env apply --encrypt-output <dir>` writes `.envx` preserving `<dir>`'s inherited NTFS ACLs so a server admin can encrypt with Windows DPAPI `LocalMachine` while a separate `IIS AppPool\<name>` identity reads and decrypts it at runtime (grant folder read access only to the target AppPool + Administrators/SYSTEM, then recycle the AppPool).

| Variable | Fallback Chain | Description |
|---|---|---|
| `DV_{CTX}_{ENV}_CONF` | *(none — fail-closed if set)* | Path to a plaintext `.env` or encrypted `.envx` file containing unprefixed `DotVault.Client` keys (`ENDPOINT_URL`, `AUTH_HEADER`, `AUTH_BEARER_TOKEN`, `OAUTH_TOKEN_URL`, `OAUTH_CLIENT_ID`, `OAUTH_CLIENT_SECRET`, `OAUTH_SCOPES`, `LOCAL_SECRETS`). Exported by `dotvault env apply`. |
| `DV_{CTX}_{ENV}_MASTER_KEY` / `DV_{CTX}_{ENV}_MASTER_KEY_FILE` | `DV_{ENV}_MASTER_KEY(_FILE)` -> `DV_MASTER_KEY(_FILE)` | Base64-encoded 256-bit (32-byte) master key (inline or UTF-8 file path, mutually exclusive within each tier) used to decrypt `masterkey-a256cbc-hs256` `.envx` files. |
| `DV_{CTX}_{ENV}_ENDPOINT_URL` | `DV_{CTX}_{ENV}_CONF` -> `DV_{ENV}_ENDPOINT_URL` | DotVault server base URL (supports sub-paths, e.g., `https://stage.host.com/DotVault`). Required in remote mode unless configured in code/XML. |
| `DV_{CTX}_{ENV}_AUTH_HEADER` | `DV_{CTX}_{ENV}_CONF` -> `DV_{ENV}_AUTH_HEADER` | Optional custom auth request header name sent to `DotVault.Server` (e.g., `X-DOTVAULT-Authorization`; defaults to `Authorization`). Never modifies outbound OAuth IdP token-endpoint requests. |
| `DV_{CTX}_{ENV}_AUTH_BEARER_TOKEN` | `DV_{CTX}_{ENV}_CONF` -> `DV_{CTX}_AUTH_BEARER_TOKEN` -> `DV_{ENV}_AUTH_BEARER_TOKEN` | Built-in DotVault bearer token (`dv_c_...`) for servers running `Auth:Mode=Bearer`. Mutually exclusive with `OAUTH_*`. Prefer storing inside encrypted `DV_{CTX}_{ENV}_CONF` (`.envx`) for at-rest protection and live reload on rotation. |
| `DV_{CTX}_{ENV}_OAUTH_TOKEN_URL` | `DV_{CTX}_{ENV}_CONF` -> `DV_{ENV}_OAUTH_TOKEN_URL` | OAuth 2.0 `client_credentials` token endpoint URL. |
| `DV_{CTX}_{ENV}_OAUTH_CLIENT_ID` | `DV_{CTX}_{ENV}_CONF` -> `DV_{CTX}_OAUTH_CLIENT_ID` -> `DV_{ENV}_OAUTH_CLIENT_ID` | OAuth `client_id` (resolved atomically with `OAUTH_CLIENT_SECRET`). Use `DV_{ENV}_OAUTH_CLIENT_*` only on dedicated hosts or with a shared least-privilege `ContextClient` (never an `AdminClient`). |
| `DV_{CTX}_{ENV}_OAUTH_CLIENT_SECRET` | `DV_{CTX}_{ENV}_CONF` -> `DV_{CTX}_OAUTH_CLIENT_SECRET` -> `DV_{ENV}_OAUTH_CLIENT_SECRET` | OAuth `client_secret` (resolved atomically with `OAUTH_CLIENT_ID`). |
| `DV_{CTX}_{ENV}_OAUTH_SCOPES` | `DV_{CTX}_{ENV}_CONF` -> `DV_{ENV}_OAUTH_SCOPES` | Optional space-delimited OAuth scopes. |
| `DV_{CTX}_{ENV}_LOCAL_SECRETS` | `DV_{CTX}_{ENV}_CONF` *(Local/Dev only)* / `DV_{CTX}_LOCAL_SECRETS` *(when `{ENV}` is empty)* | Path to a local JSON secrets file for offline development (bypasses remote endpoint and OAuth). **Strictly environment-gated:** honored only when the effective environment is `Local`, `Development`, or empty (`_CONF` requires `Local`/`Development`); ignored in `Staging`, `Production`, and all other environments. |

Example for context `Acme.OrdersApi` in `Production` (sharing host-level defaults across apps on the same server):

```dotenv
# Shared environment-wide defaults
DV_PRODUCTION_ENDPOINT_URL=https://vault.prod.internal
DV_PRODUCTION_OAUTH_TOKEN_URL=https://idp.prod.internal/oauth2/token

# Context-specific credentials
DV_ACME_ORDERSAPI_PRODUCTION_OAUTH_CLIENT_ID=orders-api
DV_ACME_ORDERSAPI_PRODUCTION_OAUTH_CLIENT_SECRET=<client-secret>
```

### DotVault.Cli

Target resolution precedence (high to low): **CLI flags** (`--profile`, `--endpoint`, `--token`) -> **`DOTVAULT_CLI_*` environment variables** -> **single selected profile** in `profiles.json` (never falls back across profiles).

| Variable | Default / Fallback | Description |
|---|---|---|
| `DOTVAULT_CLI_CONFIG_DIR` | `~/.dotvault` (`%USERPROFILE%\.dotvault`) | Directory storing `profiles.json`. |
| `DOTVAULT_CLI_PROFILE` | Saved default profile | Selects the active named server profile (overridden by `--profile`). |
| `DOTVAULT_CLI_ENDPOINT_URL` | Selected profile `endpointUrl` | Target DotVault server base URL (overridden by `--endpoint`). |
| `DOTVAULT_CLI_ACCESS_TOKEN` | Selected profile DPAPI-protected bearer token | Pre-acquired OAuth JWT or built-in AdminClient bearer token (overridden by `--token`); skips OAuth `client_credentials` token exchange. |
| `DOTVAULT_CLI_AUTH_HEADER` | Selected profile `authHeader` (`Authorization`) | Optional custom auth request header sent to `DotVault.Server` (e.g., `X-DOTVAULT-Authorization`; overridden by `--auth-header`). |
| `DOTVAULT_CLI_OAUTH_TOKEN_URL` | Selected profile `tokenUrl` | OAuth 2.0 `client_credentials` token endpoint URL. |
| `DOTVAULT_CLI_OAUTH_CLIENT_ID` | Selected profile `clientId` | OAuth `client_id` for `client_credentials` login. |
| `DOTVAULT_CLI_OAUTH_CLIENT_SECRET` | Selected profile DPAPI-protected secret | OAuth `client_secret` for `client_credentials` login (useful in CI runners or non-Windows hosts). |
| `DOTVAULT_CLI_OAUTH_SCOPES` | Selected profile `scopes` | Optional space-delimited OAuth scopes. |
| `DOTVAULT_CLI_CONF_MASTER_KEY` | *(none)* | Base64-encoded 256-bit (32-byte) master key for `dotvault env apply --encrypt-output ... --kms masterkey`. Mutually exclusive with `DOTVAULT_CLI_CONF_MASTER_KEY_FILE` (overridden by `--master-key-file`). |
| `DOTVAULT_CLI_CONF_MASTER_KEY_FILE` | *(none)* | Path to a UTF-8 file containing the base64 32-byte master key for `dotvault env apply --encrypt-output ... --kms masterkey` (overridden by `--master-key-file`). |

## Documentation (`.docs/`)

Authoritative design and contributor documentation lives in [`.docs/README.md`](.docs/README.md):

- [Domain Ontology & Glossary](.docs/domain-ontology.md) — Core entities, secret/KEK lifecycles, input normalization, envelope wire layout, and KMS reflection contract.
- [Features & Known Challenges](.docs/features-and-challenges.md) — Milestone status matrix and technical mitigations (DPAPI, dual migrations, cache vs KEK expiry, sub-path/proxy hosting, `.NET Framework 4.7.2`).
- [Architectural Decision Log](.docs/decisions.md) — ADRs (`ADR-001`–`ADR-018`), config precedence, migration strategy, and approved OSS package list.
- [Coding Standards & Testing Guide](.docs/code-style.md) — CQS/SRP, 20-line method cap, `Result<T>`/`Error` pattern, `DotVaultDbContext` extensions, security checklist, and testing strategy.

## License

MIT
