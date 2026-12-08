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
| Minimal API Endpoints (`/api/v1/...`, `/health`) & E2E Suite | `Implemented` | Slice 6: Contexts, Clients, Secret commands (upsert, atomic bulk push, soft-delete, recover, purge) & queries (versions, single & path reads with lazy DEK re-wrapping), `Program.cs` wiring, `WebApplicationFactory<Program>` + local RSA OIDC/JWKS E2E tests (74 total). |

### Deferred (Future Milestones)

| Feature | Status | Notes |
|---|---|---|
| `DotVault.Client` (`.NET Framework 4.7.x+` & `.NET 10+`) | `Deferred` | Includes `System.Configuration.ConfigurationBuilder` and `IConfigurationProvider`. Server path-listing endpoint (`GET .../secrets?path=...`) is designed up front to support it. |
| `DotVault.Cli` (`dotvault context / clients / secrets push / config`) | `Deferred` | Server bulk-push and client-management endpoints align with planned CLI contracts. |
| Per-context `DV_{CONTEXT}_{ENV}_MASTER_KEY` | `Deferred` | Potential client-side / extra encryption layer; excluded from Milestone 1 server-side envelope encryption. |
| Non-Windows KMS Adapters | `Deferred` | Linux/container deployments will plug in another `IKeyManagementProvider` via `KeyManagement:Type`. |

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

### 4. IP Allowlisting Behind Reverse Proxies & IPv4-Mapped IPv6
- **Challenge:** On dual-stack Windows sockets, `HttpContext.Connection.RemoteIpAddress` frequently arrives as an IPv4-mapped IPv6 address (e.g., `::ffff:10.0.0.5`), breaking naive IPv4 CIDR comparisons. Behind IIS/Nginx, `RemoteIpAddress` is the proxy IP unless `ForwardedHeaders` is configured — yet blindly trusting `X-Forwarded-For` allows IP spoofing.
- **Mitigation:** Normalize mapped addresses via `ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip` before matching `IPAddress`/`IPNetwork`. Keep `ForwardedHeaders` disabled by default; when enabled, strictly honor only explicitly configured `KnownProxies` and `KnownNetworks`.

### 5. Avoiding Context-Existence Enumeration by Unauthorized Clients
- **Challenge:** Returning `404 Not Found` before checking client authorization on secret-read endpoints lets an unauthorized bearer token probe which contexts exist.
- **Mitigation:** For non-admin callers on `GET .../secrets`, evaluate context lookup + client registration + IP allowlist inside `SecretReadAccessFilter` and return `403 Forbidden` whenever the client is not authorized for that context (whether the context doesn't exist or the client isn't registered on it).

### 6. Windows-Only DPAPI Platform Boundary
- **Challenge:** `System.Security.Cryptography.ProtectedData` throws `PlatformNotSupportedException` on Linux/macOS.
- **Mitigation:** Guard `DPAPIEncodedKeyProvider` initialization with `OperatingSystem.IsWindows()` so non-Windows startup fails fast with a clear message instructing operators to configure an alternate `IKeyManagementProvider`.

### 7. Future `.NET Framework 4.7.x` Compatibility (`DotVault.Client`)
- **Challenge:** `.NET 10` libraries easily accumulate dependencies or BCL calls incompatible with `.NET Framework 4.7.x`.
- **Mitigation:** Treat `DotVault.Client` as a strict dependency leaf with zero reference to `DotVault.Server` and HTTP/JSON contracts kept simple and portable.
