# Coding Standards & Testing Guide

Practical rules for keeping DotVault readable, intention-revealing, and easy to reason about for both humans and LLMs.

## Core Principles
- **KISS, YAGNI, and locality of behavior:** Less code means fewer mistakes. Keep related endpoint, handler, and DTO files together under `Features/<Area>/`.
- **Clarity over cleverness:** Make it work, make it well, make it fast — without building an ivory tower.
- **Least impact:** Make focused changes; do not bundle unrelated refactors or style sweeps.

## Method Design
- **Command-Query Separation (CQS):** A method either reads data without side effects (Query) or mutates state (Command). Commands may return lightweight confirmation DTOs or `Result<T>` metadata (e.g., created version number), but do not mix hidden writes into pure query helpers. *(Exception explicitly specified by domain: secret retrieval triggers lazy DEK re-wrapping only when `KekId` is stale, isolated in its own named command helper.)*
- **Single Responsibility & 20-Line Cap:** Keep every method to **at most 20 executable lines** (excluding signature, braces, and blank lines). If a method has distinct phases separated by blank lines or comments, extract well-named private/static helpers.
- **Generated code exemption:** EF Core generated migrations and snapshots are exempt from the 20-line rule.

## Error Handling (`Result` / `Error` vs Exceptions)

Never use exceptions for expected control flow.

| Scenario | Mechanism | Example |
|---|---|---|
| Expected domain / validation / auth / not-found / conflict / crypto failure | Return `Result` or `Result<T>` with `Error(Code, Message, Kind)` | Missing secret (`NotFound`), soft-deleted secret on upsert (`Conflict`), invalid CIDR (`Validation`), tampered AES-GCM tag (`Crypto`). |
| Unrecoverable startup or infrastructure fault | Throw explicit exception (fail fast) | Missing required `${VAR}` on startup, non-Windows OS with `DPAPIEncodedKeyProvider`, corrupt/inaccessible disk. |

Map `Result` / `Result<T>` uniformly to RFC 7807 `ProblemDetails` (with `errorCode`) at the Minimal API boundary via `ResultHttpExtensions`.

## Abstractions & Persistence
- **External boundaries only:** Introduce interfaces only for integrations outside our control (`IKeyManagementProvider`, ASP.NET Core JWT Bearer). Do **not** add interfaces solely to mock internal classes.
- **No repository pattern:** Inject `DotVaultDbContext` directly. Organize database access into:
  - `DotVaultDbContextQueries` (`AsNoTracking()` read extensions)
  - `DotVaultDbContextCommands` (focused state-change extensions)
- **Testability without bloat:** When unit-testing business logic that invokes DB or external helpers, pass focused delegates (e.g., `Func<...>`) or fake the external boundary with `FakeItEasy`.

## C# & Project Hygiene
- `<Nullable>enable</Nullable>` and `<ImplicitUsings>enable</ImplicitUsings>` stay enabled; fix warnings rather than suppressing them.
- Use `TimeProvider` (injected `TimeProvider.System` at runtime, fake `TimeProvider` in tests) for all clock checks (KEK 90-day expiry, cache freshness, audit timestamps) instead of `DateTimeOffset.UtcNow` scattered through logic.
- Always propagate `CancellationToken` through async I/O and EF Core calls.
- Comment *why* for non-obvious invariants (e.g., AAD binding, IPv4-mapped IPv6 normalization), never *what* obvious lines do.

## Security Checklist (Non-Negotiable)
- **No sensitive leakage:** Never log, trace, or include in exception or `ProblemDetails` messages any decrypted secret values, DEKs, KEKs, DPAPI blobs, JWT tokens, connection strings, or whole configuration objects.
- **Zero key material:** Clear plaintext key buffers via `CryptographicOperations.ZeroMemory` in `finally` blocks immediately after wrap/unwrap/encrypt/decrypt operations.
- **No plaintext write echoes:** Never echo plaintext secret values in write/push API responses.
- **Fail closed everywhere:** Never weaken JWT signature/issuer/audience/lifetime checks, bypass TLS certificate validation, trust unconfigured proxy headers (`X-Forwarded-*`), bypass auth/IP checks before cache reads, or delete expired KEKs.
- **Local secrets isolation:** Never read or modify local `.env`, `.env.*`, `appsettings.*.json`, or `.keys/keks.db` files unless explicitly instructed; never copy local credentials into docs or tests.

## Testing Strategy

Focus on **high-value logic** and avoid mundane tests that only assert trivial property assignments.

1. **Unit Tests (Boundary-Free Logic):**
   - `.env` parsing & precedence rules
   - `${VAR}` / `${VAR:-default}` expansion & missing-variable failure
   - Context / Environment / Path / Key normalization & validation
   - IP / CIDR matching (including IPv4-mapped IPv6 and malformed entries)
   - `EnvelopeCipher` AES-256-GCM round-trip, nonce uniqueness, tamper & AAD-mismatch rejection
   - `SecretMemoryCache` TTL expiry, O(1) scope invalidation, and stale-KEK miss detection
2. **Integration & E2E Tests (I/O Boundaries):**
   - Use `WebApplicationFactory<Program>` + real SQLite DB + synthetic RSA JWKS test server + temp `.keys/keks.db` (real Windows DPAPI) + fake `TimeProvider`.
   - Cover full HTTP flows: context/client CRUD, single & atomic bulk push, versioning, soft-delete/recover/purge, 90-day KEK expiry -> lazy DEK re-wrapping persisted in DB, cache hit & write invalidation, and OAuth/IP allowlist enforcement (`401`/`403`/`200`).
