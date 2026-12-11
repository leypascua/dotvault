# AGENTS.md

**DotVault** — Self-hosted secrets vault (`.NET 10` Minimal API server, Vite/TS onboarding SPA, `net472;net8.0` client SDK). Solution: `DotVault.slnx`.

## Repository layout

- `src/DotVault.Cli.Core` (`net10.0`) — Reusable `System.CommandLine` (`3.0.1`) command infrastructure shared by `DotVault.Server` and `DotVault.Cli`.
- `src/DotVault.Server` (`net10.0`) — Minimal API host, EF Core (SQLite/SQL Server), envelope crypto, DPAPI/MasterKey KEK store, single-mode OAuth/OIDC or native Bearer token auth (+ optional custom `Auth:RequestHeader`), onboarding host, and server CLI (`prepare`, `install`, `database migrate`, `admin-token rotate`).
- `src/DotVault.UI.OnBoarding` (Vite + TS + self-contained dual-theme CSS) — First-run SPA compiled into `src/DotVault.Server/wwwroot/onboarding` on Release builds.
- `src/DotVault.Client` (`net472;net8.0`) — Dependency-leaf runtime read SDK + `.NET Framework` / `.NET 8+` config providers.
- `src/DotVault.Cli` (`net10.0`, output binary `dotvault.[exe|dll]`) — Standalone operator CLI (`profile`, `context`, `clients`, `admin-clients`, `secrets push`, `env prep`, `env keygen`, `env apply`, `env rotate-token`) reusing `DotVault.Cli.Core` with multi-server profile switching and Windows DPAPI `CurrentUser` secret storage.
- `tests/DotVault.Server.Tests`, `tests/DotVault.Client.Tests` & `tests/DotVault.Cli.Tests` — Unit + `WebApplicationFactory<Program>` E2E suites.

## Build & test

```powershell
dotnet build DotVault.slnx -c Release
dotnet test DotVault.slnx -c Release --no-build
```

- Release builds run Vite (`BuildOnboardingUi`); pass `-p:SkipOnboardingUiBuild=true` when only changing C#.
- Keep repo-local `nuget.config` (pins restore to `nuget.org`).

## Read `.docs/` before changing code

Authoritative knowledgebase lives in `.docs/` (`specs/**` is gitignored scratch space). Read the relevant doc before non-trivial edits:

| Before touching... | Read |
|---|---|
| Entities, secrets/versions, crypto wire format, KEK/KMS contracts | `.docs/domain-ontology.md` |
| Feature status, DPAPI, caching, proxy/sub-path hosting, `net472` quirks | `.docs/features-and-challenges.md` |
| ADRs, config precedence, EF Core migration commands, approved OSS packages | `.docs/decisions.md` |
| Coding rules, `Result<T>`, testing strategy, security checklist | `.docs/code-style.md` |
| Human setup, build, and EF migration CLI reference | `README.md` |

Update `.docs/` in the same change as code; link facts rather than duplicating them.

## Non-negotiable rules

- **Architecture & compatibility:** Keep `DotVault.Client` a `net472;net8.0` dependency leaf (never reference `DotVault.Server`). No repository pattern—use `DotVaultDbContext` directly via `Queries`/`Commands` extension methods.
- **Code style:** CQS/SRP, **max 20 executable lines per method** (generated migrations exempt), `Result`/`Result<T>` for expected failures (exceptions only for unrecoverable faults), zero compiler warnings.
- **Security:** Never log or return decrypted secrets, DEKs/KEKs, DPAPI blobs, JWTs, or connection strings; zero plaintext key buffers (`CryptographicOperations.ZeroMemory`) in `finally`; never echo plaintext secrets in write responses; fail closed on auth/IP/proxy headers; never delete expired KEKs; never read or modify local `.env`, `.env.*`, `appsettings.*.json`, or `.keys/keks.db` unless explicitly instructed.
- **OSS package gate:** Ask explicit user approval before adding any NuGet or npm package (MIT, BSD, Apache-2.0, LGPL only; approved list in `.docs/decisions.md` ADR-008).
- **Safety:** Commit/push only when explicitly asked; preserve untracked/pre-existing changes; never run destructive DB operations against live environments.
