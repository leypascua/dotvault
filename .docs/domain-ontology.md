# Domain Ontology & Glossary

Canonical terms, entity relationships, cryptographic concepts, and state lifecycles in DotVault.

## Core Domain Hierarchy

```text
AdminClient [0..*]        (Global admin OAuthClientId + AllowedIpRanges CSV/CIDR + Description?)

VaultContext (e.g., "Acme.OrdersApi")
├── ContextClient [0..*]  (OAuthClientId + AllowedIpRanges CSV/CIDR)
└── Secret [0..*]         (Environment + Path + Key, CurrentVersion, DeletedAtUtc?)
    └── SecretVersion [1..*]  (Version 1..N, KekId, WrappedDek, Ciphertext, RewrappedAtUtc?)
```

## Glossary

| Term | Definition |
|---|---|
| **VaultContext (`Context`)** | Top-level isolation boundary representing an application or service (e.g., `Acme.OrdersApi`). Matched case-insensitively via `NormalizedName`. Owns registered `ContextClient`s and `Secret`s. |
| **Environment** | Deployment stage within a `VaultContext` (e.g., `Development`, `Staging`, `Production`, or any validated custom name `[A-Za-z0-9._-]`). Matched case-insensitively via `NormalizedEnvironment`. |
| **Path** | Hierarchical namespace prefix inside `(Context, Environment)`, inspired by configuration sections (e.g., `/`, `/ConnectionStrings`). Canonicalized with leading `/`, collapsed slashes, no trailing `/` (except root `/`), and no `..` segments. |
| **Key** | Name of a secret within a `Path` (e.g., `API_URL`, `OrdersDatabase`), allowed chars `[A-Za-z0-9._:-]`. Uniquely identified within `(ContextId, NormalizedEnvironment, Path, Key)`. |
| **Secret** | Logical secret identity tracking `CurrentVersion` and soft-delete state (`DeletedAtUtc`). Does **not** store plaintext or ciphertext directly; encrypted payloads live in `SecretVersion`. |
| **SecretVersion** | Immutable point-in-time value of a `Secret`, numbered sequentially (`1, 2, 3...`). Holds its own `Ciphertext`, `WrappedDek`, and `KekId`. Its encrypted plaintext value never changes; only `WrappedDek`/`KekId`/`RewrappedAtUtc` may be updated during lazy KEK re-wrapping. |
| **ContextClient** | A registered runtime client (`OAuthClientId`, matched against JWT `azp` / `client_id` in `OAuth` mode or an opaque SHA-256-hashed `dv_c_<id>.<secret>` bearer token with expiry + grace window in `Bearer` mode) authorized to read secrets for a specific `VaultContext` when calling from an IP matching `AllowedIpRanges` (exact IPv4/IPv6 or CIDR). |
| **AdminClient** | A globally registered admin client (`OAuthClientId`, unique, with required `AllowedIpRanges` CSV/CIDR, plus opaque `dv_a_<id>.<secret>` bearer token hash/expiry in `Bearer` mode) authorized for all administrative endpoints and cross-context secret reads whenever its caller IP matches `AllowedIpRanges`. Managed via `/api/v1/admin-clients` (with self-lockout guard on deleting the last client) and initially seeded during first-run onboarding. |
| **Admin Role** | Configured OAuth JWT role (`Auth:OAuth:AdminRole`, default `dotvault.Admin`) extracted from `RolesClaim` (default `roles`). Grants full management and secret-read access across contexts (OR'd with registered `AdminClient + IP` via `AdminAccessEvaluator`). |
| **DEK (Data Encryption Key)** | Fresh 256-bit random AES-GCM key generated per `SecretVersion` to encrypt that version's UTF-8 secret value. Stored only in wrapped form (`WrappedDek`) in the main database. |
| **KEK (Key Encryption Key)** | 256-bit random AES-GCM key managed by `IKeyManagementProvider` to wrap/unwrap DEKs. Valid for wrapping for **90 days** (`KekLifetimeDays`, configurable); retained indefinitely after expiry for unwrapping. |
| **Envelope Encryption** | Two-tier encryption: `KEK` wraps `DEK`; `DEK` encrypts secret plaintext. Enables key rotation without re-encrypting secret payloads. Persisted wire layout is a strict data contract: `[0x01][Nonce:12][Tag:16][Ciphertext:N]`. |
| **AAD (Associated Authenticated Data)** | Unencrypted authenticated context bound into AES-256-GCM tags to prevent ciphertext transplantation (`v1|{contextId:N}|{normalizedEnv}|{path}|{key}|{version}` for secret payloads; `kek:{kekId}` for wrapped DEKs; `master-kek:{kekId}` for KEK rows protected by `MasterKeyEncodedKeyProvider`; `v1|{direction}|{NORMALIZED_CONTEXT}|{NORMALIZED_ENV}` for wire transport envelopes where `direction` is `res:get`, `res:list`, `req:upsert`, or `req:bulk`). |
| **Wire Payload Encryption (`RSA-OAEP-256+A256CBC-HS256`)** | Application-layer transport encryption over HTTP(S) using media type `application/vnd.dotvault.encrypted+json` (`{ v: 1, alg, kid?, ek, iv, ct, tag }`). `DotVault.Client` sends a per-request ephemeral 2048-bit RSA JWK in `X-DotVault-Transport-Key` for encrypted secret reads; `DotVault.Cli` fetches `GET /api/v1/transport-key` from the server's in-memory auto-rotating `ServerTransportKeyRing` (`24h` rotation, `15m` grace) to encrypt secret writes. Controlled server-side by `DotVault:Server:TransportEncryption:Mode` (`Optional` default, or `Required`). |
| **Lazy DEK Re-wrapping** | On-demand key rotation during secret retrieval: if `SecretVersion.KekId != activeKek.KekId`, unwrap the DEK with the old KEK, re-wrap it with the active KEK, and persist `(WrappedDek, KekId, RewrappedAtUtc)` to DB **before** returning the plaintext secret. |
| **KMS Adapter (`IKeyManagementProvider`)** | External-boundary interface for KEK lifecycle and wrap/unwrap operations, dynamically loaded via `KeyManagement:Type` using `Type.GetType(...)`. Built-in assembly-qualified configuration contracts sharing `SqliteKekStore` (`.keys/keks.db`, auto-provisioned on launch): `DotVault.KeyManagement.DPAPIEncodedKeyProvider,DotVault.Server` (default; Windows `DataProtectionScope.LocalMachine` column encryption) and `DotVault.KeyManagement.MasterKeyEncodedKeyProvider,DotVault.Server` (cross-platform Linux/Windows/macOS AES-256-GCM column encryption using a 256-bit key from `DOTVAULT_SERVER_KMS_MASTER_KEY` or `DOTVAULT_SERVER_KMS_MASTER_KEY_FILE` with AAD `master-kek:{kekId}`). |

## Lifecycles & State Transitions

### Secret Lifecycle

```text
[NonExistent]
   │ PUT /secrets or POST /secrets/bulk
   ▼
[Active (CurrentVersion = 1..N, DeletedAtUtc = null)] ◄──┐
   │ PUT /secrets or POST /secrets/bulk:                 │
   │  - value changed or KEK rotated/expired -> N+1      │
   │  - value unchanged & active KEK valid -> no-op (N)  │
   │ DELETE /secrets (soft-delete)                       │ POST /secrets/recover
   ▼                                                     │
[SoftDeleted (DeletedAtUtc != null)] ────────────────────┘
   │  (GET returns 404; PUT/bulk returns 409 Conflict)
   │ DELETE /secrets/purge (Admin only; active secrets return 409)
   ▼
[Purged (hard-deleted with all SecretVersions)]
```

### KEK Lifecycle

```text
[Provisioned on startup or on-demand rotation]
   │ CreatedAtUtc = now, ExpiresAtUtc = now + KekLifetimeDays (default 90)
   ▼
[Active] ── used for WrapKeyAsync and UnwrapKeyAsync
   │ utcNow >= ExpiresAtUtc
   ▼
[Expired] ── NEVER deleted; used ONLY for UnwrapKeyAsync; triggers creation of a new Active KEK
```

## Input Normalization Rules

| Field | Validation & Normalization |
|---|---|
| `Context.Name` | 1–128 chars, `[A-Za-z0-9._-]`; stored as given, compared via `NormalizedName` (uppercase invariant). |
| `Secret.Environment` | 1–64 chars, `[A-Za-z0-9._-]`; stored as given, compared via `NormalizedEnvironment` (uppercase invariant). |
| `Secret.Path` | Trim, `\` -> `/`, ensure leading `/`, collapse `//`, strip trailing `/` unless `"/"`, reject `..` segments, max 512 chars. |
| `Secret.Key` | 1–256 chars, `[A-Za-z0-9._:-]`. |
| `ContextClient.AllowedIpRanges` | Non-empty CSV of exact IPv4/IPv6 (`IPAddress`) or CIDR (`IPNetwork`); reject invalid entries with `400 Bad Request`. |
