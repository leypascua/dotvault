# DotVault Knowledgebase (`.docs/`)

This directory holds the authoritative, git-tracked documentation for DotVault's domain ontology, feature status, technical challenges, architectural decisions, and coding standards.

*(Planning drafts in `specs/**` are gitignored and ephemeral; durable facts belong here.)*

## Index

| File | Summary |
|---|---|
| [domain-ontology.md](domain-ontology.md) | Core entities (`VaultContext`, `ContextClient`, `AdminClient`, `Secret`, `SecretVersion`), envelope wire layout, KMS reflection contract, lifecycles, and normalization rules. |
| [features-and-challenges.md](features-and-challenges.md) | Feature status matrix (current milestones vs deferred) and known technical challenges with mitigations. |
| [decisions.md](decisions.md) | Architectural Decision Log (`ADR-001`–`ADR-012`) covering DPAPI/SQLite, lazy DEK re-wrapping, migrations CLI, config precedence, auth, onboarding, and approved OSS packages. |
| [code-style.md](code-style.md) | CQS/SRP, 20-line method cap, `Result<T>`/`Error` pattern, `DotVaultDbContext` extension methods, security checklist, and high-value testing standards. |

## Maintenance Rules

1. **Update notes in the same change as code.** When implementing a feature slice, update status markers (`Planned` -> `In Progress` -> `Implemented`) and verify entity/endpoint facts match the code.
2. **Keep notes atomic and scannable.** Prefer tables and concise bullets over prose; link across notes rather than duplicating definitions.
3. **Record every non-obvious trade-off in `decisions.md`** as a new numbered ADR (`ADR-009`, ...) with context, decision, and consequences.
4. **Never store secrets, tokens, connection strings, or local `.env` values in `.docs/`.** Use synthetic placeholders only.
