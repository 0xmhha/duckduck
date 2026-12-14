# Contributing to DuckDuck

Thank you for contributing to DuckDuck.

## Contribution Licensing Rules

DuckDuck separates its core platform from its plugin and client boundaries (see `docs/00-governance/licensing.md`):

| Area | License | Required Contribution Check |
|---|---|---|
| Core platform (`cmd/`, `internal/`, `migrations/`, `web/`, `tools/`) | `AGPL-3.0-only` | Contributor License Agreement (CLA — formal text and legal entity designation pending legal review `L-02`) |
| Plugin/Client boundaries (`spec/`, `sdk/`, `clients/`) | `Apache-2.0` | Developer Certificate of Origin (`git commit -s` with `Signed-off-by`) |
| Changes touching both areas | Both | Both CLA acceptance and DCO sign-off |

### Dependency Rules

1. Core Go and TypeScript dependencies must use permissive licenses from the allowlist in `docs/30-architecture/dependency-policy.md`.
2. `spec/`, `sdk/`, and `clients/` are independent modules and must never import core packages (`tools/archcheck` enforces this in CI).
3. Every new direct dependency must be recorded with its SPDX license and justification.

## Security & Hygiene Checks Before Pull Requests

1. Run `go run ./tools/archcheck` to verify process-role, egress, database, and Apache-2.0 import boundaries.
2. Run `go test -race ./...` and `cd web && npm test && npm run build`.
3. Run `betterleaks git .` to ensure zero secrets, keys, tokens, or credentials are committed.
4. Use clear English Conventional Commits (`feat:`, `fix:`, `docs:`, `security:`, `test:`).
5. Never commit `.env`, private keys, real API tokens, or internal-only URLs/identifiers.
