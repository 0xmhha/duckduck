# DuckDuck

**Assemble personal AI agents like LEGO blocks. Edit their Brain without recompiling. Protect every boundary with mandatory guards and container isolation.**

DuckDuck is an open-source, data-centric SaaS and self-hostable platform for creating and operating personal AI agents.

- **Repository**: `https://github.com/0xmhha/duckduck.git`
- **Core Stack**: Go 1.26+ (6 isolated runtime roles in one binary), PostgreSQL 17+ (`FORCE ROW LEVEL SECURITY`), React 19 + TypeScript (warm deep orange `#EE6600`, WCAG 2.2 AA).
- **Status**: v0.1 Developer Preview (`M0` vertical stack).

> **Developer Preview Notice**: Do not connect production financial credentials or regulated sensitive personal data to the developer preview before full legal and security audit completion.

## Core Capabilities

1. **LEGO Block Assembly & Priority Control**: Combine `trigger`, `knowledge`, `model`, `tool`, `guard`, and `channel` blocks across a 9-stage deterministic Flow (`Trigger -> Intake Guard -> Context -> Think -> Action Guard -> Act -> Result -> Respond -> Record`) with adjustable slot priority (`waterfall`, `bail`, `merge`, `exclusive`).
2. **Zero-Recompile Versioned Brain**: Non-developers edit Persona, Skills, and Policy via form or text editor. Saving immediately creates an immutable content-addressed version (`jcs-nfc-sha256-v1`) and hot-applies to the next Run without restarts, with side-by-side Diff, Candidate testing, Blind A/B comparison, and one-click Rollback.
3. **Mandatory Guard & Single Egress**: Platform Guards (`GP-1`..`GP-9`) are fixed into the Flow and cannot be removed or bypassed by priority. An isolated `guard` process with its own database signs Ed25519 verdict proofs for every LLM (`GP-3`) and Tool (`GP-4`) call; `egress` is the sole outbound path with 6-class SSRF defense and surrogate secret injection.
4. **Isolated Sandbox Execution**: External web/file inspection and container MCP stdio plugins run in isolated containers via `sandboxd` (gVisor `runsc` on Linux production, opt-in hardened Docker container mode for macOS/Rancher development, and fail-closed `no_isolation` reporting).
5. **Plugin Marketplace & Ratings**: Official Ed25519-signed static catalog plus administrator-managed custom marketplaces (`Plugin@Market`), automated static/text/dynamic verification reports, granular per-agent consent, instant digest revocation, and user ratings.
6. **Calm, Accessible UX & "duck duck" Notifications**: Warm orange signals only when human attention is needed; in-app notifications play a subtle `"duck duck"` audio cue with quiet hours and accessibility alternatives.

## Architecture Overview

DuckDuck compiles to a single Go binary (`cmd/duckduck`) launched across 6 security-isolated roles over Unix Domain Sockets (self-hosted) or internal HTTPS (SaaS) with Ed25519 service-identity tokens:

| Role | Responsibility | Outbound Network |
|---|---|---|
| `core` | REST API, SSE outbox, auth, workspaces, assembly, Brain, marketplace, audit, retention, web UI | None (via `egress`) |
| `engine` | Trigger intake, scheduler, durable Run executor, approvals, MCP plugin host, Context packing | None |
| `guard` | `GP-1`..`GP-9` DLP/secret/injection inspection, pseudonymization, Ed25519 verdict proofs (Guard DB) | None (rules via `egress`) |
| `egress` | Allowlisted egress proxy, 6-class SSRF filter, surrogate secret injection, LLM provider layer | Sole general egress |
| `sandboxd` | Container sandbox lifecycle (`runsc` / hardened Docker), web/file inspection | None (container runtime only) |
| `keys` | Key hierarchy, batch DEK wrap/unwrap & HMAC, secret vault, service identity | External KMS URL only (optional) |

## Quick Start (Local Development)

Prerequisites: Go 1.26+, PostgreSQL 17+, Node.js 22+ / npm, optional Docker/Rancher Desktop.

```bash
# 1. Start local 6-role stack + PostgreSQL migrations + web UI
make dev

# 2. Run architecture import-boundary checks
go run ./tools/archcheck

# 3. Run Go unit, race, and PostgreSQL RLS integration tests
go test -race ./...

# 4. Build and test web UI
cd web && npm ci --ignore-scripts && npm run build && npm test
```

## Documentation Map

- **Handoff & Plan Checklists**: [`docs/50-handoff/01-claude-code-status-checklist.md`](docs/50-handoff/01-claude-code-status-checklist.md), [`docs/50-handoff/02-revised-plan-and-checklist.md`](docs/50-handoff/02-revised-plan-and-checklist.md)
- **Use Cases Master**: [`docs/10-planning/usecases-master.md`](docs/10-planning/usecases-master.md) (detailed catalog in [`docs/10-planning/usecases.md`](docs/10-planning/usecases.md))
- **Feature List Master**: [`docs/20-features/feature-catalog.md`](docs/20-features/feature-catalog.md) (detailed domain specs in `docs/20-features/F-100..F-900`)
- **Product Architecture Master**: [`docs/30-architecture/product-architecture.md`](docs/30-architecture/product-architecture.md) (detailed ADRs & schemas in `docs/30-architecture/`)
- **Phase 4 Module Designs**: [`docs/40-modules/README.md`](docs/40-modules/README.md) (`M-01`..`M-09`)
- **Verification & Test Master**: [`docs/60-verification/test-verification-master.md`](docs/60-verification/test-verification-master.md)

## Licensing

DuckDuck uses a dual-boundary license layout (see [`docs/00-governance/licensing.md`](docs/00-governance/licensing.md)):

- **Platform Core** (`cmd/`, `internal/`, `migrations/`, `web/`, `tools/`): `AGPL-3.0-only` ([`LICENSE`](LICENSE)).
- **Plugin Ecosystem & Client Boundaries** (`spec/`, `sdk/`, `clients/`): `Apache-2.0` ([`LICENSES/Apache-2.0.txt`](LICENSES/Apache-2.0.txt), with standalone `LICENSE` files inside each directory).
