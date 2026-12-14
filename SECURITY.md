# Security Policy

## Reporting a Vulnerability

Do **not** open a public GitHub issue for security vulnerabilities, sandbox escapes, guard bypasses, secret leaks, or malicious plugins.

Please report vulnerabilities privately via GitHub Security Advisories on `https://github.com/0xmhha/duckduck`.

Include:
- Affected role or component (`core`, `engine`, `guard`, `egress`, `sandboxd`, `keys`, `web`, `sdk`)
- Minimal reproduction steps and impact assessment
- Relevant logs with all secrets or personal data removed

## Security Architecture Highlights

- **Fail-Closed Guards (`GP-1`..`GP-9`)**: Outbound LLM and Tool requests require valid Ed25519 verdict proofs issued by the isolated `guard` process.
- **Single Egress & Surrogate Secrets**: Credentials are never passed to LLMs, tool arguments, logs, or sandboxes; `egress` injects secrets strictly after destination verification.
- **Tenant Isolation**: Every workspace table enforces PostgreSQL `FORCE ROW LEVEL SECURITY` with `NOBYPASSRLS` roles, composite tenant keys, and AEAD associated-data binding.
- **Plugin Revocation**: Malicious or vulnerable plugin digests are revoked via the signed revocation list and disabled before execution.

## Supported Versions

During the v0.1 Developer Preview, security fixes are applied to the `main` branch.
