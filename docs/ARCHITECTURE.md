# TrillionAI Audit — engineering architecture

## Purpose
Standalone self-audit SaaS; internal evidence collection; mandatory AppForge build verification; future professional auditor tooling. Independent certification and audit opinions remain external.

## Trust boundaries
- Local collector: reads local project files; NEVER executes untrusted code.
- No customer-provided filesystem path accepted through a network endpoint.
- Evidence hashes are SHA-256 integrity references, NOT proof of source authenticity.
- An independent signing key, append-only evidence storage, identity controls, and off-system checkpoints are FUTURE milestones, not present features.
- Fail closed: unassessed requirements are explicitly `not_assessed`; mandatory unknowns cannot yield a release-approved claim.
- Future dynamic build/testing must run in isolated ephemeral workers with disabled network access by default, no secrets, strict CPU/memory/time ceilings, and controlled artifact egress.
- Internal reports are not independent SOC 2 opinions, ISO certifications, or penetration tests.

## Service interfaces
Planned: versioned Node.js audit API, Flutter dashboard, PostgreSQL evidence records, read-only TrillionAI Connect integration, AppForge verification webhooks with idempotency and signed callbacks.
Initial implemented slice: offline TypeScript collector, JSON report, content digests, deterministic findings and Node test suite.

## Cost and billing controls
Target monthly pricing USD: Starter 39, Builder 99, Business 249, Agency 699. Not live or financially validated. No billing integration or paid worker activation.
Budgets must be enforced at job admission before full execution. No unlimited audits. Measure compute, storage and support before publishing prices.

## First production milestones
1. Deterministic collector with incomplete-state handling and repeatable tests.
2. Signed immutable evidence and robust secret/redaction rules.
3. Authenticated multi-tenant API and PostgreSQL transactions.
4. Sandboxed build, integration and vulnerability test workers.
5. Flutter dashboard and audit comparison features.
6. Real AppForge plugin integration and complete customer acceptance tests.
7. External testing, cost benchmarking and only then commercial launch.
