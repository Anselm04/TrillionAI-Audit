# TrillionAI Audit

**Private proprietary software verification platform — active engineering development, NOT production-ready.**

TrillionAI Audit is designed for (1) TrillionAI internal quality assurance, (2) AppForge source and build verification, (3) standalone audit-readiness subscriptions, and (4) future auditor workspaces. Formal independent audit opinions and accredited certification remain external.

## Implemented foundations (engineering branch)

- TypeScript offline static scanner and API endpoint `POST /v1/audits/static`
- AppForge immutable artifact integrity verification (server recomputes SHA-256 source digest)
- Short-lived HMAC service bearer tokens with explicit tenant and scope
- Per-tenant, AES-256-GCM encrypted evidence envelopes and integrity MACs in a LOCAL private file vault
- Explicit pass/fail/not-assessed control findings, never a fake universal pass
- Separate local opt-in pinned-image Docker `node --test` execution with resource caps, no network and explicit cleanup; **not remotely callable**
- Flutter read-only evidence viewer source in `dashboard/`
- Source and vault tests plus real local HTTP integration tests
- AppForge integration branch and engineering contract
- [Reference-library pilot results and source evidence](docs/REFERENCE-LIBRARY-TRIAL-001.md)

## NOT yet complete or independently verified

GitHub Actions reports a failure with no executed job steps reported via the connected API. **Do not merge or advertise test success** until actual tests run and pass. A production-grade identity provider, database-backed encrypted vault with independently held append-only checkpoints, hardened isolated worker fleet, rate limiting, audited service credentials, source-safe sandbox, signing key rotation, subscriptions, signed trusted receipt exchange, runtime build verification and operational SLO monitoring are still outstanding.

Static scanner results are **not** full runtime verification, penetration testing, SOC 2 attestation, ISO certification, or official auditor opinions. The Flutter viewer has not yet passed a verified real Flutter build.

## Development

Node.js 22+ and Flutter SDK when testing the dashboard:

```bash
npm install
npm run typecheck
npm test
npm run build
# Offline bounded static check; reports incomplete/failed truthfully:
npm run audit -- /path/to/project /safe/path/audit-report.json
# Flutter:
cd dashboard
flutter pub get
flutter analyze
flutter test
```

API operates locally by default. It requires private 32-byte hex values `AUDIT_AUTH_KEY`, `AUDIT_ENCRYPTION_KEY`, `AUDIT_SIGNING_KEY` and optionally `AUDIT_VAULT_DIR`, `AUDIT_PORT` before starting. Don't commit or paste secrets into GitHub. Local service keys require a proper managed key lifecycle before production. All remote access requires a trusted TLS termination and appropriate authentication architecture; never run this prototype open to the internet.

## Commercial model

Planning subscription targets USD 39 / 99 / 249 / 699 per month with measured usage ceilings; not a live sales offer or certified profitability calculation. No paid infrastructure was activated for this engineering work.

## Reuse and licence rules

All source reference repositories remain separated. The source snapshots inform original engineering patterns only; no wholesale copying or merger of incompatible third-party commercial source.

Copyright TrillionAI Tech. All rights reserved.
