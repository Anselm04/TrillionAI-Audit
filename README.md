# TrillionAI Audit

**Private, proprietary engineering verification platform — early foundation, not production-ready.**

TrillionAI Audit is intended to support internal engineering safety checks, mandatory AppForge generated-product verification, a standalone subscription SaaS and future licensed auditor workspaces. It does **not** issue official ISO certifications, SOC 2 opinions or independent audit attestations.

## Current implemented foundation

- Offline, read-only Node.js/TypeScript static source collector
- Deterministic findings for manifests, dependency lockfiles, test-file presence, CI configuration, potential environment-file exposure
- SHA-256 content digests and reproducible source inventory
- Explicit **fail**, **pass**, **not_assessed** outcomes and release-ineligible decisions for unassessed mandatory controls
- Node test suite and GitHub Actions checks
- AppForge integration contract and architecture notes

**Not yet implemented:** sandboxed runtime testing, cryptographic signatures, immutable external evidence storage, multi-tenant API, Flutter dashboard, live billing, or AppForge integration. Do not present this version as a commercial product or proof of runtime security.

## Local development

Requires Node.js 22+.

```bash
npm install
npm run typecheck
npm test
npm run build
npm run audit -- /path/to/project /path/outside/project/audit-report.json
```

The audit CLI intentionally exits nonzero for blocked or incomplete decisions. It rejects existing output files rather than overwriting audit history. A file digest protects against unnoticed edits when compared to a trusted previous digest but does not by itself prove source authenticity.

Never run the scanner against a customer source tree without authorisation. The collector does not execute customer code, does not follow symbolic links, and caps input size.

## Project directions

See [architecture](docs/ARCHITECTURE.md) and the [AppForge integration design](docs/APPFORGE-CONTRACT.md). The target commercial subscription tiers are USD $39 / $99 / $249 / $699 monthly, subject to actual benchmarked costs and validated margins; these are not live checkout prices.

## Security principles

Fail closed, least privilege, complete evidence provenance, independent external assurance for official certifications, no fake passed tests, no silent audit overrides, no paid infrastructure until explicitly approved.

Copyright TrillionAI Tech. All rights reserved.
