# Reference library trial 001 — TrillionAI Audit

Status: **source research complete for initial patterns; implementation evaluation in progress.** This is not a production qualification.

## Goal
Demonstrate that separate upstream source snapshots can improve an original proprietary Flutter/Node.js auditing platform through testable engineering decisions. Avoid transplanting upstream application code or assuming snapshots are deployed software.

## Examined source evidence

1. **OpenHands** — [upstream/docker/smoke-test.sh](https://github.com/Anselm04/OpenHands-Source-Code-Reference/blob/openhands-upstream-snapshot/upstream/docker/smoke-test.sh): checks a real running container's health, stability and optionally the rendered browser page; a green unit test is insufficient for actual runtime availability.
   - Decision: provide real localhost API integration test, retain independent runtime evidence separate from static checks. Future deployed smoke tests must check actual UI as well.
2. **Trigger.dev** — [upstream/SECURITY.md](https://github.com/Anselm04/TriggerDev-Source-Code-Reference/blob/trigger-dev-upstream-snapshot/upstream/SECURITY.md): explicitly separates trusted single-tenant self-hosted assumptions from stronger Cloud tenant security.
   - Decision: Audit API requires tenant-scoped credentials, cross-tenant isolation tests and refuses to expose the untrusted Docker execution runner over HTTP.
3. **OpenTelemetry JS** — [upstream/examples/esm-http-ts/index.ts](https://github.com/Anselm04/OpenTelemetry-Source-Code-Reference/blob/opentelemetry-js-upstream-snapshot/upstream/examples/esm-http-ts/index.ts): uses server spans, trace context propagation and instrumentation.
   - Decision: keep audit evidence timestamps and digests distinct from traces; production tracing will follow standard OpenTelemetry conventions with credential and evidence redaction. No telemetry exporter is currently deployed.
4. **Keycloak** — [upstream/docs/static-code-analysis.md](https://github.com/Anselm04/Keycloak-Source-Code-Reference/blob/keycloak-upstream-snapshot/upstream/docs/static-code-analysis.md): requires explicit cleanup ownership and detection of leaks.
   - Decision: ensure HTTP server, file handles, subprocesses and test resources are cleaned up, including failure paths.

## Trial boundaries
- OpenHands source snapshot MIT (review file-level notices before reuse).
- Trigger.dev root Apache-2.0; independently implement rather than transplant code.
- OpenTelemetry JavaScript root Apache-2.0.
- Keycloak root Apache-2.0.
- This trial imports **no upstream source** into TrillionAI Audit; uses researched design patterns only.

## Verifiable acceptance criteria
- Node TypeScript compile succeeds in a real environment.
- Audit unit tests pass.
- A real local HTTP audit request is authenticated, recomputes the artifact SHA-256, stores a classified report, rejects tampered source, prevents cross-tenant evidence access.
- Docker runtime is opt-in, bounded and disabled for remote request processing.
- Flutter analysis and widget test pass.
- AppForge post-build path accepts the report only when bound to its immutable final artifact; failed or unknown controls cannot count as an independent audit.
- No live customer credentials, paid infrastructure or production payments are needed to run this trial.

## Current gaps and blockers
Audit GitHub Actions has reported failed runs with no usable log/step details from the connected GitHub API. Tests have not yet been confirmed green. Secure tenant identity federation, durable external append-only vault, remote job queue, hosted runtime testing, Flutter end-to-end testing, signed external receipt trust and operational deployment have not been certified.

## Outcome recording
When CI is executable, record run IDs, commit SHA, exact build/test verdict, failed controls, costs and corrective actions here. Do not declare the trial successful based on source presence.
