# Runtime execution security boundary

This repository contains an opt-in Docker runner for approved local test files only; it is NOT available via the customer-facing API. It runs `node --test <relative-test-file>` with Docker flags:
- `--pull=never`, a locally cached immutable digest, no network.
- Unprivileged user, all Linux capabilities dropped, no new privileges.
- Read-only source bind, read-only root filesystem and isolated writable tmpfs.
- 1 CPU, 512 MB RAM, 64 process limit and 60-second maximum by default.
- Bounded stdout/stderr, no inherited application environment or secrets.

Enable only on dedicated, secured Linux workers under an operator's authorisation, using `AUDIT_ENABLE_SANDBOX=1`. Do **not** mount the Docker socket into an untrusted container or expose host Docker daemon credentials. Docker on its own is not a formal containment guarantee against hostile code; production must add rootless daemon, seccomp/AppArmor, hardened container host, network egress policy, per-tenant worker isolation and adversarial testing.

A runtime test cannot be marked as passing without actual Docker process exit status zero. This runner is currently a lower-level component, not a completed scheduled audit service or commercial qualification.
