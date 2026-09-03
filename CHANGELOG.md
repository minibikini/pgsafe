# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-09-04

Initial public release of **pgsafe** — safe PostgreSQL disaster recovery tooling for humans and autonomous agents.

### Added

- **Core Invariant**: "False negatives are acceptable. False confidence is prohibited." All health and recovery states require positive, independent semantic proof.
- **Diagnostics**:
  - `pgsafe status`: High-level cluster recoverability check (`SAFE`, `DEGRADED`, `UNSAFE`, `ERROR`).
  - `pgsafe doctor`: Detailed rule-based inspection across PostgreSQL runtime, WAL archiving, pgBackRest repository, and persistent drill history.
- **Safe Convergence**:
  - `pgsafe plan`: Non-mutating calculation of required configuration changes (POSIX or S3 repository, WAL archiving, systemd backup timers).
  - `pgsafe apply`: Deterministic execution with Compare-And-Swap (CAS) before-state hash guards to prevent applying stale configurations.
- **Operations & Assurance**:
  - `pgsafe backup`: On-demand backup execution with post-creation metadata verification.
  - `pgsafe drill`: Isolated, non-destructive recovery drill in a sandbox on an ephemeral port. Proves backup bootability and records trusted evidence at `/var/lib/pgsafe/drill.json`.
  - `pgsafe restore`: Safe restoration into an isolated target directory with cluster bootability verification. Rejects in-place overwrites and foreign tablespaces.
- **CLI & Machine Integration**:
  - `pgsafe version` command and `--version` / `-v` flags.
  - Consistent `--json` flag for machine readability across all commands.
  - Structured exit codes: `0` (SAFE / Converged / Verified), `1` (DEGRADED / Exec failure), `2` (UNSAFE / Blocked), `3` (ERROR / Ambiguous).
- **Validated Environments**:
  - Full real-host recovery workflow proven on **Ubuntu 24.04 / PostgreSQL 16**.
  - Full real-host recovery workflow proven on **Debian 12 / PostgreSQL 15** (including systemd 252 uninstalled timer state handling).
- **Intended Compatibility Scope**:
  - Systemd-managed Debian/Ubuntu hosts with single PostgreSQL instances (versions 15–18).
  - Linux `amd64` and `arm64` statically compiled standalone binaries.
