# pgsafe v0.1 Specification

## 1. Purpose

`pgsafe` is a safe, deterministic PostgreSQL disaster recovery tool for humans and autonomous AI agents.

Its primary mission:
> Determine whether a PostgreSQL instance is actually recoverable, explain why, plan and converge necessary configurations, execute backups and isolated recovery drills, and safely restore clusters—without ever giving false confidence.

`pgsafe` is built on a core invariant:
> **False negatives are acceptable. False confidence is prohibited.**
> No command may return `SAFE`, `SUCCESS`, `VERIFIED`, or `CONVERGED` without positive, independently verified semantic proof.

---

## 2. Scope (v0.1)

### 2.1 Commands
v0.1 implements seven core subcommands:
- `pgsafe status`: High-level summary of PostgreSQL recoverability.
- `pgsafe doctor`: Granular diagnostic check evaluation with actionable findings.
- `pgsafe plan`: Pure, non-mutating calculation of required configuration changes.
- `pgsafe apply`: Deterministic execution and convergence of planned changes with CAS guarantees.
- `pgsafe backup`: On-demand backup execution with post-creation verification.
- `pgsafe drill`: Isolated disaster recovery simulation and persistent evidence generation.
- `pgsafe restore`: Safe restoration and verification into a dedicated, separate directory.

### 2.2 Supported Environment
- **Operating Systems**: Linux (Debian / Ubuntu native systemd-managed hosts).
- **PostgreSQL Versions**: 15, 16, 17, 18 installed via standard package managers (`postgresql-<version>`) and managed by systemd (`postgresql@<ver>-<cluster>.service`).
- **Cluster Topology**: Single exact primary cluster on host. If multiple running clusters are detected, operations refuse to guess and return `postgres_cluster_ambiguous` (Exit Code 3).
- **Backup Engine**: pgBackRest (POSIX local repository or dedicated storage).

### 2.3 Explicit Out-of-Scope (v0.1)
The following are intentionally not supported in v0.1 and fail closed with structured errors:
- Containerized instances (Docker, Kubernetes).
- Cloud-managed databases (AWS RDS, GCP Cloud SQL, Supabase, Neon).
- Multi-node clustering engines (Patroni, repmgr).
- In-place restore overwriting the active cluster's `data_directory`.
- Restoring backups containing user tablespaces outside `PGDATA`.

---

## 3. Architecture & Core Invariants

### 3.1 Refuse > Guess
If host state is ambiguous, permissions are insufficient, or cluster identity cannot be bound with 100% certainty, `pgsafe` aborts before mutation. It never applies heuristics or makes probabilistic assumptions.

### 3.2 Read-Only by Default
`status`, `doctor`, and `plan` commands are strictly read-only. They never write to disk, modify configurations, restart services, or execute backup/restore operations.

### 3.3 Managed Files Lifecycle
`pgsafe` enforces strict ownership and permission boundaries on all managed artifacts:
- PostgreSQL config drop-in: `/etc/postgresql/<version>/<cluster>/conf.d/99-pgsafe.conf` (mode `0640`, owner `root:postgres`).
- pgBackRest config: `/etc/pgbackrest/conf.d/pgsafe.conf` (mode `0640`, owner `root:postgres`, no plaintext secrets).
- pgBackRest secrets: `/etc/pgbackrest/conf.d/pgsafe-secrets.conf` (mode `0640`, owner `root:postgres`).
- Recovery evidence: directory `/var/lib/pgsafe` (mode `0755`, owner `root:root`), file `/var/lib/pgsafe/drill.json` (mode `0644`, owner `root:root`).
- Backup timers: `/etc/systemd/system/pgsafe-backup-full.{service,timer}` and `/etc/systemd/system/pgsafe-backup-diff.{service,timer}`.

---

## 4. Subcommand Specifications

### 4.1 `pgsafe status` & `pgsafe doctor`
- Inspect active PostgreSQL running state, WAL archiving posture, and pgBackRest repository.
- Inspect persistent recovery evidence from `/var/lib/pgsafe/drill.json`.
- Evaluate explicit health rules against observed facts.
- Status definitions:
  - **`SAFE`** (Exit Code 0): Verified backup exists, WAL archiving is active, and an isolated recovery drill matching the active cluster's `system_identifier` has completed successfully within the last 30 days.
  - **`DEGRADED`** (Exit Code 1): A recovery path exists, but assurance is missing or aged (e.g. valid backup exists but no successful drill on record).
  - **`UNSAFE`** (Exit Code 2): No viable recovery path (PostgreSQL stopped, archiving disabled, no backups, or foreign drill evidence).
  - **`ERROR`** (Exit Code 3): Inspection failed or environment is ambiguous.

### 4.2 `pgsafe plan`
- Accepts desired repository configuration (`--repo-type=posix|s3`, retention, schedules).
- Performs a pure diff between current system state and desired state.
- Generates a versioned `PlanDocument` (`schema_version: 2`) with explicit operations and postconditions.
- Refuses to overwrite unmanaged custom pgBackRest configurations or existing foreign `archive_command`s.

### 4.3 `pgsafe apply`
- Applies a previously saved plan file (`--plan <file>`) or computes and applies on the fly.
- Executes Compare-And-Swap (CAS) guards on before-state hashes. If state drifts, apply aborts with `stale_plan_precondition_failed` before executing destructive steps.
- Executes planned operations deterministically.
- Validates system state hasn't drifted before making mutations (`stale_plan_precondition_failed`).
- Employs idempotent mutation: safe to re-run anytime.

### 4.4 `pgsafe backup`
- Takes an on-demand backup (`--type=full|diff|incr`, `--stanza=<name>`).
- Enforces exact stanza matching against active PostgreSQL cluster identity.
- Refuses invalid types before invocation.
- **Positive Semantic Proof**: Snapshots pre-existing backup labels, invokes `pgbackrest backup`, and independently inspects repository metadata afterwards.
- **Fail-Closed Guarantee**: If `pgbackrest` exits 0 but no new backup label appears, or if post-discovery fails, the command fails with `backup_not_created` or `backup_post_discovery_failed`. It never synthesizes a success report.

### 4.5 `pgsafe drill`
- Simulates an isolated disaster recovery without affecting the running primary cluster.
- Deterministically selects the latest available backup using `StoppedAt` with `Label` tie-break.
- Creates an invocation-owned temporary workspace, normally under `/var/lib/postgresql` with `/tmp` fallback.
- Restores the selected backup passing an explicit `--set=<label>`.
- Writes a dedicated verification config (`postgresql.conf`) binding to an ephemeral unused port (e.g. 5433+) and unix socket, disabling archiving and external replication.
- Boots verification instance using the exact binary path `/usr/lib/postgresql/<major>/bin/pg_ctl` (no PATH fallback).
- Connects over unix socket, verifies promote/writable state, and verifies `SELECT system_identifier` matches the primary cluster.
- **Stop Proof**: Shuts down the verification instance via bounded immediate stop (`-m immediate`) + positive stop proof confirming the process has terminated. If stop cannot be positively proven, the workspace directory is preserved on disk.
- **Crash-Safe Persistence**: Atomically writes evidence to `/var/lib/pgsafe/drill.json` using temp-file write, chmod 0644, `fsync()`, atomic `rename()`, and directory `fsync()`.

### 4.6 `pgsafe restore`
- Restores a backup to an explicit target directory (`--target <path>`).
- **Target Guards**: Refuses if `--target` is missing, already exists, overlaps with live `data_directory`, resides on a symlink escape, or contains shell/option injection characters.
- **Tablespaces Invariant**: Refuses backups containing user tablespaces before filesystem mutation.
- Restores via `pgbackrest restore`, performs isolated bootstrap verification on an ephemeral port, verifies `system_identifier`, and cleanly halts verification before handing ownership to the operator.
- Preserves the target directory if stop verification fails.

---

## 5. Exit Code Reference

Exit codes are command-specific:

| Command | `0` | `1` | `2` | `3` |
|---|---|---|---|---|
| `status` / `doctor` | `SAFE` | `DEGRADED` | `UNSAFE` | `ERROR` (discovery failed / ambiguous) |
| `plan` | Plan generated successfully | *(not used)* | Blocked (invalid / conflict) | `ERROR` (discovery failed / ambiguous) |
| `apply` | Converged | Execution failure | Blocked (precondition / mismatch) | `ERROR` (discovery failed / ambiguous) |
| `backup` | `SAFE` | `DEGRADED` (valid backup, drill pending) | `UNSAFE` / `backup_base_required` | `ERROR` (discovery failed / ambiguous) |
| `drill` | `SAFE` (verified & persisted) | `DEGRADED` | `UNSAFE` / `drill_stop_failed` | `ERROR` (discovery failed / ambiguous) |
| `restore` | Restore verified & completed | *(not used)* | Refusal / Unsafe target / Verify fail | `ERROR` (discovery failed / ambiguous) |

---

## 6. Machine Interface (`--json`)

Every subcommand supports `--json` globally or locally:
```bash
pgsafe --json <subcommand>
pgsafe <subcommand> --json
```

**Stream Guarantee**:
After successful Cobra argument/flag parsing and command dispatch, `--json` reserves `stdout` exclusively for structured JSON output. Pre-dispatch Cobra parse errors (such as unknown flags) may produce `stderr`-only diagnostics and exit 3; agents must not expect an operation JSON document on stdout in that case.

Agents MUST branch on `error.code`. For full JSON schemas and stable error codes, consult [docs/AGENT_CONTRACT.md](docs/AGENT_CONTRACT.md).
