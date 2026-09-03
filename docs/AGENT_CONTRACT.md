# pgsafe Agent Integration Contract (v0.1)

This document is the authoritative machine-consumer interface specification for AI agents, automation workflows, and orchestrators driving `pgsafe`.

---

## 1. General Principles

### 1.1 Invariant: No False Confidence
> **False negatives are acceptable. False confidence is prohibited.**
> Never assume recoverability from an exit code 0 alone without verifying structured semantic postconditions.

### 1.2 Invocation & JSON Output
Every `pgsafe` subcommand supports the `--json` flag. The flag can be placed globally or locally:
```bash
pgsafe --json <subcommand> [flags]
pgsafe <subcommand> --json [flags]
```
Both invocations are strictly equivalent and guaranteed to produce valid JSON on `stdout`.

- **`stdout`**: When `--json` is supplied, `stdout` is reserved exclusively for the machine-readable JSON document. No human logs or progress bars are emitted to `stdout`.
- **`stderr`**: Informational diagnostics, panics, or low-level OS errors may appear on `stderr`.
- **Timestamps**: All timestamps in JSON are formatted in RFC3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
- **`schema_version`**: An integer indicating the document schema version. Breaking changes increment `schema_version`.
- **`tool_version`**: Semantic version string of the binary (e.g. `0.1.0` or git commit tag).

---

## 2. Exit Code Classes

The CLI exit code signals top-level operational or recovery posture. Exit codes are strictly defined per command:

| Command | `0` | `1` | `2` | `3` |
|---|---|---|---|---|
| `status` / `doctor` | `SAFE` (proven) | `DEGRADED` (missing drill / aged) | `UNSAFE` (no valid path / down) | `ERROR` (discovery failed / ambiguous) |
| `plan` | Plan generated successfully | *(not used)* | Planning blocked / validation failure | `ERROR` (discovery failed / ambiguous) |
| `apply` | Converged / applied successfully | Non-blocking failure / execution error | Blocked (precondition failed / stale plan) | `ERROR` (discovery failed / ambiguous) |
| `backup` | `SAFE` (post-backup verified safe) | `DEGRADED` (backup created, drill pending) | `UNSAFE` / Execution failed / base required | `ERROR` (discovery failed / ambiguous) |
| `drill` | `SAFE` (drill verified & proven) | `DEGRADED` (stale evidence / degraded) | `UNSAFE` / Stop failed / Verification failed | `ERROR` (discovery failed / ambiguous) |
| `restore` | Restore succeeded & verified | *(not used)* | Refusal / Unsafe target / Verification failed | `ERROR` (discovery failed / ambiguous) |

---

## 3. Safety States & Semantic Enums

| State | Context | Meaning |
|---|---|---|
| `safe` | `status`, `doctor`, `drill`, `backup` | Positive proof exists: cluster is running, WAL archiving is verified via `last_archived_at`, at least one valid base backup metadata entry exists, and an isolated drill with matching `system_identifier` succeeded within 30 days. |
| `degraded` | `status`, `doctor`, `drill`, `backup` | A recovery path exists (valid backup and/or WAL), but full assurance is missing (e.g., drill missing, stale >30d, verified backup pruned from repository). |
| `unsafe` | `status`, `doctor`, `drill`, `backup` | No acceptable recovery path. Either PostgreSQL is down/uninspectable, WAL archiving is off/broken, repo is unreachable, or recovery drill failed/mismatched. |
| `converged` | `apply` | All planned operations have reached the desired target configuration state. |
| `blocked` | `apply` | Apply aborted prior to mutation because system state drifted or safety preconditions were violated. |
| `partial` | `apply` | Apply was interrupted or failed midway through the operation chain. |
| `dry_run` | `apply` | Preconditions were validated without mutating the system. |
| `success` | `backup`, `drill`, `restore` | The operational command completed and fulfilled its semantic postcondition. |
| `failed` | `backup`, `drill`, `restore` | The operation failed or its postcondition could not be proven. |

---

## 4. Error Contract

Errors are emitted in two distinct structured formats depending on the failure stage:

### 4.1 Early CLI Failure Envelope & Flag Parsing Limitations
Once command dispatch reaches pgsafe command handling, `--json` reserves stdout for structured output.

Cobra argument/flag parsing errors that occur before command dispatch may produce stderr-only diagnostics and exit 3; agents must not expect an operation JSON document in that case.

When an error occurs during early command dispatch (e.g. discovery crashes, malformed input files, preflight failures), pgsafe emits an early failure envelope:
```json
{
  "schema_version": 1,
  "error": {
    "code": "stable_error_code",
    "message": "Human readable explanation of the failure",
    "detail": "Underlying command output or context"
  }
}
```

### 4.2 Operation Reports with Embedded Error
When an operational command (`apply`, `backup`, `drill`, `restore`) encounters a failure during execution or postcondition validation, it outputs its standard top-level JSON report with `status: "failed"` (or `"blocked"` for apply) and an embedded `error` object:
```json
{
  "schema_version": 1,
  "status": "failed",
  "error": {
    "code": "drill_stop_failed",
    "message": "failed to positively stop isolated verification cluster",
    "detail": "pg_ctl stop timed out"
  }
}
```

### 4.3 Stable Error Codes for Branching

Agents MUST branch on `error.code`, never parse `message` or `detail`.

#### Discovery & Preflight
- `discovery_failed`: Host inspection or PostgreSQL connection failed.
- `postgres_cluster_ambiguous`: Multiple running PostgreSQL clusters discovered; refusal to guess.
- `pgbackrest_not_installed`: pgBackRest binary not present on host.
- `pgbackrest_not_configured`: No stanza or repository configured.
- `pgbackrest_stanza_mismatch`: Stanza does not match the active cluster's `system_identifier`.
- `target_cluster_mismatch`: Plan was generated for a different cluster than the active one.

#### Planning & Apply
- `plan_file_read_failed`: Cannot read the plan file.
- `plan_file_parse_failed`: Plan JSON is malformed.
- `plan_invalid`: Plan document is missing required postconditions or fields.
- `plan_security_violation`: Plan validation failed (tamper detection or unmanaged mutation).
- `target_cluster_mismatch`: Plan was generated for a different cluster identity than active target.
- `stale_plan_precondition_failed`: System state drifted between `plan` and `apply`; precondition check failed.
- `stale_plan_mutation_conflict`: Concurrent host mutation detected during execution phase.
- `stale_plan_secret_rotated`: Secret environment variable value changed since plan generation.
- `secret_source_unavailable`: Required environment variable for repository secret is unset or empty.
- `secret_value_invalid`: Secret value contains illegal characters (e.g. carriage returns).
- `secret_materialize_failed`: Failed to write repository secrets file with secure permissions.
- `secret_remove_failed`: Failed to remove secrets file during cleanup.
- `secrets_format_invalid`: Malformed or conflicting secret parameters.
- `managed_config_conflict`: Existing unmanaged configuration file conflicts with pgsafe.
- `pgbackrest_config_conflict`: Existing unmanaged pgBackRest configuration file conflicts with pgsafe.
- `postgres_version_unsupported`: Discovered PostgreSQL major version is not supported (15–18 supported).
- `postgres_setting_shadowed`: Setting configured in managed file is overridden by another configuration file.
- `postgres_setting_value_mismatch`: PostgreSQL active setting value does not match planned postcondition after reload.
- `postgres_config_snapshot_failed`: Failed to snapshot existing PostgreSQL config before mutation.
- `postgres_config_write_failed`: Failed to write managed `99-pgsafe.conf`.
- `postgres_config_rollback_failed`: Failed to restore original configuration snapshot after apply failure.
- `postgres_config_validation_failed`: Generated PostgreSQL configuration failed validation.
- `package_install_failed`: Package manager failed to install `pgbackrest`.
- `default_config_remove_failed`: Failed to remove default package configuration file.
- `service_restart_failed`: PostgreSQL systemd service failed to restart.
- `service_reload_failed`: PostgreSQL systemd service failed to reload configuration.
- `stanza_create_failed`: `pgbackrest stanza-create` command failed.
- `systemd_unit_write_failed`: Failed to write systemd backup timer or service unit.
- `systemd_daemon_reload_failed`: `systemctl daemon-reload` failed.
- `systemd_unit_enable_failed`: Failed to enable or start systemd timer unit.

#### Backup
- `backup_type_invalid`: `--type` was not one of `full`, `diff`, `incr`.
- `backup_base_required`: Explicit `diff` or `incr` requested, but no previous base backup exists in repository.
- `backup_execution_failed`: `pgbackrest backup` execution failed (exit code != 0).
- `backup_post_discovery_failed`: Post-backup discovery failed; cannot verify backup creation.
- `backup_not_created`: `pgbackrest` exited 0, but no new backup appeared in repository.
- `backup_ambiguous_creation`: More than one new backup appeared in repository simultaneously.
- `backup_identity_mismatch`: Cluster identity or stanza changed during backup, or newly created backup references foreign database generation.
- `pgbackrest_not_installed`: `pgbackrest` binary is missing.
- `pgbackrest_not_configured`: Stanza or repository is not configured.

#### Drill
- `no_backups_found`: No backups exist in the repository to restore from.
- `pgbackrest_not_configured`: Stanza or repository is not configured.
- `verification_binary_not_found`: Exact PostgreSQL `/usr/lib/postgresql/<major>/bin/pg_ctl` not found.
- `workspace_creation_failed`: Failed to create isolated temporary scratch workspace directory.
- `port_allocation_failed`: Failed to allocate ephemeral TCP port for isolated verification.
- `restore_execution_failed`: `pgbackrest restore` into isolated workspace failed or backup metadata uninspectable.
- `restored_config_uninspectable`: `postgresql.auto.conf` could not be read after restore.
- `restored_config_unsafe`: `postgresql.auto.conf` contains unsafe non-whitelisted settings.
- `verification_config_failed`: Failed to write dedicated isolated verification configuration.
- `drill_startup_failed`: Isolated verification cluster failed to start.
- `drill_connection_failed`: Cannot connect to isolated verification cluster.
- `drill_verification_failed`: Verification queries failed (e.g. cluster remained in recovery or catalog scan error).
- `drill_identity_mismatch`: Restored cluster's `system_identifier` differs from primary cluster (or backup belongs to foreign DB generation).
- `drill_stop_failed`: Failed to positively stop isolated verification cluster; evidence not persisted, workspace preserved.
- `drill_tablespaces_unsupported`: Selected backup contains user tablespaces; drill refused before workspace creation.
- `drill_state_persist_failed`: Failed to atomically write persistent recovery evidence (or non-root permissions).
- `drill_post_discovery_failed`: Post-drill discovery failed; cannot synthesize health state.

#### Restore
- `missing_target_path`: `--target` flag was omitted.
- `unsafe_target_path`: Target path overlaps with live `data_directory`, contains illegal option injection characters, or resolves via symlink.
- `target_already_exists`: Target path already exists on filesystem.
- `no_backups_found`: No backups exist in repository.
- `backup_not_found`: Specified backup label does not exist in repository.
- `target_cluster_mismatch`: Backup database generation does not match the active target cluster.
- `restore_tablespaces_unsupported`: Selected backup contains user tablespaces; restore refused before mutation.
- `verification_binary_not_found`: Exact PostgreSQL `/usr/lib/postgresql/<major>/bin/pg_ctl` binary not found.
- `port_allocation_failed`: Failed to allocate ephemeral TCP port for isolated verification.
- `restore_execution_failed`: `pgbackrest restore` into target directory failed.
- `restored_config_uninspectable`: `postgresql.auto.conf` could not be read after restore.
- `restored_config_unsafe`: `postgresql.auto.conf` contains unsafe non-whitelisted settings.
- `verification_config_failed`: Failed to write dedicated isolated verification configuration.
- `restore_startup_failed`: Restored verification cluster failed to start.
- `restore_connection_failed`: Cannot connect to restored verification cluster.
- `restore_verification_failed`: Verification queries failed on restored cluster.
- `restore_identity_mismatch`: Restored cluster's `system_identifier` differs from expected primary identity.
- `restore_stop_failed`: Failed to stop restored verification cluster.
- `backup_inspection_failed`: Failed to inspect backup metadata in repository.
- `stanza_status_unhealthy`: Stanza in repository reports non-zero error status.

---

## 5. Command JSON Schemas & Success Criteria

### 5.1 `pgsafe status --json` / `pgsafe doctor --json`

Top-level document:
```json
{
  "schema_version": 1,
  "tool_version": "0.1.0",
  "generated_at": "2026-09-02T22:50:00Z",
  "status": "safe",
  "facts": {
    "postgres": { "running": true, "version": "16.1", "system_identifier": "71234..." },
    "wal": { "archive_mode": "on", "last_archived_at": "2026-09-02T22:45:00Z" },
    "pgbackrest": { "installed": true, "configured": true, "stanza": "main", "backups": [...] },
    "recovery": {
      "last_drill": {
        "schema_version": 1,
        "status": "success",
        "finished_at": "2026-09-02T22:48:00Z",
        "rto_seconds": 12,
        "system_identifier": "71234...",
        "backup_label": "20260902-224500F",
        "tool_version": "0.1.0"
      }
    }
  },
  "checks": [
    { "id": "postgres.running", "status": "pass", "summary": "PostgreSQL running" },
    { "id": "recovery.drill_exists", "status": "pass", "summary": "Recovery drill verified..." },
    { "id": "recovery.drill_identity", "status": "pass", "summary": "Recovery drill cluster identity verified" }
  ]
}
```

**Semantic Success Criteria**:
- `.status == "safe"`: Exit code `0`. Recoverability is proven.
- If `.status == "degraded"`: Exit code `1`. Recovery possible, but drills missing or backups aged.
- If `.status == "unsafe"`: Exit code `2`. Active intervention required immediately.

---

### 5.2 `pgsafe plan --json`

Top-level document (`domain.PlanDocument`):
```json
{
  "schema_version": 2,
  "tool_version": "0.1.0",
  "generated_at": "2026-09-02T22:40:00Z",
  "target_cluster": {
    "major_version": 16,
    "system_identifier": "7123456789012345678",
    "cluster_name": "main",
    "service_unit": "postgresql@16-main.service",
    "socket_directory": "/var/run/postgresql",
    "data_directory": "/var/lib/postgresql/16/main",
    "port": 5432,
    "cluster_user": "postgres"
  },
  "current_status": "unsafe",
  "requires_restart": false,
  "requires_reload": true,
  "operations": [
    {
      "id": "write_managed_postgres_conf",
      "kind": "postgres.config_write",
      "category": "configuration",
      "action": "modify",
      "summary": "Write managed PostgreSQL configuration 99-pgsafe.conf",
      "requires_reload": true,
      "postgres_config": {
        "path": "/etc/postgresql/16/main/conf.d/99-pgsafe.conf",
        "content": "# managed by pgsafe\narchive_mode = on\narchive_command = 'pgbackrest --stanza=main archive-push %p'\n",
        "owner": "root",
        "group": "postgres",
        "permissions": "0640",
        "settings": [
          {
            "name": "archive_mode",
            "before": "off",
            "after": "on",
            "apply_mode": "reload",
            "requires_restart": false
          }
        ],
        "requires_reload": true
      }
    }
  ],
  "postgres_postcondition": {
    "config_path": "/etc/postgresql/16/main/conf.d/99-pgsafe.conf",
    "stanza": "main",
    "settings": [
      {
        "name": "archive_mode",
        "value": "on"
      }
    ]
  },
  "repository_postcondition": null,
  "schedule_postcondition": null
}
```

**Semantic Success Criteria**:
- Exit code `0` on successful plan generation.
- Exit code `2` on planning refusal or configuration block (e.g. `secret_source_unavailable`).
- Save the plan JSON to pass to `pgsafe apply --plan <file>`.

---

### 5.3 `pgsafe apply --json`

Top-level document (`executor.ApplyReport`):
```json
{
  "schema_version": 1,
  "plan_id": "8f3b26c0a4e76d912...",
  "applied_at": "2026-09-02T22:41:00Z",
  "status": "converged",
  "mutation_started": true,
  "target_cluster": {
    "major_version": 16,
    "system_identifier": "7123456789012345678",
    "cluster_name": "main",
    "service_unit": "postgresql@16-main.service",
    "port": 5432,
    "cluster_user": "postgres"
  },
  "operations": [
    {
      "id": "write_managed_postgres_conf",
      "kind": "postgres.config_write",
      "status": "applied"
    }
  ],
  "configuration_status": "converged",
  "recovery_status": "degraded"
}
```

When an operation fails or precondition check blocks execution:
```json
{
  "schema_version": 1,
  "plan_id": "8f3b26c0a4e76d912...",
  "applied_at": "2026-09-02T22:41:00Z",
  "status": "blocked",
  "mutation_started": false,
  "target_cluster": { ... },
  "operations": [],
  "configuration_status": "diverged",
  "recovery_status": "unsafe",
  "error": {
    "code": "stale_plan_precondition_failed",
    "message": "system state has drifted since plan generation",
    "operation_id": "write_managed_postgres_conf",
    "detail": "file hash mismatch"
  }
}
```

**Semantic Success Criteria & Exit Codes**:
- Exit code `0`: `.status == "converged"` (all planned operations successfully applied).
- Exit code `1`: Execution failure during mutations (`.status != "converged"` and not blocked).
- Exit code `2`: Apply blocked prior to mutation (`.status == "blocked"`, e.g. stale plan, cluster mismatch, tamper failure).
- Exit code `3`: Discovery error before execution.

---

### 5.4 `pgsafe backup --json`

Top-level document:
```json
{
  "schema_version": 1,
  "tool_version": "0.1.0",
  "finished_at": "2026-09-02T22:45:00Z",
  "status": "success",
  "stanza": "main",
  "type": "full",
  "label": "20260902-224500F",
  "lsn_start": "0/1500028",
  "lsn_stop": "0/1500100",
  "duration_seconds": 14.2,
  "size_bytes": 33554432,
  "recovery_status": "degraded"
}
```

**Type Selection Contract**:
- Omitted `--type`: If repository is empty, automatically selects `full`. If repository already contains backups, automatically selects `incr`.
- Explicit `--type=full`: Executes `full` backup.
- Explicit `--type=diff` or `--type=incr`: Requires a pre-existing base backup. If repository is empty, refuses before invocation with error code `backup_base_required` (Exit code `2`). Never silently converts to `full`.

**Semantic Success Criteria & Exit Codes**:
- Exit code `0`: `.status == "success"` AND `.recovery_status == "safe"`.
- Exit code `1`: `.status == "success"` AND `.recovery_status == "degraded"` (e.g. valid backup created, but pending first drill).
- Exit code `2`: `.status == "failed"` OR `.recovery_status == "unsafe"` (e.g. backup failed, ambiguous creation, or base required).
- Exit code `3`: Discovery error.

---

### 5.5 `pgsafe drill --json`

Top-level document:
```json
{
  "schema_version": 1,
  "tool_version": "0.1.0",
  "finished_at": "2026-09-02T22:50:00Z",
  "status": "success",
  "stanza": "main",
  "verified_system_identifier": "7123456789012345678",
  "database_count": 4,
  "rto_seconds": 11,
  "latest_backup_label": "20260902-224500F",
  "recovery_status": "safe"
}
```

**Semantic Success Criteria & Exit Codes**:
- Exit code `0`: `.status == "success"` AND `.recovery_status == "safe"`. Persistent recovery evidence written atomically to `/var/lib/pgsafe/drill.json` (owned `root:root`, mode `0644`).
- Exit code `1`: `.status == "success"` AND `.recovery_status == "degraded"`.
- Exit code `2`: `.status == "failed"` OR `.recovery_status == "unsafe"` (e.g. stop unproven, tablespaces present, verification query failed). No evidence written; scratch workspace preserved if stop failed.
- Exit code `3`: Discovery error before drill.

> [!IMPORTANT]
> A successful production drill that persists trusted recovery evidence must run with root privileges (e.g. `sudo pgsafe drill`). `status` and `doctor` can inspect `0644` evidence without root.

---

### 5.6 `pgsafe restore --target <dir> --json`

Top-level document:
```json
{
  "schema_version": 1,
  "tool_version": "0.1.0",
  "finished_at": "2026-09-02T23:00:00Z",
  "status": "success",
  "target_path": "/var/lib/postgresql/restored_target",
  "stanza": "main",
  "backup_label": "20260902-224500F",
  "verified_system_identifier": "7123456789012345678",
  "database_count": 4,
  "rto_seconds": 15
}
```

**Semantic Success Criteria & Exit Codes**:
- Exit code `0`: `.status == "success"`. Directory at `.target_path` is populated, promoted to independent writable state, clean of replication ties, and live production cluster is untouched.
- Exit code `2`: Restore refused (unsafe target, pre-existing path, tablespaces present, missing backup) or verification failed. Target directory cleaned up if safe, preserved if stop unproven.
- Exit code `3`: Discovery error before restore.
