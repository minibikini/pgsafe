# pgsafe Recovery Model (v0.1)

This document explains the core principles and recovery guarantees enforced by `pgsafe`.

---

## 1. What "SAFE" Means

In `pgsafe`, **`SAFE`** does NOT mean:
> *"Nothing will ever fail, disks are immortal, and databases never corrupt."*

Instead, `SAFE` represents an explicit, verified contract:
1. **Positive Proof of Redundancy**: At least one valid base backup metadata entry exists in the authoritative pgBackRest repository matching the target cluster identity.
2. **Positive Proof of WAL Archiving Activity**: WAL archiving configuration is acceptable (`archive_mode = on`), archive command is configured, and at least one successful archived WAL event (`last_archived_at`) has been observed.
3. **Positive Proof of Recoverability (Drill)**: The selected backup was successfully restored into an isolated scratch environment, brought past consistency through recovery to promote, started as a real PostgreSQL process, connected to via PostgreSQL client protocol, and verified to match the cluster's unique `system_identifier` within the last 30 days.

If any of these links is broken or missing, the status is **`DEGRADED`** or **`UNSAFE`**.

---

## 2. Evidence Hierarchy

### What a Backup Proves
A successful backup (`pgsafe backup`) proves that pgBackRest completed the backup and pgsafe independently found and identity-validated the resulting backup metadata in the repository.
It does **not** prove that:
- PostgreSQL will cleanly replay the WAL upon recovery.
- The storage blocks can be restored without filesystem/network failures.
- PostgreSQL configuration files in the backup are compatible with the operating system environment.

### What a Drill Additionally Proves
A recovery drill (`pgsafe drill`) takes a real backup, restores it to a temporary workspace, overrides network and port configuration to prevent collision, starts a real PostgreSQL daemon with `pg_ctl`, and issues SQL queries (`SELECT pg_is_in_recovery()`, `SELECT system_identifier`).
This proves that the backup is **actually bootable and recoverable**.

### What Persistent Recovery Evidence Proves
When a drill succeeds, `pgsafe` atomically writes a durable proof record to `/var/lib/pgsafe/drill.json` (owned `root:root`, mode `0644`, directory mode `0755`).
Subsequent invocations of `pgsafe status` or `pgsafe doctor` inspect this evidence.
The proof records:
- Exact finish timestamp
- Measured Recovery Time Objective (RTO in seconds)
- Exact restored `system_identifier`
- Exact verified `backup_label`

---

## 3. Identity Binding: Why Evidence is Cluster-Bound

Every PostgreSQL cluster generates a unique 64-bit `system_identifier` upon initialization (`pg_controldata` / `SELECT system_identifier`).
In `pgsafe`:
- **Evidence from another cluster cannot satisfy health checks**: If a drill record has a `system_identifier` that differs from the active PostgreSQL cluster, `pgsafe` refuses it and marks the state `UNSAFE`.
- **Incomplete or malformed evidence fails closed**: Missing identifiers, missing backup labels, corrupt files, or unsupported schema versions immediately downgrade the cluster to `DEGRADED` or `UNSAFE`.

---

## 4. What "Latest Backup" Means

A backup repository may contain multiple full, differential, and incremental backups.
`pgsafe` resolves the "latest backup" deterministically:
1. Primary criterion: Latest completion timestamp (`StoppedAt`).
2. Tie-break criterion: Lexicographical order of the backup label (`Label`).

This ensures deterministic backup selection across executions regardless of filesystem ordering or slice iteration.

---

## 5. What WAL Archive Evidence Does and Does Not Prove

When `pgsafe status` reports `Last archived WAL activity`, it proves that PostgreSQL has successfully pushed a completed WAL segment to the repository at that specific timestamp.
It does **not** guarantee Point-in-Time Recovery (PITR) to the current sub-second if unarchived transactions currently sit in the active WAL segment buffer.
Hence, `pgsafe` never overclaims terms like `guaranteed recoverable until`.

---

## 6. What `restore` Verifies

`pgsafe restore --target <dir>` restores a backup into an isolated directory and validates it before making it permanent:
- Strict path isolation: Target directory cannot overlap with live `data_directory` or resolve through symlinks.
- Exact `pg_ctl` binary: Uses `/usr/lib/postgresql/<major>/bin/pg_ctl` without PATH fallback.
- Positive promote: Restored cluster is promoted out of recovery and confirmed readable.
- Positive stop proof: The verification cluster is positively stopped before handoff.

---

## 7. Scope Boundaries in v0.1

### Why User Tablespaces Are Refused in v0.1
In PostgreSQL, user tablespaces store table data outside `PGDATA` via filesystem symlinks. Restoring a cluster with user tablespaces risks overwriting files in existing locations or creating symlinks that collide with live production storage. To guarantee zero collateral damage, `pgsafe restore` strictly refuses backups with user tablespaces before mutation.

### Why In-Place Live PGDATA Replacement is Prohibited
`pgsafe` in v0.1 strictly restores to a **separate target directory** (`--target <path>`). Replacing the active `PGDATA` in place is inherently destructive and prone to partial failure crashes. Separating the restore target allows complete, non-destructive verification without risking production downtime.
