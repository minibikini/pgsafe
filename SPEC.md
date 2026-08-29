# pgsafe v0.1 Specification

## 1. Purpose

`pgsafe` is a safe, deterministic PostgreSQL recovery tool for humans and autonomous agents.

The first goal is simple:

> Determine whether a PostgreSQL instance is actually recoverable, explain why, and expose the result in stable human- and machine-readable forms.

`pgsafe` must be safe by default. Read-only commands must never mutate PostgreSQL, configuration files, services, or backup repositories.

---

## 2. v0.1 Scope

v0.1 implements:

```text
pgsafe status
pgsafe doctor
pgsafe status --json
pgsafe doctor --json
```

It discovers a locally running PostgreSQL installation and evaluates its recovery posture.

Supported:

```text
OS:          Debian / Ubuntu
PostgreSQL:  15–18
Deployment:  native package / systemd
Topology:    single primary
Backup:      pgBackRest if present
```

Not supported in v0.1:

```text
Docker
Kubernetes
RDS
Cloud SQL
Supabase
Neon
Patroni
replicas
failover
backup creation
restore
configuration mutation
package installation
```

Unsupported environments must produce a structured error, not undefined behavior.

---

# 3. Design principles

## 3.1 Safe by default

`status` and `doctor` are strictly read-only.

They MUST NOT:

- modify PostgreSQL settings;
- restart/reload PostgreSQL;
- install software;
- write pgBackRest configuration;
- create backups;
- rotate WAL;
- modify systemd;
- modify repositories.

---

## 3.2 Deterministic

The same observed system state must produce the same report.

No LLM or probabilistic decision making belongs in the core.

---

## 3.3 Agent-friendly

Every command must support:

```text
--json
```

JSON output is a public API.

Its schema is versioned from day one.

Human-readable wording may evolve freely.

---

## 3.4 Explainable

Every health state must be derivable from explicit checks.

Bad:

```text
Recovery status: UNSAFE
```

Good:

```text
Recovery status: UNSAFE

✗ WAL archiving is disabled
✗ No recoverable base backup found
✗ Recovery has never been verified
```

---

## 3.5 No shell interpolation

Never execute commands through:

```text
sh -c
bash -c
```

unless there is no safe alternative.

Arguments must be passed directly to processes.

---

# 4. Health model

Top-level recovery state:

```go
type RecoveryStatus string

const (
    RecoverySafe     RecoveryStatus = "safe"
    RecoveryDegraded RecoveryStatus = "degraded"
    RecoveryUnsafe   RecoveryStatus = "unsafe"
)
```

Meaning:

### SAFE

The currently available evidence indicates that recovery requirements are satisfied.

### DEGRADED

A plausible recovery path exists, but one or more assurance requirements are missing or stale.

Examples:

- backup exists but restore has never been tested;
- WAL archiving works but latest backup is too old;
- repository verification is stale.

### UNSAFE

There is no acceptable verified recovery path.

Examples:

- no backup;
- WAL archiving disabled;
- repository unreachable;
- backup metadata invalid;
- PostgreSQL cannot be inspected.

---

# 5. Check model

Every check has a stable ID.

Example IDs:

```text
postgres.running
postgres.version
postgres.data_directory
postgres.wal_level

wal.archive_mode
wal.archive_command
wal.last_archived

pgbackrest.installed
pgbackrest.configured
pgbackrest.repository
pgbackrest.backup_exists
pgbackrest.latest_backup

recovery.drill_exists
recovery.drill_age
```

Result:

```go
type CheckStatus string

const (
    CheckPass CheckStatus = "pass"
    CheckWarn CheckStatus = "warn"
    CheckFail CheckStatus = "fail"
    CheckSkip CheckStatus = "skip"
)
```

```go
type CheckResult struct {
    ID       string      `json:"id"`
    Status   CheckStatus `json:"status"`
    Summary  string      `json:"summary"`
    Actual   any         `json:"actual,omitempty"`
    Expected any         `json:"expected,omitempty"`
    Detail   string      `json:"detail,omitempty"`
}
```

Check IDs are part of the public machine interface and SHOULD remain stable.

---

# 6. Observed facts vs evaluation

Discovery and policy evaluation MUST be separate.

## Facts

Facts describe reality without deciding whether it is good or bad.

```go
type Facts struct {
    Postgres   PostgresFacts   `json:"postgres"`
    WAL        WALFacts        `json:"wal"`
    PgBackRest PgBackRestFacts `json:"pgbackrest"`
    Recovery   RecoveryFacts   `json:"recovery"`
}
```

Example:

```go
type PostgresFacts struct {
    Running       bool   `json:"running"`
    Version       string `json:"version,omitempty"`
    MajorVersion  int    `json:"major_version,omitempty"`
    DataDirectory string `json:"data_directory,omitempty"`
    Port          int    `json:"port,omitempty"`
    SystemUser    string `json:"system_user,omitempty"`
}
```

```go
type WALFacts struct {
    Level          string     `json:"level,omitempty"`
    ArchiveMode    string     `json:"archive_mode,omitempty"`
    ArchiveCommand string     `json:"archive_command,omitempty"`
    LastArchivedAt *time.Time `json:"last_archived_at,omitempty"`
}
```

```go
type PgBackRestFacts struct {
    Installed    bool          `json:"installed"`
    Version      string        `json:"version,omitempty"`
    Configured   bool          `json:"configured"`
    Stanza       string        `json:"stanza,omitempty"`
    RepositoryOK *bool         `json:"repository_ok,omitempty"`
    Backups      []BackupFacts `json:"backups,omitempty"`
}
```

```go
type BackupFacts struct {
    Label     string    `json:"label"`
    Type      string    `json:"type"`
    StartedAt time.Time `json:"started_at"`
    StoppedAt time.Time `json:"stopped_at"`
}
```

v0.1 will normally have no recovery drill data:

```go
type RecoveryFacts struct {
    LastDrill *DrillFacts `json:"last_drill,omitempty"`
}
```

---

# 7. Report

```go
type Report struct {
    SchemaVersion int            `json:"schema_version"`
    ToolVersion   string         `json:"tool_version"`
    GeneratedAt   time.Time      `json:"generated_at"`
    Status        RecoveryStatus `json:"status"`
    Facts         Facts          `json:"facts"`
    Checks        []CheckResult  `json:"checks"`
}
```

Initial:

```text
schema_version = 1
```

---

# 8. Discovery interfaces

```go
type PostgresInspector interface {
    Inspect(ctx context.Context) (PostgresFacts, WALFacts, error)
}
```

```go
type PgBackRestInspector interface {
    Inspect(ctx context.Context, pg PostgresFacts) (PgBackRestFacts, error)
}
```

```go
type RecoveryInspector interface {
    Inspect(ctx context.Context) (RecoveryFacts, error)
}
```

Top-level:

```go
type Discoverer interface {
    Discover(ctx context.Context) (Facts, error)
}
```

---

# 9. Evaluation interface

Policy evaluation must contain no OS interaction.

```go
type Evaluator interface {
    Evaluate(facts Facts) Report
}
```

This makes evaluation trivial to unit-test.

Example:

```go
facts := Facts{
    Postgres: PostgresFacts{
        Running: true,
    },
    WAL: WALFacts{
        ArchiveMode: "off",
    },
}

report := evaluator.Evaluate(facts)
```

Expected:

```text
UNSAFE
```

without starting PostgreSQL or touching a filesystem.

---

# 10. Command execution abstraction

All external process execution goes through one interface:

```go
type CommandRunner interface {
    Run(
        ctx context.Context,
        name string,
        args ...string,
    ) (CommandResult, error)
}
```

```go
type CommandResult struct {
    Stdout   []byte
    Stderr   []byte
    ExitCode int
}
```

Production implementation uses `os/exec`.

Tests use a fake runner.

Do not scatter `exec.Command` throughout the application.

---

# 11. PostgreSQL discovery

Preferred discovery sequence:

```text
1. detect running PostgreSQL service/process
2. identify PostgreSQL major version
3. discover connection parameters
4. connect locally
5. query PostgreSQL directly
```

Relevant queries:

```sql
SHOW server_version;
SHOW data_directory;
SHOW port;
SHOW wal_level;
SHOW archive_mode;
SHOW archive_command;
```

Optional:

```sql
SELECT last_archived_time
FROM pg_stat_archiver;
```

Do not parse `postgresql.conf` if PostgreSQL itself can report the effective value.

PostgreSQL is the authoritative source for runtime configuration.

---

# 12. PostgreSQL connection

Use `pgx`.

Local connections should prefer Unix sockets.

The tool SHOULD attempt to operate using the current administrative environment before requesting credentials.

v0.1 does not implement interactive password collection.

If PostgreSQL cannot be inspected:

```text
postgres.running       pass
postgres.inspectable   fail
```

and overall status becomes:

```text
UNSAFE
```

---

# 13. pgBackRest discovery

Detection:

```text
exec.LookPath("pgbackrest")
```

Then obtain version.

If installed, inspect configuration and available backup metadata.

Prefer machine-readable pgBackRest output whenever available.

Do not parse human output if structured output exists.

The inspector must distinguish:

```text
not installed
installed but unconfigured
configured but repository unavailable
configured with no backup
configured with backup
```

These are materially different states.

---

# 14. `pgsafe status`

Purpose:

> Give the shortest useful answer about recoverability.

Example:

```text
PostgreSQL 18.2
31.7 GB

RECOVERY: UNSAFE

WAL archive        disabled
Latest backup      none
Recovery drill     never
```

`status` should not dump every diagnostic check.

---

# 15. `pgsafe doctor`

Purpose:

> Explain exactly why the system has its current status.

Example:

```text
$ pgsafe doctor

PostgreSQL 18.2
cluster: main
data: /var/lib/postgresql/18/main

RECOVERY: UNSAFE

✓ PostgreSQL running
✓ PostgreSQL version supported
✓ wal_level = replica
✗ archive_mode = off
✗ WAL archiving unavailable
✗ pgBackRest not installed
✗ No recoverable backup found
- Recovery drill unavailable

3 critical recovery problems found.
```

---

# 16. JSON output

Example:

```json
{
  "schema_version": 1,
  "tool_version": "0.1.0",
  "generated_at": "2026-08-30T03:00:00Z",
  "status": "unsafe",
  "facts": {
    "postgres": {
      "running": true,
      "version": "18.2",
      "major_version": 18,
      "data_directory": "/var/lib/postgresql/18/main",
      "port": 5432,
      "system_user": "postgres"
    },
    "wal": {
      "level": "replica",
      "archive_mode": "off",
      "archive_command": ""
    },
    "pgbackrest": {
      "installed": false,
      "configured": false
    },
    "recovery": {}
  },
  "checks": [
    {
      "id": "postgres.running",
      "status": "pass",
      "summary": "PostgreSQL is running"
    },
    {
      "id": "wal.archive_mode",
      "status": "fail",
      "summary": "WAL archiving is disabled",
      "actual": "off",
      "expected": "on"
    },
    {
      "id": "pgbackrest.installed",
      "status": "fail",
      "summary": "pgBackRest is not installed"
    }
  ]
}
```

---

# 17. Exit codes

Exit codes are part of the agent interface.

```text
0   SAFE
1   DEGRADED
2   UNSAFE
3   pgsafe execution/configuration error
```

This allows:

```bash
pgsafe doctor --json
case $? in
  0) echo safe ;;
  1) echo degraded ;;
  2) echo unsafe ;;
  *) echo tool-error ;;
esac
```

A database being unsafe is NOT a tool execution failure.

---

# 18. Output guarantees

When `--json` is specified:

- stdout contains JSON only;
- diagnostics go to stderr;
- no progress spinners;
- no ANSI codes;
- output must deserialize even when recovery is `UNSAFE`.

This is mandatory for reliable agent use.

---

# 19. Package structure

```text
cmd/
    root.go
    status.go
    doctor.go

internal/
    domain/
        facts.go
        checks.go
        report.go

    discovery/
        discovery.go

    postgres/
        discover.go
        inspect.go
        queries.go

    pgbackrest/
        discover.go
        inspect.go

    recovery/
        inspect.go

    health/
        evaluator.go
        rules.go

    exec/
        runner.go

    output/
        human.go
        json.go
```

Keep domain types free from Cobra, filesystem, database, and process concerns.

---

# 20. Testing

## Unit tests

Health evaluation MUST be extensively table-tested.

Example cases:

```text
Postgres down                         → UNSAFE
Postgres up, no backup                → UNSAFE
Backup exists, no WAL archive         → UNSAFE
Backup + WAL, no drill                → DEGRADED
Backup + WAL + fresh successful drill → SAFE
repository inaccessible               → UNSAFE
```

Some SAFE states will only become reachable after `drill` lands in later milestones.

---

## Integration tests

Run against real PostgreSQL:

```text
15
16
17
18
```

Verify discovery against actual server settings.

---

# 21. Definition of done for milestone 1

Given a clean Ubuntu/Debian machine with PostgreSQL installed:

```bash
pgsafe doctor
```

must correctly determine:

- whether PostgreSQL is running;
- PostgreSQL version;
- data directory;
- WAL level;
- archive mode;
- archive command;
- pgBackRest presence;
- whether a usable backup appears to exist.

And:

```bash
pgsafe doctor --json
```

must return equivalent structured information.

No command may modify the machine.

---

# 22. Next milestones

After this milestone:

```text
M2  pgsafe plan
M3  pgsafe init / apply
M4  pgsafe backup
M5  pgsafe drill
M6  pgsafe restore
```

Do not implement later milestone behavior opportunistically while implementing M1.

The first release should be boring, inspectable, and difficult to misuse.
