# pgsafe

Safe PostgreSQL recovery tooling for humans and autonomous agents.

## Features

- **Safe by default**: strictly read-only checks, zero mutations to PostgreSQL, configs, or backup repositories.
- **Deterministic**: pure policy evaluation without probabilistic guesswork or LLMs in core logic.
- **Agent-friendly**: versioned JSON API (`--json`) with strict exit codes.
- **Explainable**: clear check breakdowns with pass/fail/warn diagnostics.

---

## Commands

```bash
# Short summary of recoverability
pgsafe status
pgsafe status --json

# Detailed diagnostics with explicit checks
pgsafe doctor
pgsafe doctor --json
```

---

## Exit Codes

Exit codes reflect recovery state for scripting and agents:

| Exit Code | Status     | Description                                                  |
|-----------|------------|--------------------------------------------------------------|
| `0`       | `SAFE`     | Recovery requirements are verified and fully satisfied       |
| `1`       | `DEGRADED` | Recovery path exists, but assurance is missing (e.g. no drill)|
| `2`       | `UNSAFE`   | No acceptable verified recovery path (e.g. no backup, PG down)|
| `3`       | `ERROR`    | `pgsafe` internal error or invalid configuration             |

---

## Development & Tasks

Using [mise](https://mise.jdx.dev):

```bash
# Run tests with race detector
mise run test

# Run linter
mise run lint

# Run all checks (test + lint)
mise run check

# Build binary for current OS
mise run build

# Cross-compile static Linux binaries for servers
mise run build:linux          # Linux amd64 (x86_64)
mise run build:linux-arm64    # Linux arm64
```

Or using standard Go toolchain:

```bash
# Run all tests recursively
go test -v -race ./...

# Run linter
golangci-lint run

# Build binary
go build -o bin/pgsafe .

# Cross-compile for Linux servers
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "-s -w" -o bin/pgsafe-linux-amd64 .
```

---

## Running on Remote Servers

```bash
# 1. Build Linux binary
mise run build:linux

# 2. Copy to target server
scp bin/pgsafe-linux-amd64 user@your-server:/tmp/pgsafe

# 3. Run diagnostics via SSH
ssh user@your-server "chmod +x /tmp/pgsafe && sudo /tmp/pgsafe doctor"
ssh user@your-server "sudo /tmp/pgsafe doctor --json"
```

---

## Scope (v0.1)

- **Supported OS**: Debian / Ubuntu / Linux
- **PostgreSQL**: 15, 16, 17, 18
- **Deployment**: Native package / systemd (single primary)
- **Backup Engine**: pgBackRest (if present)
