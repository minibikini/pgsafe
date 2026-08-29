#!/usr/bin/env bash
set -euo pipefail

echo "================================================================="
echo "Running Debian/Ubuntu Native E2E Test Suite for pgsafe"
echo "================================================================="

if [[ "${PGSAFE_E2E:-}" != "1" ]]; then
    echo "ERROR: Refusing to run destructive E2E suite without PGSAFE_E2E=1 set."
    exit 1
fi

PGSAFE_BIN="${1:-/usr/local/bin/pgsafe}"

if [[ ! -x "$PGSAFE_BIN" ]]; then
    echo "ERROR: pgsafe binary not found or not executable at $PGSAFE_BIN"
    exit 1
fi

DUMMY_PID=""
DUMMY_SOCK="/var/run/postgresql/.s.PGSQL.9999"
DUMMY_CLUSTER="/var/lib/postgresql/dummy_cluster"

cleanup() {
    if [[ -n "$DUMMY_PID" ]]; then
        sudo kill -9 "$DUMMY_PID" 2>/dev/null || true
    fi
    sudo -u postgres /usr/lib/postgresql/16/bin/pg_ctl -D "$DUMMY_CLUSTER" stop -m immediate 2>/dev/null || true
    sudo rm -f "$DUMMY_SOCK"
    sudo rm -rf "$DUMMY_CLUSTER"
}
trap cleanup EXIT

json_val() {
    local json="$1"
    local query="$2"
    echo "$json" | jq -r "$query"
}

# -------------------------------------------------------------
# Phase 1: Fresh unconfigured PostgreSQL with peer auth
# -------------------------------------------------------------
echo "[Phase 1] Testing unconfigured state & peer-auth inspection as root..."
sudo rm -f /etc/pgbackrest.conf /etc/postgresql/16/main/conf.d/archive.conf
sudo rm -rf /var/lib/pgbackrest
sudo systemctl restart postgresql

set +e
p1_json=$(sudo "$PGSAFE_BIN" doctor --json)
p1_exit=$?
set -e

if [[ $p1_exit -ne 2 ]]; then
    echo "FAILED [Phase 1]: expected exit code 2 (UNSAFE), got $p1_exit"
    exit 1
fi

p1_running=$(json_val "$p1_json" '.facts.postgres.running')
p1_inspectable=$(json_val "$p1_json" '.facts.postgres.inspectable')
p1_sysid=$(json_val "$p1_json" '.facts.postgres.system_identifier')
p1_configured=$(json_val "$p1_json" '.facts.pgbackrest.configured')
p1_match=$(json_val "$p1_json" '.facts.pgbackrest.match_status')

if [[ "$p1_running" != "true" || "$p1_inspectable" != "true" ]]; then
    echo "FAILED [Phase 1]: postgres running=$p1_running inspectable=$p1_inspectable"
    exit 1
fi
if [[ -z "$p1_sysid" || "$p1_sysid" == "null" ]]; then
    echo "FAILED [Phase 1]: system_identifier is empty or missing"
    exit 1
fi
if [[ "$p1_configured" == "true" || "$p1_match" == "matched" ]]; then
    echo "FAILED [Phase 1]: unconfigured cluster must not be matched! configured=$p1_configured match=$p1_match"
    exit 1
fi
echo "✓ Phase 1 passed: peer auth worked, system_identifier=$p1_sysid, unconfigured cluster is NOT matched."

# -------------------------------------------------------------
# Phase 2: Verified Stanza Mismatch (Strict)
# -------------------------------------------------------------
echo "[Phase 2] Creating dummy cluster and asserting exact identity mismatch..."
sudo rm -rf "$DUMMY_CLUSTER"
sudo mkdir -p "$DUMMY_CLUSTER"
sudo chown -R postgres:postgres "$DUMMY_CLUSTER"
sudo -u postgres /usr/lib/postgresql/16/bin/initdb -D "$DUMMY_CLUSTER" --auth-local peer --no-instructions
sudo -u postgres /usr/lib/postgresql/16/bin/pg_ctl -D "$DUMMY_CLUSTER" -o "-p 5439 -k $DUMMY_CLUSTER" start

sudo mkdir -p /var/lib/pgbackrest
sudo chown -R postgres:postgres /var/lib/pgbackrest
sudo bash -c "cat <<EOF > /etc/pgbackrest.conf
[global]
repo1-path=/var/lib/pgbackrest

[dummy]
pg1-path=$DUMMY_CLUSTER
pg1-port=5439
pg1-socket-path=$DUMMY_CLUSTER
EOF
"
sudo -u postgres pgbackrest --stanza=dummy stanza-create
sudo -u postgres /usr/lib/postgresql/16/bin/pg_ctl -D "$DUMMY_CLUSTER" stop

set +e
p2_json=$(sudo "$PGSAFE_BIN" doctor --json)
p2_exit=$?
set -e

p2_match=$(json_val "$p2_json" '.facts.pgbackrest.match_status')
p2_configured=$(json_val "$p2_json" '.facts.pgbackrest.configured')

if [[ $p2_exit -ne 2 ]]; then
    echo "FAILED [Phase 2]: expected exit code 2 (UNSAFE), got $p2_exit"
    exit 1
fi
if [[ "$p2_match" != "mismatch" ]]; then
    echo "FAILED [Phase 2]: expected match_status strictly 'mismatch', got '$p2_match'"
    exit 1
fi
if [[ "$p2_configured" == "true" ]]; then
    echo "FAILED [Phase 2]: mismatched stanza must have configured=false"
    exit 1
fi
echo "✓ Phase 2 passed: identity mismatch strictly verified (exit=2, match_status=mismatch, configured=false)."

# -------------------------------------------------------------
# Phase 3: Real Configuration, WAL Archiving & Real Full Backup
# -------------------------------------------------------------
echo "[Phase 3] Configuring matching stanza, WAL archiving, and taking full backup..."
pg_port=$(echo "$p1_json" | jq -r '.facts.postgres.port')

sudo bash -c "cat <<EOF > /etc/pgbackrest.conf
[global]
repo1-path=/var/lib/pgbackrest
repo1-retention-full=2

[main]
pg1-path=/var/lib/postgresql/16/main
pg1-port=${pg_port}
pg1-user=postgres
EOF
"
sudo -u postgres pgbackrest --stanza=main stanza-create

sudo mkdir -p /etc/postgresql/16/main/conf.d
sudo bash -c "cat <<EOF > /etc/postgresql/16/main/conf.d/archive.conf
archive_mode = on
archive_command = 'pgbackrest --stanza=main archive-push %p'
EOF
"
sudo systemctl restart postgresql

# Perform real backup
sudo -u postgres pgbackrest --stanza=main --type=full backup

set +e
p3_json=$(sudo "$PGSAFE_BIN" doctor --json)
p3_exit=$?
set -e

if [[ $p3_exit -ne 1 ]]; then
    echo "FAILED [Phase 3]: expected exit code 1 (DEGRADED), got $p3_exit"
    exit 1
fi

p3_match=$(json_val "$p3_json" '.facts.pgbackrest.match_status')
p3_configured=$(json_val "$p3_json" '.facts.pgbackrest.configured')
p3_repo_ok=$(json_val "$p3_json" '.facts.pgbackrest.repository_ok')
p3_backup_count=$(json_val "$p3_json" '.facts.pgbackrest.backups | length')
p3_status=$(json_val "$p3_json" '.status')

if [[ "$p3_match" != "matched" || "$p3_configured" != "true" ]]; then
    echo "FAILED [Phase 3]: expected match_status=matched, configured=true; got match=$p3_match configured=$p3_configured"
    exit 1
fi
if [[ "$p3_repo_ok" != "true" ]]; then
    echo "FAILED [Phase 3]: expected repository_ok=true"
    exit 1
fi
if [[ "$p3_backup_count" -lt 1 ]]; then
    echo "FAILED [Phase 3]: expected at least 1 backup, got $p3_backup_count"
    exit 1
fi
if [[ "$p3_status" != "degraded" ]]; then
    echo "FAILED [Phase 3]: expected status 'degraded', got '$p3_status'"
    exit 1
fi
echo "✓ Phase 3 passed: matching stanza verified, full backup created, status=degraded (exit=1)."

# -------------------------------------------------------------
# Phase 4: Inducing Ambiguous Clusters -> Exit Code 3
# -------------------------------------------------------------
echo "[Phase 4] Inducing ambiguous cluster error..."
sudo python3 -c "import socket; s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.bind('$DUMMY_SOCK'); import time; time.sleep(10)" &
DUMMY_PID=$!
sleep 1

set +e
p4_json=$(sudo "$PGSAFE_BIN" doctor --json 2>/dev/null)
p4_exit=$?
set -e

sudo kill -9 "$DUMMY_PID" 2>/dev/null || true
DUMMY_PID=""
sudo rm -f "$DUMMY_SOCK"

if [[ $p4_exit -ne 3 ]]; then
    echo "FAILED [Phase 4]: expected exit code 3 for ambiguous cluster, got $p4_exit"
    exit 1
fi

p4_err_code=$(json_val "$p4_json" '.error.code')
if [[ "$p4_err_code" != "postgres_cluster_ambiguous" ]]; then
    echo "FAILED [Phase 4]: expected error code 'postgres_cluster_ambiguous', got '$p4_err_code'"
    exit 1
fi
echo "✓ Phase 4 passed: ambiguous cluster triggered exit 3 and .error.code='postgres_cluster_ambiguous'."

echo "================================================================="
echo "ALL E2E SCENARIOS (UNCONFIGURED, MISMATCH, BACKUP, AMBIGUOUS) PASSED!"
echo "================================================================="
