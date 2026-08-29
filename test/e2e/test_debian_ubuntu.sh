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
sudo rm -f /etc/pgbackrest.conf /etc/postgresql/16/main/conf.d/archive.conf /etc/postgresql/16/main/conf.d/99-pgsafe.conf /etc/pgbackrest/conf.d/pgsafe.conf /etc/pgbackrest/conf.d/pgsafe-secrets.conf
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

# -------------------------------------------------------------
# Phase 5: pgsafe plan & Byte-for-Byte Zero Mutation Verification
# -------------------------------------------------------------
echo "[Phase 5] Testing pgsafe plan invariants, secret fingerprints, and strict zero mutation..."

# 5.1 Plan without repository config -> blocked (exit 2)
set +e
p5_unconf_json=$(sudo "$PGSAFE_BIN" plan --json 2>/dev/null)
p5_unconf_exit=$?
set -e

if [[ $p5_unconf_exit -ne 2 ]]; then
    echo "FAILED [Phase 5.1]: expected exit 2 when repository is unconfigured, got $p5_unconf_exit"
    exit 1
fi
p5_unconf_code=$(json_val "$p5_unconf_json" '.error.code')
if [[ "$p5_unconf_code" != "repository_not_configured" ]]; then
    echo "FAILED [Phase 5.1]: expected error code 'repository_not_configured', got '$p5_unconf_code'"
    exit 1
fi

# 5.2 Plan with unmanaged existing config -> blocked (exit 2)
set +e
p5_unmgd_json=$(sudo "$PGSAFE_BIN" plan --repo-type=s3 --s3-bucket=acme-backups --s3-region=eu-west-1 --json 2>/dev/null)
p5_unmgd_exit=$?
set -e

if [[ $p5_unmgd_exit -ne 2 ]]; then
    echo "FAILED [Phase 5.2]: expected exit 2 on unmanaged config conflict, got $p5_unmgd_exit"
    exit 1
fi
p5_unmgd_code=$(json_val "$p5_unmgd_json" '.error.code')
if [[ "$p5_unmgd_code" != "existing_pgbackrest_config_unmanaged" ]]; then
    echo "FAILED [Phase 5.2]: expected error code 'existing_pgbackrest_config_unmanaged', got '$p5_unmgd_code'"
    exit 1
fi
echo "✓ Phase 5.2 passed: unmanaged existing pgBackRest config conflict correctly blocked planning."

# 5.3 Migrate to managed config (/etc/pgbackrest/conf.d/pgsafe.conf) with root:postgres 0640
sudo mkdir -p /etc/pgbackrest/conf.d
sudo cp /etc/pgbackrest.conf /etc/pgbackrest/conf.d/pgsafe.conf
sudo chmod 0640 /etc/pgbackrest/conf.d/pgsafe.conf
sudo chown root:postgres /etc/pgbackrest/conf.d/pgsafe.conf
sudo rm -f /etc/pgbackrest.conf

# Clean up manual archive.conf from Phase 3 to test planned write_postgres_conf
sudo rm -f /etc/postgresql/16/main/conf.d/archive.conf

# 5.3a Plan with shared S3 auth but MISSING environment secret -> blocked (exit 2, secret_source_unavailable)
set +e
p5_noenv_json=$(sudo -u postgres "$PGSAFE_BIN" plan --repo-type=s3 --s3-bucket=acme-backups --s3-region=eu-west-1 --s3-auth=shared --s3-key-env=NON_EXISTENT_KEY_VAR --s3-secret-env=NON_EXISTENT_SEC_VAR --json 2>/dev/null)
p5_noenv_exit=$?
set -e

if [[ $p5_noenv_exit -ne 2 ]]; then
    echo "FAILED [Phase 5.3a]: expected exit 2 when source secret env is missing, got $p5_noenv_exit"
    exit 1
fi
p5_noenv_code=$(json_val "$p5_noenv_json" '.error.code')
if [[ "$p5_noenv_code" != "secret_source_unavailable" ]]; then
    echo "FAILED [Phase 5.3a]: expected error code 'secret_source_unavailable', got '$p5_noenv_code'"
    exit 1
fi
echo "✓ Phase 5.3a passed: missing secret environment variable correctly blocked planning with 'secret_source_unavailable'."

# 5.3b Plan with valid secrets provided
# Snapshot system state before plan
conf_hash_before=$(sudo sha256sum /etc/pgbackrest/conf.d/pgsafe.conf | awk '{print $1}')
pg_archive_mode_before=$(sudo -u postgres psql -p "$pg_port" -t -A -c "SHOW archive_mode;")
pg_archive_cmd_before=$(sudo -u postgres psql -p "$pg_port" -t -A -c "SHOW archive_command;")

export AWS_ACCESS_KEY_ID="testkey123"
export AWS_SECRET_ACCESS_KEY="testsecret456"

set +e
p5_s3_json=$(sudo -E "$PGSAFE_BIN" plan --repo-type=s3 --s3-bucket=acme-backups --s3-region=eu-west-1 --s3-auth=shared --s3-key-env=AWS_ACCESS_KEY_ID --s3-secret-env=AWS_SECRET_ACCESS_KEY --json)
p5_s3_exit=$?
set -e

if [[ $p5_s3_exit -ne 0 ]]; then
    echo "FAILED [Phase 5.3b]: expected exit 0 on successful plan generation, got $p5_s3_exit"
    exit 1
fi

p5_s3_sysid=$(json_val "$p5_s3_json" '.target_cluster.system_identifier')
p5_s3_cluster_name=$(json_val "$p5_s3_json" '.target_cluster.cluster_name')
p5_s3_service_unit=$(json_val "$p5_s3_json" '.target_cluster.service_unit')

if [[ "$p5_s3_sysid" != "$p1_sysid" ]]; then
    echo "FAILED [Phase 5.3b]: plan target_cluster.system_identifier ($p5_s3_sysid) != postgres ($p1_sysid)"
    exit 1
fi
if [[ "$p5_s3_cluster_name" != "main" ]]; then
    echo "FAILED [Phase 5.3b]: expected cluster_name 'main', got '$p5_s3_cluster_name'"
    exit 1
fi
if [[ "$p5_s3_service_unit" != "postgresql@16-main.service" ]]; then
    echo "FAILED [Phase 5.3b]: expected service_unit 'postgresql@16-main.service', got '$p5_s3_service_unit'"
    exit 1
fi

# Assert postgres.config_write operation
p5_pgconf_path=$(json_val "$p5_s3_json" '.operations[] | select(.kind == "postgres.config_write") | .postgres_config.path')
if [[ "$p5_pgconf_path" != "/etc/postgresql/16/main/conf.d/99-pgsafe.conf" ]]; then
    echo "FAILED [Phase 5.3b]: expected postgres.config_write path /etc/postgresql/16/main/conf.d/99-pgsafe.conf, got '$p5_pgconf_path'"
    exit 1
fi

# Assert secret materialize operation, fingerprints, and NO plaintext leakage
p5_secret_path=$(json_val "$p5_s3_json" '.operations[] | select(.kind == "secret.materialize") | .secret_materialize.path')
p5_secret_b0_src=$(json_val "$p5_s3_json" '.operations[] | select(.kind == "secret.materialize") | .secret_materialize.bindings[0].source_env')
p5_secret_b0_tgt=$(json_val "$p5_s3_json" '.operations[] | select(.kind == "secret.materialize") | .secret_materialize.bindings[0].target_key')
p5_secret_b0_fp=$(json_val "$p5_s3_json" '.operations[] | select(.kind == "secret.materialize") | .secret_materialize.bindings[0].source_fingerprint')

if [[ "$p5_secret_path" != "/etc/pgbackrest/conf.d/pgsafe-secrets.conf" ]]; then
    echo "FAILED [Phase 5.3b]: expected secret.materialize path /etc/pgbackrest/conf.d/pgsafe-secrets.conf, got '$p5_secret_path'"
    exit 1
fi
if [[ "$p5_secret_b0_src" != "AWS_ACCESS_KEY_ID" || "$p5_secret_b0_tgt" != "repo1-s3-key" ]]; then
    echo "FAILED [Phase 5.3b]: secret binding 0 mismatch: $p5_secret_b0_src -> $p5_secret_b0_tgt"
    exit 1
fi
if [[ -z "$p5_secret_b0_fp" || "$p5_secret_b0_fp" == "null" ]]; then
    echo "FAILED [Phase 5.3b]: source_fingerprint is missing on secret binding 0"
    exit 1
fi

# Zero plaintext leakage check: verify "testsecret456" is nowhere in the JSON output!
if echo "$p5_s3_json" | grep -q "testsecret456"; then
    echo "FAILED [Phase 5.3b]: SECURITY VIOLATION: plaintext secret found in plan JSON output!"
    exit 1
fi

# 5.4 Byte-for-Byte Zero Mutation Assertion
conf_hash_after=$(sudo sha256sum /etc/pgbackrest/conf.d/pgsafe.conf | awk '{print $1}')
pg_archive_mode_after=$(sudo -u postgres psql -p "$pg_port" -t -A -c "SHOW archive_mode;")
pg_archive_cmd_after=$(sudo -u postgres psql -p "$pg_port" -t -A -c "SHOW archive_command;")

if [[ "$conf_hash_before" != "$conf_hash_after" ]]; then
    echo "FAILED [Phase 5.4]: managed config was mutated during plan! before=$conf_hash_before after=$conf_hash_after"
    exit 1
fi
if [[ "$pg_archive_mode_before" != "$pg_archive_mode_after" || "$pg_archive_cmd_before" != "$pg_archive_cmd_after" ]]; then
    echo "FAILED [Phase 5.4]: postgresql settings were mutated during plan!"
    exit 1
fi
if [[ -f /etc/systemd/system/pgsafe-backup-full.timer || -f /etc/systemd/system/pgsafe-backup-full.service || -f /etc/pgbackrest/conf.d/pgsafe-secrets.conf || -f /etc/postgresql/16/main/conf.d/99-pgsafe.conf ]]; then
    echo "FAILED [Phase 5.4]: pgsafe plan created files/units on disk! (mutation violation)"
    exit 1
fi

echo "✓ Phase 5 passed: deterministic cluster targeting verified, secret source boundary & fingerprints verified, postgres.config_write verified, zero plaintext leakage confirmed, and byte-for-byte ZERO mutation confirmed."

echo "================================================================="
echo "ALL E2E SCENARIOS (UNCONFIGURED, MISMATCH, BACKUP, AMBIGUOUS, PLAN) PASSED!"
echo "================================================================="
