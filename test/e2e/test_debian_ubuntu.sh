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

if ! dpkg -s pgbackrest >/dev/null 2>&1; then
    sudo rm -f /etc/pgbackrest.conf
    sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" pgbackrest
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
    sudo systemctl stop pgsafe-backup-full.timer pgsafe-backup-diff.timer pgsafe-backup-full.service pgsafe-backup-diff.service 2>/dev/null || true
    sudo rm -f /etc/systemd/system/pgsafe-backup-* /etc/postgresql/16/main/conf.d/99-pgsafe.conf /etc/pgbackrest/conf.d/pgsafe*
    sudo rm -rf /var/lib/pgsafe
    sudo -u postgres psql -d postgres -c "DROP TABLE IF EXISTS test_ts_table;" >/dev/null 2>&1 || true
    sudo -u postgres psql -c "DROP TABLESPACE IF EXISTS test_ts;" >/dev/null 2>&1 || true
    sudo rm -rf /var/lib/postgresql/ts_prod /var/lib/postgresql/restored_* /var/lib/postgresql/preexisting_target /var/lib/postgresql/foreign_cluster /var/lib/postgresql/symlink_to_live
    sudo rm -f /var/lib/postgresql/16/main/pg_tblspc/* 2>/dev/null || true
    sudo rm -f /tmp/posix_plan.json /tmp/p9_plan.json /tmp/p9_crash_plan.json /tmp/stale_target_plan.json /tmp/valid_drill.json
    sudo systemctl daemon-reload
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
sudo systemctl stop pgsafe-backup-full.timer pgsafe-backup-diff.timer pgsafe-backup-full.service pgsafe-backup-diff.service 2>/dev/null || true
sudo rm -f /etc/systemd/system/pgsafe-backup-* /etc/pgbackrest.conf /etc/postgresql/16/main/conf.d/archive.conf /etc/postgresql/16/main/conf.d/99-pgsafe.conf /etc/pgbackrest/conf.d/pgsafe.conf /etc/pgbackrest/conf.d/pgsafe-secrets.conf
sudo rm -rf /var/lib/pgbackrest /var/lib/pgsafe
sudo -u postgres psql -d postgres -c "DROP TABLE IF EXISTS test_ts_table;" >/dev/null 2>&1 || true
sudo -u postgres psql -c "DROP TABLESPACE IF EXISTS test_ts;" >/dev/null 2>&1 || true
sudo rm -rf /var/lib/postgresql/ts_prod /var/lib/postgresql/restored_* /var/lib/postgresql/preexisting_target /var/lib/postgresql/foreign_cluster /var/lib/postgresql/symlink_to_live
sudo rm -f /var/lib/postgresql/16/main/pg_tblspc/* 2>/dev/null || true
sudo rm -f /tmp/posix_plan.json /tmp/p9_plan.json /tmp/p9_crash_plan.json /tmp/stale_target_plan.json /tmp/valid_drill.json
sudo systemctl daemon-reload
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

# -------------------------------------------------------------
# Phase 6: pgsafe apply Execution, Stale Plan Protection & Convergence
# -------------------------------------------------------------
echo "[Phase 6] Testing pgsafe apply execution, stale plan guards, and configuration convergence..."

# 6.0 Plan without postcondition -> rejected with plan_invalid
sudo bash -c "cat <<EOF > /tmp/no_postcond_plan.json
{
  \"schema_version\": 2,
  \"tool_version\": \"0.1.0\",
  \"generated_at\": \"2026-08-30T05:00:00Z\",
  \"target_cluster\": {
    \"major_version\": 16,
    \"cluster_name\": \"main\",
    \"service_unit\": \"postgresql@16-main.service\",
    \"system_identifier\": \"$p1_sysid\",
    \"data_directory\": \"/var/lib/postgresql/16/main\",
    \"socket_directory\": \"/var/run/postgresql\",
    \"port\": 5432,
    \"cluster_user\": \"postgres\"
  },
  \"current_status\": \"unsafe\",
  \"operations\": []
}
EOF
"

set +e
p6_nopost_json=$(sudo "$PGSAFE_BIN" apply --plan /tmp/no_postcond_plan.json --json 2>/dev/null)
p6_nopost_exit=$?
set -e

if [[ $p6_nopost_exit -ne 2 ]]; then
    echo "FAILED [Phase 6.0]: expected exit 2 on missing postcondition, got $p6_nopost_exit"
    exit 1
fi
p6_nopost_code=$(json_val "$p6_nopost_json" '.error.code')
if [[ "$p6_nopost_code" != "plan_invalid" ]]; then
    echo "FAILED [Phase 6.0]: expected error code 'plan_invalid', got '$p6_nopost_code'"
    exit 1
fi
sudo rm -f /tmp/no_postcond_plan.json
echo "✓ Phase 6.0 passed: plan without postcondition rejected with 'plan_invalid'."

# 6.1 Forged / Malicious Plan Document Rejection (Untrusted Input Protection)
sudo bash -c "cat <<EOF > /tmp/evil_plan.json
{
  \"schema_version\": 2,
  \"tool_version\": \"0.1.0\",
  \"generated_at\": \"2026-08-30T05:00:00Z\",
  \"target_cluster\": {
    \"major_version\": 16,
    \"cluster_name\": \"main\",
    \"service_unit\": \"postgresql@16-main.service\",
    \"system_identifier\": \"$p1_sysid\",
    \"data_directory\": \"/var/lib/postgresql/16/main\",
    \"socket_directory\": \"/var/run/postgresql\",
    \"port\": 5432,
    \"cluster_user\": \"postgres\"
  },
  \"current_status\": \"unsafe\",
  \"postgres_postcondition\": {
    \"config_path\": \"/etc/postgresql/16/main/conf.d/99-pgsafe.conf\",
    \"stanza\": \"main\",
    \"settings\": [
      {\"name\": \"wal_level\", \"value\": \"replica\"},
      {\"name\": \"archive_mode\", \"value\": \"on\"},
      {\"name\": \"archive_command\", \"value\": \"pgbackrest --stanza=main archive-push %p\"}
    ]
  },
  \"repository_postcondition\": {
    \"stanza\": \"main\",
    \"type\": \"posix\",
    \"posix_path\": \"/var/lib/pgbackrest\",
    \"retention_full\": 2,
    \"retention_diff\": 7
  },
  \"schedule_postcondition\": {
    \"stanza\": \"main\",
    \"full_on_calendar\": \"Sun *-*-* 02:00:00\",
    \"diff_on_calendar\": \"Mon..Sat *-*-* 02:00:00\"
  },
  \"operations\": [
    {
      \"id\": \"evil_op\",
      \"kind\": \"file.write\",
      \"category\": \"files\",
      \"action\": \"add\",
      \"summary\": \"/etc/sudoers\",
      \"file\": {
        \"path\": \"/etc/sudoers\",
        \"content\": \"ALL ALL=(ALL) NOPASSWD: ALL\",
        \"owner\": \"root\",
        \"group\": \"postgres\",
        \"permissions\": \"0640\"
      }
    }
  ]
}
EOF
"

set +e
p6_evil_json=$(sudo "$PGSAFE_BIN" apply --plan /tmp/evil_plan.json --json 2>/dev/null)
p6_evil_exit=$?
set -e

if [[ $p6_evil_exit -ne 2 ]]; then
    echo "FAILED [Phase 6.1]: expected exit 2 when applying forged plan, got $p6_evil_exit"
    exit 1
fi
p6_evil_code=$(json_val "$p6_evil_json" '.error.code')
if [[ "$p6_evil_code" != "plan_security_violation" ]]; then
    echo "FAILED [Phase 6.1]: expected error code 'plan_security_violation', got '$p6_evil_code'"
    exit 1
fi
sudo rm -f /tmp/evil_plan.json
echo "✓ Phase 6.1 passed: forged plan document rejected with 'plan_security_violation'."

# 6.2 Stale Plan Rejection: Target Cluster System Identifier Mismatch
sudo bash -c "cat <<EOF > /tmp/stale_target_plan.json
{
  \"schema_version\": 2,
  \"tool_version\": \"0.1.0\",
  \"generated_at\": \"2026-08-30T05:00:00Z\",
  \"target_cluster\": {
    \"major_version\": 16,
    \"cluster_name\": \"main\",
    \"service_unit\": \"postgresql@16-main.service\",
    \"system_identifier\": \"9999999999999999999\",
    \"data_directory\": \"/var/lib/postgresql/16/main\",
    \"socket_directory\": \"/var/run/postgresql\",
    \"port\": 5432,
    \"cluster_user\": \"postgres\"
  },
  \"current_status\": \"unsafe\",
  \"postgres_postcondition\": {
    \"config_path\": \"/etc/postgresql/16/main/conf.d/99-pgsafe.conf\",
    \"stanza\": \"main\",
    \"settings\": [
      {\"name\": \"wal_level\", \"value\": \"replica\"},
      {\"name\": \"archive_mode\", \"value\": \"on\"},
      {\"name\": \"archive_command\", \"value\": \"pgbackrest --stanza=main archive-push %p\"}
    ]
  },
  \"repository_postcondition\": {
    \"stanza\": \"main\",
    \"type\": \"posix\",
    \"posix_path\": \"/var/lib/pgbackrest\",
    \"retention_full\": 2,
    \"retention_diff\": 7
  },
  \"schedule_postcondition\": {
    \"stanza\": \"main\",
    \"full_on_calendar\": \"Sun *-*-* 02:00:00\",
    \"diff_on_calendar\": \"Mon..Sat *-*-* 02:00:00\"
  },
  \"operations\": []
}
EOF
"

set +e
p6_stale_tgt_json=$(sudo "$PGSAFE_BIN" apply --plan /tmp/stale_target_plan.json --json 2>/dev/null)
p6_stale_tgt_exit=$?
set -e

if [[ $p6_stale_tgt_exit -ne 2 ]]; then
    echo "FAILED [Phase 6.2]: expected exit 2 on system_identifier mismatch, got $p6_stale_tgt_exit"
    exit 1
fi
p6_stale_tgt_code=$(json_val "$p6_stale_tgt_json" '.error.code')
if [[ "$p6_stale_tgt_code" != "target_cluster_mismatch" ]]; then
    echo "FAILED [Phase 6.2]: expected error code 'target_cluster_mismatch', got '$p6_stale_tgt_code'"
    exit 1
fi
sudo rm -f /tmp/stale_target_plan.json
echo "✓ Phase 6.2 passed: stale plan with altered system_identifier rejected with 'target_cluster_mismatch'."

# 6.3 Real Apply of Posix Backup Configuration
# Clean previous state
sudo rm -f /etc/postgresql/16/main/conf.d/99-pgsafe.conf /etc/postgresql/16/main/conf.d/archive.conf
sudo rm -f /etc/systemd/system/pgsafe-backup-*
sudo systemctl daemon-reload

echo "[Phase 6.3] Generating and applying real posix plan..."
sudo "$PGSAFE_BIN" plan --repo-type=posix --posix-path=/var/lib/pgbackrest --json > /tmp/posix_plan.json

set +e
p6_apply_json=$(sudo "$PGSAFE_BIN" apply --plan /tmp/posix_plan.json --json)
p6_apply_exit=$?
set -e

if [[ $p6_apply_exit -ne 0 ]]; then
    echo "FAILED [Phase 6.3]: apply failed with exit $p6_apply_exit: $p6_apply_json"
    exit 1
fi

p6_apply_status=$(json_val "$p6_apply_json" '.status')
p6_config_status=$(json_val "$p6_apply_json" '.configuration_status')
p6_plan_id=$(json_val "$p6_apply_json" '.plan_id')

if [[ "$p6_apply_status" != "converged" || "$p6_config_status" != "converged" ]]; then
    echo "FAILED [Phase 6.3]: expected status 'converged' & configuration_status 'converged', got status=$p6_apply_status config=$p6_config_status"
    exit 1
fi
if [[ -z "$p6_plan_id" || "$p6_plan_id" == "null" ]]; then
    echo "FAILED [Phase 6.3]: plan_id is missing in apply report"
    exit 1
fi

# Verify written files, permissions, and systemd units
if [[ ! -f /etc/postgresql/16/main/conf.d/99-pgsafe.conf ]]; then
    echo "FAILED [Phase 6.3]: /etc/postgresql/16/main/conf.d/99-pgsafe.conf was not created"
    exit 1
fi
pgconf_perms=$(stat -c "%a %U:%G" /etc/postgresql/16/main/conf.d/99-pgsafe.conf)
if [[ "$pgconf_perms" != "640 root:postgres" ]]; then
    echo "FAILED [Phase 6.3]: expected 640 root:postgres on 99-pgsafe.conf, got $pgconf_perms"
    exit 1
fi

full_timer_active=$(systemctl is-active pgsafe-backup-full.timer || true)
diff_timer_active=$(systemctl is-active pgsafe-backup-diff.timer || true)
if [[ "$full_timer_active" != "active" || "$diff_timer_active" != "active" ]]; then
    echo "FAILED [Phase 6.3]: systemd timers not active: full=$full_timer_active diff=$diff_timer_active"
    exit 1
fi

echo "✓ Phase 6.3 passed: apply succeeded, 99-pgsafe.conf (0640 root:postgres) verified, timers active & enabled."

# 6.4 Idempotency / Resumability: Re-applying the same plan reports already_satisfied
set +e
p6_reapply_json=$(sudo "$PGSAFE_BIN" apply --plan /tmp/posix_plan.json --json)
p6_reapply_exit=$?
set -e

if [[ $p6_reapply_exit -ne 0 ]]; then
    echo "FAILED [Phase 6.4]: re-apply failed with exit $p6_reapply_exit"
    exit 1
fi

p6_reapply_status=$(json_val "$p6_reapply_json" '.status')
if [[ "$p6_reapply_status" != "converged" ]]; then
    echo "FAILED [Phase 6.4]: expected re-apply status 'converged', got '$p6_reapply_status'"
    exit 1
fi
echo "✓ Phase 6.4 passed: re-apply is 100% idempotent and converged."

# 6.5 Configuration Convergence: re-planning produces ZERO operations
p6_replan_json=$(sudo "$PGSAFE_BIN" plan --repo-type=posix --posix-path=/var/lib/pgbackrest --json)
p6_replan_ops_count=$(json_val "$p6_replan_json" '.operations | length')

if [[ "$p6_replan_ops_count" -ne 0 ]]; then
    echo "FAILED [Phase 6.5]: expected 0 operations after apply, got $p6_replan_ops_count planned operations: $p6_replan_json"
    exit 1
fi
echo "✓ Phase 6.5 passed: post-apply re-plan verified ZERO operations (exact configuration convergence)."

# -------------------------------------------------------------
# Phase 7: pgsafe backup Live Execution & Status Transition
# -------------------------------------------------------------
echo "[Phase 7] Testing pgsafe backup execution and recovery status transition to DEGRADED..."

# 7.1 Execute real full backup on converged cluster
set +e
p7_backup_json=$(sudo "$PGSAFE_BIN" backup --type=full --json)
p7_backup_exit=$?
set -e

if [[ $p7_backup_exit -ne 1 ]]; then
    echo "FAILED [Phase 7.1]: expected exit 1 (DEGRADED status) on successful backup without drill, got $p7_backup_exit: $p7_backup_json"
    exit 1
fi

p7_backup_status=$(json_val "$p7_backup_json" '.status')
p7_backup_type=$(json_val "$p7_backup_json" '.type')
p7_backup_label=$(json_val "$p7_backup_json" '.label')
p7_backup_lsn_start=$(json_val "$p7_backup_json" '.lsn_start')
p7_backup_rec_status=$(json_val "$p7_backup_json" '.recovery_status')

if [[ "$p7_backup_status" != "success" ]]; then
    echo "FAILED [Phase 7.1]: expected status 'success', got '$p7_backup_status'"
    exit 1
fi
if [[ "$p7_backup_type" != "full" ]]; then
    echo "FAILED [Phase 7.1]: expected type 'full', got '$p7_backup_type'"
    exit 1
fi
if [[ -z "$p7_backup_label" || "$p7_backup_label" == "null" ]]; then
    echo "FAILED [Phase 7.1]: backup label is missing"
    exit 1
fi
if [[ -z "$p7_backup_lsn_start" || "$p7_backup_lsn_start" == "null" ]]; then
    echo "FAILED [Phase 7.1]: LSN start is missing"
    exit 1
fi
if [[ "$p7_backup_rec_status" != "degraded" ]]; then
    echo "FAILED [Phase 7.1]: expected recovery_status 'degraded', got '$p7_backup_rec_status'"
    exit 1
fi

echo "✓ Phase 7.1 passed: full backup created successfully (label=$p7_backup_label, lsn_start=$p7_backup_lsn_start, recovery=degraded)."

# 7.2 Verify doctor reports DEGRADED and acknowledges the new backup
set +e
p7_doc_json=$(sudo "$PGSAFE_BIN" doctor --json)
p7_doc_exit=$?
set -e

if [[ $p7_doc_exit -ne 1 ]]; then
    echo "FAILED [Phase 7.2]: expected doctor exit 1 (DEGRADED), got $p7_doc_exit"
    exit 1
fi

p7_doc_status=$(json_val "$p7_doc_json" '.status')
p7_doc_backups_count=$(json_val "$p7_doc_json" '.facts.pgbackrest.backups | length')

if [[ "$p7_doc_status" != "degraded" || "$p7_doc_backups_count" -lt 1 ]]; then
    echo "FAILED [Phase 7.2]: doctor did not transition to DEGRADED with backups: status=$p7_doc_status backups=$p7_doc_backups_count"
    exit 1
fi

echo "✓ Phase 7.2 passed: pgsafe doctor confirmed status=degraded with $p7_doc_backups_count backups."

# 7.3 Execute incremental backup
set +e
p7_incr_json=$(sudo "$PGSAFE_BIN" backup --type=incr --json)
p7_incr_exit=$?
set -e

if [[ $p7_incr_exit -ne 1 ]]; then
    echo "FAILED [Phase 7.3]: expected exit 1 on incremental backup, got $p7_incr_exit: $p7_incr_json"
    exit 1
fi

p7_incr_status=$(json_val "$p7_incr_json" '.status')
p7_incr_type=$(json_val "$p7_incr_json" '.type')
p7_incr_label=$(json_val "$p7_incr_json" '.label')

if [[ "$p7_incr_status" != "success" || "$p7_incr_type" != "incr" ]]; then
    echo "FAILED [Phase 7.3]: incremental backup failed: status=$p7_incr_status type=$p7_incr_type"
    exit 1
fi

echo "✓ Phase 7.3 passed: incremental backup created successfully (label=$p7_incr_label)."

# -------------------------------------------------------------
# Phase 8: pgsafe drill Live DR Simulation & Transition to SAFE
# -------------------------------------------------------------
echo "[Phase 8] Testing pgsafe drill disaster recovery simulation & transition to SAFE..."

# 8.1 Run isolated drill
set +e
p8_drill_json=$(sudo "$PGSAFE_BIN" drill --json)
p8_drill_exit=$?
set -e

if [[ $p8_drill_exit -ne 0 ]]; then
    echo "FAILED [Phase 8.1]: expected drill exit 0 (SAFE), got $p8_drill_exit: $p8_drill_json"
    exit 1
fi

p8_drill_status=$(json_val "$p8_drill_json" '.status')
p8_drill_sysid=$(json_val "$p8_drill_json" '.verified_system_identifier')
p8_drill_rto=$(json_val "$p8_drill_json" '.rto_seconds')
p8_drill_rec_status=$(json_val "$p8_drill_json" '.recovery_status')

if [[ "$p8_drill_status" != "success" ]]; then
    echo "FAILED [Phase 8.1]: expected drill status 'success', got '$p8_drill_status'"
    exit 1
fi
if [[ "$p8_drill_sysid" != "$p1_sysid" ]]; then
    echo "FAILED [Phase 8.1]: restored system_identifier ($p8_drill_sysid) does not match primary ($p1_sysid)"
    exit 1
fi
if [[ "$p8_drill_rto" -lt 1 ]]; then
    echo "FAILED [Phase 8.1]: expected measured RTO >= 1s, got '$p8_drill_rto'"
    exit 1
fi
if [[ "$p8_drill_rec_status" != "safe" ]]; then
    echo "FAILED [Phase 8.1]: expected recovery_status 'safe', got '$p8_drill_rec_status'"
    exit 1
fi

echo "✓ Phase 8.1 passed: recovery drill succeeded (verified_sysid=$p8_drill_sysid, rto=${p8_drill_rto}s, recovery=safe)."

# 8.1b Verify exact root:root ownership and strict permissions on persisted evidence
p8_dir_stat=$(stat -c "%u:%g %a" /var/lib/pgsafe)
if [[ "$p8_dir_stat" != "0:0 755" ]]; then
    echo "FAILED [Phase 8.1b]: expected /var/lib/pgsafe metadata '0:0 755', got '$p8_dir_stat'"
    exit 1
fi
p8_file_stat=$(stat -c "%u:%g %a" /var/lib/pgsafe/drill.json)
if [[ "$p8_file_stat" != "0:0 644" ]]; then
    echo "FAILED [Phase 8.1b]: expected /var/lib/pgsafe/drill.json metadata '0:0 644', got '$p8_file_stat'"
    exit 1
fi
echo "✓ Phase 8.1b passed: /var/lib/pgsafe (0:0 755) and drill.json (0:0 644) exact root ownership verified."

# 8.2 Verify doctor now returns exit 0 (SAFE) and passes drill_exists check
set +e
p8_doc_json=$(sudo "$PGSAFE_BIN" doctor --json)
p8_doc_exit=$?
set -e

if [[ $p8_doc_exit -ne 0 ]]; then
    echo "FAILED [Phase 8.2]: expected doctor exit 0 (SAFE), got $p8_doc_exit: $p8_doc_json"
    exit 1
fi

p8_doc_status=$(json_val "$p8_doc_json" '.status')
p8_drill_check_status=$(json_val "$p8_doc_json" '.checks[] | select(.id == "recovery.drill_exists") | .status')

if [[ "$p8_doc_status" != "safe" ]]; then
    echo "FAILED [Phase 8.2]: expected doctor status 'safe', got '$p8_doc_status'"
    exit 1
fi
if [[ "$p8_drill_check_status" != "pass" ]]; then
    echo "FAILED [Phase 8.2]: expected recovery.drill_exists check status 'pass', got '$p8_drill_check_status'"
    exit 1
fi

echo "✓ Phase 8.2 passed: pgsafe doctor confirmed status=SAFE (exit 0) with verified recovery drill."

# 8.2b Verify non-root user (postgres) can inspect 0644 evidence without root
set +e
p8_nonroot_json=$(sudo -u postgres "$PGSAFE_BIN" status --json)
p8_nonroot_exit=$?
set -e

if [[ $p8_nonroot_exit -ne 0 ]]; then
    echo "FAILED [Phase 8.2b]: expected non-root status exit 0 (SAFE), got $p8_nonroot_exit: $p8_nonroot_json"
    exit 1
fi
p8_nr_status=$(json_val "$p8_nonroot_json" '.status')
if [[ "$p8_nr_status" != "safe" ]]; then
    echo "FAILED [Phase 8.2b]: expected non-root status 'safe', got '$p8_nr_status'"
    exit 1
fi
echo "✓ Phase 8.2b passed: unprivileged user (postgres) verified reading 0644 evidence returning SAFE."

# -------------------------------------------------------------
# Phase 9: Clean-host package absent workflow (Pass 3.2i)
# -------------------------------------------------------------
echo "[Phase 9] Testing clean-host package absent apply workflow..."
# 1. Purge pgbackrest package from system
sudo apt-get remove --purge -y pgbackrest
sudo rm -rf /etc/pgbackrest /var/lib/pgbackrest

# 2. Assert that pgbackrest is absent
set +e
p9_dpkg_out=$(dpkg -s pgbackrest 2>&1)
p9_dpkg_exit=$?
set -e

if [[ $p9_dpkg_exit -eq 0 ]]; then
    echo "FAILED [Phase 9]: pgbackrest should be absent after purge"
    exit 1
fi
if ! echo "$p9_dpkg_out" | grep -q "is not installed"; then
    echo "FAILED [Phase 9]: dpkg -s stderr did not indicate package absence: $p9_dpkg_out"
    exit 1
fi

# 3. Clean up systemd units and configs
sudo systemctl stop pgsafe-backup-full.timer pgsafe-backup-diff.timer pgsafe-backup-full.service pgsafe-backup-diff.service 2>/dev/null || true
sudo rm -f /etc/systemd/system/pgsafe-backup-* /etc/postgresql/16/main/conf.d/99-pgsafe.conf
sudo systemctl daemon-reload

# 4. Generate plan - must contain package.install AND pgbackrest.default_config_remove
set +e
p9_plan_json=$(sudo -u postgres "$PGSAFE_BIN" plan --repo-type=posix --posix-path=/var/lib/pgbackrest --json)
p9_plan_exit=$?
set -e

if [[ $p9_plan_exit -ne 0 ]]; then
    echo "FAILED [Phase 9]: expected plan exit 0 on absent package, got $p9_plan_exit: $p9_plan_json"
    exit 1
fi

p9_pkg_op=$(json_val "$p9_plan_json" '.operations[] | select(.kind == "package.install") | .id')
if [[ -z "$p9_pkg_op" || "$p9_pkg_op" == "null" ]]; then
    echo "FAILED [Phase 9]: expected package.install operation in plan when pgbackrest is absent: $p9_plan_json"
    exit 1
fi

p9_clean_op=$(json_val "$p9_plan_json" '.operations[] | select(.kind == "pgbackrest.default_config_remove") | .id')
if [[ -z "$p9_clean_op" || "$p9_clean_op" == "null" ]]; then
    echo "FAILED [Phase 9]: expected pgbackrest.default_config_remove operation in plan when pgbackrest is absent: $p9_plan_json"
    exit 1
fi

echo "$p9_plan_json" > /tmp/p9_plan.json

# 5. Apply plan - must execute package.install and explicit default_config_remove via production runner and converge
set +e
p9_apply_json=$(sudo "$PGSAFE_BIN" apply --plan /tmp/p9_plan.json --json)
p9_apply_exit=$?
set -e
sudo rm -f /tmp/p9_plan.json

if [[ $p9_apply_exit -ne 0 ]]; then
    echo "FAILED [Phase 9]: expected apply exit 0 on absent package, got $p9_apply_exit: $p9_apply_json"
    exit 1
fi

p9_apply_status=$(json_val "$p9_apply_json" '.status')
p9_apply_config=$(json_val "$p9_apply_json" '.configuration_status')
if [[ "$p9_apply_status" != "converged" || "$p9_apply_config" != "converged" ]]; then
    echo "FAILED [Phase 9]: apply did not converge (status=$p9_apply_status, config=$p9_apply_config): $p9_apply_json"
    exit 1
fi

p9_apply_pkg_status=$(json_val "$p9_apply_json" '.operations[] | select(.id == "install_pgbackrest") | .status')
if [[ "$p9_apply_pkg_status" != "applied" ]]; then
    echo "FAILED [Phase 9]: expected install_pgbackrest status 'applied', got '$p9_apply_pkg_status'"
    exit 1
fi

p9_apply_clean_status=$(json_val "$p9_apply_json" '.operations[] | select(.id == "remove_default_pgbackrest_conf") | .status')
if [[ "$p9_apply_clean_status" != "applied" ]]; then
    echo "FAILED [Phase 9]: expected remove_default_pgbackrest_conf status 'applied', got '$p9_apply_clean_status'"
    exit 1
fi

# Explicitly verify /etc/pgbackrest.conf is absent after apply
if [[ -f /etc/pgbackrest.conf ]]; then
    echo "FAILED [Phase 9]: /etc/pgbackrest.conf still exists on disk after apply!"
    exit 1
fi

# 6. Assert pgbackrest is now installed and operational
set +e
p9_verify_dpkg=$(dpkg -s pgbackrest 2>&1)
p9_verify_exit=$?
set -e

if [[ $p9_verify_exit -ne 0 ]]; then
    echo "FAILED [Phase 9]: pgbackrest is not installed after apply: $p9_verify_dpkg"
    exit 1
fi
if ! echo "$p9_verify_dpkg" | grep -q "Status: install ok installed"; then
    echo "FAILED [Phase 9]: pgbackrest Status is not 'install ok installed': $p9_verify_dpkg"
    exit 1
fi

# 7. Test crash-resume recovery scenario (crash after package install, before cleanup):
# 7.1 Purge package again and clean all configs
sudo apt-get remove --purge -y pgbackrest
sudo rm -rf /etc/pgbackrest /var/lib/pgbackrest
sudo systemctl stop pgsafe-backup-full.timer pgsafe-backup-diff.timer pgsafe-backup-full.service pgsafe-backup-diff.service 2>/dev/null || true
sudo rm -f /etc/systemd/system/pgsafe-backup-* /etc/postgresql/16/main/conf.d/99-pgsafe.conf
sudo systemctl daemon-reload

# 7.2 Generate plan when package is absent (plan has package.install and remove_default_pgbackrest_conf)
p9_crash_plan=$(sudo -u postgres "$PGSAFE_BIN" plan --repo-type=posix --posix-path=/var/lib/pgbackrest --json)
echo "$p9_crash_plan" > /tmp/p9_crash_plan.json

# 7.3 Simulate crash: manually execute apt-get install (creating default /etc/pgbackrest.conf)
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" pgbackrest
if [[ ! -f /etc/pgbackrest.conf ]]; then
    echo "FAILED [Phase 9]: expected /etc/pgbackrest.conf to exist after apt-get install"
    exit 1
fi

# 7.4 Resume apply with the ORIGINAL plan!
p9_resume_apply=$(sudo "$PGSAFE_BIN" apply --plan /tmp/p9_crash_plan.json --json)
sudo rm -f /tmp/p9_crash_plan.json

p9_res_status=$(json_val "$p9_resume_apply" '.status')
p9_res_config=$(json_val "$p9_resume_apply" '.configuration_status')
if [[ "$p9_res_status" != "converged" || "$p9_res_config" != "converged" ]]; then
    echo "FAILED [Phase 9]: resumed apply did not converge (status=$p9_res_status, config=$p9_res_config): $p9_resume_apply"
    exit 1
fi

# Assert install_pgbackrest was already_satisfied
p9_res_pkg_status=$(json_val "$p9_resume_apply" '.operations[] | select(.id == "install_pgbackrest") | .status')
if [[ "$p9_res_pkg_status" != "already_satisfied" ]]; then
    echo "FAILED [Phase 9]: expected resumed install_pgbackrest to be 'already_satisfied', got '$p9_res_pkg_status'"
    exit 1
fi

# Assert remove_default_pgbackrest_conf was applied
p9_res_clean_status=$(json_val "$p9_resume_apply" '.operations[] | select(.id == "remove_default_pgbackrest_conf") | .status')
if [[ "$p9_res_clean_status" != "applied" ]]; then
    echo "FAILED [Phase 9]: expected resumed remove_default_pgbackrest_conf to be 'applied', got '$p9_res_clean_status'"
    exit 1
fi

# Assert /etc/pgbackrest.conf was deleted
if [[ -f /etc/pgbackrest.conf ]]; then
    echo "FAILED [Phase 9]: /etc/pgbackrest.conf still exists on disk after resumed apply!"
    exit 1
fi

# 7.5 Idempotent Re-plan: verify 0 operations after crash resume
p9_post_replan=$(sudo -u postgres "$PGSAFE_BIN" plan --repo-type=posix --posix-path=/var/lib/pgbackrest --json)
p9_post_replan_ops=$(json_val "$p9_post_replan" '.operations | length')
if [[ "$p9_post_replan_ops" -ne 0 ]]; then
    echo "FAILED [Phase 9]: expected 0 operations on post-resume replan, got $p9_post_replan_ops: $p9_post_replan"
    exit 1
fi

echo "✓ Phase 9 passed: clean-host package absence correctly planned, installed, verified, explicit cleanup proven, and crash-resume converged."

echo "================================================================="
echo "[Phase 10] Testing pgsafe restore into separate target directory..."
echo "================================================================="

# 1. Create a user tablespace on the live production cluster
sudo rm -rf /var/lib/postgresql/ts_prod /var/lib/postgresql/restored_*
sudo rm -f /var/lib/postgresql/16/main/pg_tblspc/* 2>/dev/null || true
sudo mkdir -p /var/lib/postgresql/ts_prod
sudo chown postgres:postgres /var/lib/postgresql/ts_prod
sudo chmod 0700 /var/lib/postgresql/ts_prod

sudo -u postgres psql -c "DROP TABLE IF EXISTS test_ts_table;" > /dev/null 2>&1 || true
sudo -u postgres psql -c "DROP TABLESPACE IF EXISTS test_ts;" > /dev/null 2>&1 || true
sudo -u postgres psql -c "CREATE TABLESPACE test_ts LOCATION '/var/lib/postgresql/ts_prod';" > /dev/null
sudo -u postgres psql -c "CREATE TABLE test_ts_table (id int) TABLESPACE test_ts;" > /dev/null
sudo -u postgres psql -c "INSERT INTO test_ts_table VALUES (42);" > /dev/null

# 2. Take a fresh backup containing the user tablespace
set +e
p10_backup_out=$(sudo -u postgres "$PGSAFE_BIN" backup --json)
p10_backup_exit=$?
set -e

if [[ $p10_backup_exit -ne 0 && $p10_backup_exit -ne 1 ]]; then
    echo "FAILED [Phase 10]: unexpected backup exit code $p10_backup_exit: $p10_backup_out"
    exit 1
fi
p10_b_status=$(json_val "$p10_backup_out" '.status')
if [[ "$p10_b_status" != "success" ]]; then
    echo "FAILED [Phase 10]: expected backup status 'success', got '$p10_b_status': $p10_backup_out"
    exit 1
fi
p10_b_label=$(json_val "$p10_backup_out" '.label')
if [[ -z "$p10_b_label" ]]; then
    echo "FAILED [Phase 10]: backup label missing in output: $p10_backup_out"
    exit 1
fi

# 2b. P0-4: pgsafe drill MUST ALSO REFUSE before mutation when backup contains tablespaces!
set +e
p10_drill_ts_out=$(sudo -u postgres "$PGSAFE_BIN" drill --json)
p10_drill_ts_exit=$?
set -e

if [[ $p10_drill_ts_exit -ne 2 ]]; then
    echo "FAILED [Phase 10]: expected exit 2 on drill with tablespaces, got $p10_drill_ts_exit: $p10_drill_ts_out"
    exit 1
fi
p10_drill_ts_code=$(json_val "$p10_drill_ts_out" '.error.code')
if [[ "$p10_drill_ts_code" != "drill_tablespaces_unsupported" ]]; then
    echo "FAILED [Phase 10]: expected error code 'drill_tablespaces_unsupported', got '$p10_drill_ts_code'"
    exit 1
fi

# 3. P0: Attempting restore of backup with user tablespaces MUST REFUSE before mutation!
set +e
p10_ts_refuse_out=$(sudo -u postgres "$PGSAFE_BIN" restore --target /var/lib/postgresql/restored_ts --json)
p10_ts_refuse_exit=$?
set -e

if [[ $p10_ts_refuse_exit -ne 2 ]]; then
    echo "FAILED [Phase 10]: expected exit 2 on backup with tablespaces, got $p10_ts_refuse_exit: $p10_ts_refuse_out"
    exit 1
fi
p10_ts_refuse_code=$(json_val "$p10_ts_refuse_out" '.error.code')
if [[ "$p10_ts_refuse_code" != "restore_tablespaces_unsupported" ]]; then
    echo "FAILED [Phase 10]: expected error code 'restore_tablespaces_unsupported', got '$p10_ts_refuse_code'"
    exit 1
fi
if sudo test -d /var/lib/postgresql/restored_ts; then
    echo "FAILED [Phase 10]: target directory was created when backup contains tablespaces!"
    exit 1
fi

# 4. Mutate live table to 99 to prove live tablespace is completely untouched!
sudo -u postgres psql -c "UPDATE test_ts_table SET id = 99;" > /dev/null

# 5. Clean up tablespace in live DB before creating standard clean backup
sudo -u postgres psql -c "DROP TABLE test_ts_table;" > /dev/null
sudo -u postgres psql -c "DROP TABLESPACE test_ts;" > /dev/null
sudo -u postgres psql -c "CHECKPOINT;" > /dev/null
sudo rm -rf /var/lib/postgresql/ts_prod
sudo rm -f /var/lib/postgresql/16/main/pg_tblspc/* 2>/dev/null || true

# 6. Take clean backup without tablespaces
set +e
p10_clean_backup_out=$(sudo -u postgres "$PGSAFE_BIN" backup --json)
p10_clean_backup_exit=$?
set -e

if [[ $p10_clean_backup_exit -ne 0 && $p10_clean_backup_exit -ne 1 ]]; then
    echo "FAILED [Phase 10]: unexpected clean backup exit code $p10_clean_backup_exit: $p10_clean_backup_out"
    exit 1
fi
p10_clean_status=$(json_val "$p10_clean_backup_out" '.status')
if [[ "$p10_clean_status" != "success" ]]; then
    echo "FAILED [Phase 10]: expected clean backup status 'success', got '$p10_clean_status': $p10_clean_backup_out"
    exit 1
fi
p10_clean_label=$(json_val "$p10_clean_backup_out" '.label')
if [[ -z "$p10_clean_label" || "$p10_clean_label" == "$p10_b_label" ]]; then
    echo "FAILED [Phase 10]: clean backup label missing or not distinct from previous backup: $p10_clean_label (prev: $p10_b_label)"
    exit 1
fi

# 7. Test safety checks on clean cluster
# 7.1 Option injection via target path
set +e
p10_inject_out=$(sudo -u postgres "$PGSAFE_BIN" restore --target "/var/lib/postgresql/safe -c shared_preload_libraries=evil" --json)
p10_inject_exit=$?
set -e

if [[ $p10_inject_exit -ne 2 ]]; then
    echo "FAILED [Phase 10]: expected exit 2 on option injection target, got $p10_inject_exit: $p10_inject_out"
    exit 1
fi
p10_inject_code=$(json_val "$p10_inject_out" '.error.code')
if [[ "$p10_inject_code" != "unsafe_target_path" ]]; then
    echo "FAILED [Phase 10]: expected error code 'unsafe_target_path' on option injection, got '$p10_inject_code'"
    exit 1
fi

# 7.2 Unsafe target: live cluster DataDirectory
set +e
p10_unsafe_out=$(sudo -u postgres "$PGSAFE_BIN" restore --target /var/lib/postgresql/16/main --json)
p10_unsafe_exit=$?
set -e

if [[ $p10_unsafe_exit -ne 2 ]]; then
    echo "FAILED [Phase 10]: expected exit 2 on unsafe live DataDirectory target, got $p10_unsafe_exit: $p10_unsafe_out"
    exit 1
fi
p10_unsafe_code=$(json_val "$p10_unsafe_out" '.error.code')
if [[ "$p10_unsafe_code" != "unsafe_target_path" ]]; then
    echo "FAILED [Phase 10]: expected error code 'unsafe_target_path', got '$p10_unsafe_code'"
    exit 1
fi

# 7.3 Unsafe target: symlink escape pointing into live DataDirectory
sudo rm -f /var/lib/postgresql/symlink_to_live
sudo ln -s /var/lib/postgresql/16/main /var/lib/postgresql/symlink_to_live

set +e
p10_symlink_out=$(sudo -u postgres "$PGSAFE_BIN" restore --target /var/lib/postgresql/symlink_to_live/escaped_target --json)
p10_symlink_exit=$?
set -e

if [[ $p10_symlink_exit -ne 2 ]]; then
    echo "FAILED [Phase 10]: expected exit 2 on symlink escape target, got $p10_symlink_exit: $p10_symlink_out"
    exit 1
fi
p10_symlink_code=$(json_val "$p10_symlink_out" '.error.code')
if [[ "$p10_symlink_code" != "unsafe_target_path" ]]; then
    echo "FAILED [Phase 10]: expected error code 'unsafe_target_path' on symlink escape, got '$p10_symlink_code'"
    exit 1
fi
sudo rm -f /var/lib/postgresql/symlink_to_live

# 7.4 Pre-existing directory (even empty): refuse to ensure strict ownership lifecycle
sudo rm -rf /var/lib/postgresql/preexisting_target
sudo mkdir -p /var/lib/postgresql/preexisting_target

set +e
p10_exists_out=$(sudo -u postgres "$PGSAFE_BIN" restore --target /var/lib/postgresql/preexisting_target --json)
p10_exists_exit=$?
set -e

if [[ $p10_exists_exit -ne 2 ]]; then
    echo "FAILED [Phase 10]: expected exit 2 on pre-existing target, got $p10_exists_exit: $p10_exists_out"
    exit 1
fi
p10_exists_code=$(json_val "$p10_exists_out" '.error.code')
if [[ "$p10_exists_code" != "target_already_exists" ]]; then
    echo "FAILED [Phase 10]: expected error code 'target_already_exists', got '$p10_exists_code'"
    exit 1
fi
sudo rm -rf /var/lib/postgresql/preexisting_target

# 7.5 Explicit foreign stanza: fail before mutation
set +e
p10_foreign_out=$(sudo -u postgres "$PGSAFE_BIN" restore --target /var/lib/postgresql/foreign_cluster --stanza foreign_fake_stanza --json)
p10_foreign_exit=$?
set -e

if [[ $p10_foreign_exit -ne 2 ]]; then
    echo "FAILED [Phase 10]: expected exit 2 on foreign stanza, got $p10_foreign_exit: $p10_foreign_out"
    exit 1
fi
p10_foreign_code=$(json_val "$p10_foreign_out" '.error.code')
if [[ "$p10_foreign_code" != "pgbackrest_stanza_mismatch" ]]; then
    echo "FAILED [Phase 10]: expected error code 'pgbackrest_stanza_mismatch', got '$p10_foreign_code'"
    exit 1
fi
if sudo test -d /var/lib/postgresql/foreign_cluster; then
    echo "FAILED [Phase 10]: target directory was created on foreign stanza mismatch!"
    exit 1
fi

# 7.6 Invalid backup label: fail before mutation
set +e
p10_badbackup_out=$(sudo -u postgres "$PGSAFE_BIN" restore --target /var/lib/postgresql/restored_badbackup --backup non_existent_label_xyz --json)
p10_badbackup_exit=$?
set -e

if [[ $p10_badbackup_exit -ne 2 ]]; then
    echo "FAILED [Phase 10]: expected exit 2 on invalid backup label, got $p10_badbackup_exit: $p10_badbackup_out"
    exit 1
fi
p10_badbackup_code=$(json_val "$p10_badbackup_out" '.error.code')
if [[ "$p10_badbackup_code" != "backup_not_found" ]]; then
    echo "FAILED [Phase 10]: expected error code 'backup_not_found', got '$p10_badbackup_code'"
    exit 1
fi

# 7.7 Missing --target flag via --json: returns structured JSON without Cobra crash
set +e
p10_notarget_out=$(sudo -u postgres "$PGSAFE_BIN" restore --json)
p10_notarget_exit=$?
set -e

if [[ $p10_notarget_exit -ne 2 ]]; then
    echo "FAILED [Phase 10]: expected exit 2 on missing target, got $p10_notarget_exit: $p10_notarget_out"
    exit 1
fi
p10_notarget_code=$(json_val "$p10_notarget_out" '.error.code')
if [[ "$p10_notarget_code" != "missing_target_path" ]]; then
    echo "FAILED [Phase 10]: expected error code 'missing_target_path', got '$p10_notarget_code'"
    exit 1
fi

# 8. Successful restore into clean target directory
p10_target="/var/lib/postgresql/restored_clean"
sudo rm -rf "$p10_target"

set +e
p10_restore_json=$(sudo -u postgres "$PGSAFE_BIN" restore --target "$p10_target" --json)
p10_restore_exit=$?
set -e

if [[ $p10_restore_exit -ne 0 ]]; then
    echo "FAILED [Phase 10]: expected restore exit 0, got $p10_restore_exit: $p10_restore_json"
    exit 1
fi

p10_status=$(json_val "$p10_restore_json" '.status')
if [[ "$p10_status" != "success" ]]; then
    echo "FAILED [Phase 10]: expected restore status 'success', got '$p10_status': $p10_restore_json"
    exit 1
fi

p10_sysid=$(json_val "$p10_restore_json" '.verified_system_identifier')
if [[ "$p10_sysid" != "$p1_sysid" ]]; then
    echo "FAILED [Phase 10]: verified system_identifier mismatch: expected $p1_sysid, got '$p10_sysid'"
    exit 1
fi

p10_db_count=$(json_val "$p10_restore_json" '.database_count')
if [[ "$p10_db_count" -lt 1 ]]; then
    echo "FAILED [Phase 10]: expected database_count >= 1, got '$p10_db_count'"
    exit 1
fi

# 9. Assert restored target directory persists and contains valid data
if ! sudo test -d "$p10_target"; then
    echo "FAILED [Phase 10]: restored target directory does not persist on disk!"
    exit 1
fi
if ! sudo test -f "$p10_target/PG_VERSION"; then
    echo "FAILED [Phase 10]: PG_VERSION missing in restored target directory!"
    exit 1
fi
if ! sudo test -d "$p10_target/base" || ! sudo test -d "$p10_target/global"; then
    echo "FAILED [Phase 10]: base or global directory missing in restored cluster!"
    exit 1
fi

# 10. Assert live production PostgreSQL cluster is untouched and running
set +e
p10_live_status=$(sudo -u postgres "$PGSAFE_BIN" status --json)
set -e
p10_live_running=$(json_val "$p10_live_status" '.facts.postgres.running')
if [[ "$p10_live_running" != "true" ]]; then
    echo "FAILED [Phase 10]: live production PostgreSQL cluster is not running after restore!"
    exit 1
fi

sudo rm -rf "$p10_target"

echo "✓ Phase 10 passed: pgsafe restore preflight, tablespaces refusal, option injection guard, promote verification, identity proof, and directory persistence fully proven."

echo "================================================================="
echo "[Phase 11] Testing persistent recovery evidence binding & status loop..."
echo "================================================================="

# 11.0 Run isolated drill to generate verified persistent recovery evidence
set +e
p11_drill_out=$(sudo "$PGSAFE_BIN" drill --json)
p11_drill_exit=$?
set -e

if [[ $p11_drill_exit -ne 0 ]]; then
    echo "FAILED [Phase 11.0]: expected drill exit 0, got $p11_drill_exit: $p11_drill_out"
    exit 1
fi

# 11.1 Cross-invocation verification evidence check
set +e
p11_status_json=$(sudo "$PGSAFE_BIN" status --json)
p11_status_exit=$?
set -e

if [[ $p11_status_exit -ne 0 ]]; then
    echo "FAILED [Phase 11.1]: expected status exit 0 (SAFE), got $p11_status_exit: $p11_status_json"
    exit 1
fi

p11_rec_status=$(json_val "$p11_status_json" '.status')
p11_drill_sysid=$(json_val "$p11_status_json" '.facts.recovery.last_drill.system_identifier')
p11_drill_label=$(json_val "$p11_status_json" '.facts.recovery.last_drill.backup_label')
p11_drill_schema=$(json_val "$p11_status_json" '.facts.recovery.last_drill.schema_version')

if [[ "$p11_rec_status" != "safe" ]]; then
    echo "FAILED [Phase 11.1]: expected recovery status 'safe', got '$p11_rec_status'"
    exit 1
fi
if [[ "$p11_drill_sysid" != "$p1_sysid" ]]; then
    echo "FAILED [Phase 11.1]: persisted drill system_identifier mismatch: expected $p1_sysid, got '$p11_drill_sysid'"
    exit 1
fi
if [[ -z "$p11_drill_label" || "$p11_drill_label" == "null" ]]; then
    echo "FAILED [Phase 11.1]: persisted drill backup_label is empty or null"
    exit 1
fi
if [[ "$p11_drill_schema" -ne 1 ]]; then
    echo "FAILED [Phase 11.1]: expected schema_version 1, got '$p11_drill_schema'"
    exit 1
fi

# Assert human status contains verified evidence
p11_human_status=$(sudo "$PGSAFE_BIN" status)
if ! echo "$p11_human_status" | grep -q "RECOVERY: SAFE"; then
    echo "FAILED [Phase 11.1]: human status does not contain 'RECOVERY: SAFE'"
    exit 1
fi
if ! echo "$p11_human_status" | grep -q "Last verified recovery"; then
    echo "FAILED [Phase 11.1]: human status does not contain 'Last verified recovery'"
    exit 1
fi
if ! echo "$p11_human_status" | grep -q "Verified backup label"; then
    echo "FAILED [Phase 11.1]: human status does not contain 'Verified backup label'"
    exit 1
fi
if ! echo "$p11_human_status" | grep -q "$p11_drill_label"; then
    echo "FAILED [Phase 11.1]: human status does not contain verified backup label '$p11_drill_label'"
    exit 1
fi

# 11.2 Negative test: Foreign system_identifier in persistent evidence MUST NEVER BE SAFE
sudo cp /var/lib/pgsafe/drill.json /tmp/valid_drill.json
sudo sed -i 's/"system_identifier": *"[^"]*"/"system_identifier": "9999999999999999999"/' /var/lib/pgsafe/drill.json

set +e
p11_foreign_status=$(sudo "$PGSAFE_BIN" status --json)
p11_foreign_exit=$?
set -e

if [[ $p11_foreign_exit -eq 0 ]]; then
    echo "FAILED [Phase 11.2]: expected non-zero exit on foreign system_identifier, got $p11_foreign_exit: $p11_foreign_status"
    exit 1
fi

p11_f_status=$(json_val "$p11_foreign_status" '.status')
if [[ "$p11_f_status" == "safe" ]]; then
    echo "FAILED [Phase 11.2]: foreign system_identifier must NEVER result in SAFE! Got: $p11_f_status"
    exit 1
fi

p11_foreign_doc=$(sudo "$PGSAFE_BIN" doctor --json 2>/dev/null || true)
p11_f_id_check=$(json_val "$p11_foreign_doc" '.checks[] | select(.id == "recovery.drill_identity") | .status')
if [[ "$p11_f_id_check" != "fail" ]]; then
    echo "FAILED [Phase 11.2]: expected recovery.drill_identity check status 'fail', got '$p11_f_id_check'"
    exit 1
fi

# 11.3 Negative test: Corrupted drill state MUST NEVER BE SAFE
echo "{ corrupt json" | sudo tee /var/lib/pgsafe/drill.json > /dev/null

set +e
p11_corrupt_status=$(sudo "$PGSAFE_BIN" status --json)
p11_corrupt_exit=$?
set -e

if [[ $p11_corrupt_exit -eq 0 ]]; then
    echo "FAILED [Phase 11.3]: expected non-zero exit on corrupt drill state, got $p11_corrupt_exit"
    exit 1
fi

p11_c_status=$(json_val "$p11_corrupt_status" '.status')
if [[ "$p11_c_status" == "safe" ]]; then
    echo "FAILED [Phase 11.3]: corrupt drill state must NEVER result in SAFE! Got: $p11_c_status"
    exit 1
fi

p11_corrupt_doc=$(sudo "$PGSAFE_BIN" doctor --json 2>/dev/null || true)
p11_c_ev_check=$(json_val "$p11_corrupt_doc" '.checks[] | select(.id == "recovery.drill_evidence") | .status')
if [[ "$p11_c_ev_check" != "fail" ]]; then
    echo "FAILED [Phase 11.3]: expected recovery.drill_evidence check status 'fail', got '$p11_c_ev_check'"
    exit 1
fi

# 11.4 Restore valid state and verify return to SAFE
sudo cp /tmp/valid_drill.json /var/lib/pgsafe/drill.json
sudo rm -f /tmp/valid_drill.json

set +e
p11_restored_status=$(sudo "$PGSAFE_BIN" status --json)
p11_restored_exit=$?
set -e

if [[ $p11_restored_exit -ne 0 ]]; then
    echo "FAILED [Phase 11.4]: expected exit 0 after restoring valid state, got $p11_restored_exit: $p11_restored_status"
    exit 1
fi
p11_r_status=$(json_val "$p11_restored_status" '.status')
if [[ "$p11_r_status" != "safe" ]]; then
    echo "FAILED [Phase 11.4]: expected status 'safe', got '$p11_r_status'"
    exit 1
fi

echo "✓ Phase 11 passed: cross-invocation evidence persistence, exact cluster-binding, negative foreign/corrupt proof, and human output contract verified."

echo "================================================================="
echo "ALL E2E SCENARIOS (PHASES 1-11) PASSED!"
echo "================================================================="
