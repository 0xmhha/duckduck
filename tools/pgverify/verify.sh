#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Phase 4 Live Verification Spike SP-03:
# Boots an ephemeral local PostgreSQL 17+ cluster, applies Main DB and Guard DB
# migrations as non-superuser owners (`migrator` / `guard_migrator`), and runs
# automated SQL assertions for RLS, NOBYPASSRLS, tenant isolation, audit
# immutability, Guard DB isolation, E-112 seq serialization, PG 17 MAINTAIN
# VACUUM, and EXPLAIN index plan usage.

set -euo pipefail

export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

PORT="${PGVERIFY_PORT:-55432}"
BASE_TMP="${TMPDIR:-/tmp}"
BASE_TMP="${BASE_TMP%/}"
WORKDIR="${BASE_TMP}/duckduck-pgverify-$$"
PGDATA="${WORKDIR}/data"
SOCKDIR="${WORKDIR}/sock"
LOGFILE="${WORKDIR}/postgres.log"
SUPERUSER="pgverify_super"
MAIN_DB="duckduck_main"
GUARD_DB="duckduck_guard"

# Generate ephemeral per-run local passwords (never hardcoded secrets).
gen_pw() {
  openssl rand -hex 16
}

PW_MIGRATOR="$(gen_pw)"
PW_CORE="$(gen_pw)"
PW_ENGINE="$(gen_pw)"
PW_EGRESS="$(gen_pw)"
PW_SANDBOXD="$(gen_pw)"
PW_KEYS="$(gen_pw)"
PW_QUEUE_PICKER="$(gen_pw)"
PW_AUDIT_WRITER="$(gen_pw)"
PW_PSEUDONYM_READER="$(gen_pw)"
PW_RETENTION="$(gen_pw)"
PW_GUARD_MIGRATOR="$(gen_pw)"
PW_GUARD="$(gen_pw)"

cleanup() {
  local rc=$?
  if [[ -f "${PGDATA}/postmaster.pid" ]]; then
    pg_ctl -D "$PGDATA" -m immediate stop >/dev/null 2>&1 || true
  fi
  rm -rf "$WORKDIR"
  exit "$rc"
}
trap cleanup EXIT INT TERM

fail() {
  echo "[FAIL] $*" >&2
  if [[ -f "$LOGFILE" ]]; then
    echo "--- tail postgres.log ---" >&2
    tail -n 30 "$LOGFILE" >&2 || true
  fi
  exit 1
}

pass() {
  echo "[PASS] $*"
}

assert_eq() {
  local actual="$1"
  local expected="$2"
  local msg="$3"
  if [[ "$actual" != "$expected" ]]; then
    fail "${msg}: expected='${expected}', actual='${actual}'"
  fi
  pass "${msg} (${actual})"
}

# Run psql as cluster superuser via local unix socket
psql_super() {
  local db="$1"
  shift
  psql -X -q -v ON_ERROR_STOP=1 -h "$SOCKDIR" -p "$PORT" -U "$SUPERUSER" -d "$db" "$@"
}

# Run psql as a specific DuckDuck role over TCP 127.0.0.1 using SCRAM-SHA-256
psql_role() {
  local role="$1"
  local pw="$2"
  local db="$3"
  shift 3
  PGPASSWORD="$pw" psql -X -q -v ON_ERROR_STOP=1 -h 127.0.0.1 -p "$PORT" -U "$role" -d "$db" "$@"
}

# Assert that a psql invocation as a role FAILS with an expected error substring
assert_role_fails() {
  local role="$1"
  local pw="$2"
  local db="$3"
  local expected_err="$4"
  local desc="$5"
  local sql="$6"
  local out=""
  if out="$(PGPASSWORD="$pw" psql -X -v ON_ERROR_STOP=1 -h 127.0.0.1 -p "$PORT" -U "$role" -d "$db" -c "$sql" 2>&1)"; then
    fail "${desc}: expected failure containing '${expected_err}', but command SUCCEEDED: ${out}"
  fi
  if [[ "$out" != *"$expected_err"* ]]; then
    fail "${desc}: expected error containing '${expected_err}', got: ${out}"
  fi
  pass "${desc} (rejected: ${expected_err})"
}

echo "========================================================================"
echo " DuckDuck Phase 4 Live Spike SP-03 — PostgreSQL 17+ Verification Suite"
echo "========================================================================"

for bin in initdb pg_ctl psql postgres openssl; do
  command -v "$bin" >/dev/null 2>&1 || fail "Missing required binary: $bin"
done

PG_VER="$(postgres --version)"
echo "[INFO] PostgreSQL binary: ${PG_VER}"
echo "[INFO] Ephemeral port:    ${PORT}"
echo "[INFO] Ephemeral datadir: ${WORKDIR}"

# ----------------------------------------------------------------------------
# Static SQL Hygiene Check (M-01 AC-04)
# ----------------------------------------------------------------------------
if grep -rn -i "set_config" "${REPO_ROOT}/migrations/" >/dev/null 2>&1; then
  fail "AC-04 violation: set_config found inside migrations/"
fi
pass "Static check: zero set_config calls inside migrations/"

# ----------------------------------------------------------------------------
# Bootstrap Ephemeral PostgreSQL 17+ Cluster
# ----------------------------------------------------------------------------
mkdir -p "$PGDATA" "$SOCKDIR"
chmod 700 "$PGDATA" "$SOCKDIR"

initdb -D "$PGDATA" -U "$SUPERUSER" --encoding=UTF8 --locale=C --auth-local=trust --auth-host=scram-sha-256 >/dev/null

cat >> "${PGDATA}/postgresql.conf" <<EOF
listen_addresses = '127.0.0.1'
port = ${PORT}
unix_socket_directories = '${SOCKDIR}'
password_encryption = 'scram-sha-256'
log_min_messages = warning
shared_buffers = 64MB
fsync = off
synchronous_commit = off
EOF

pg_ctl -D "$PGDATA" -l "$LOGFILE" -w start >/dev/null
pass "Ephemeral PostgreSQL cluster started (${PG_VER})"

# Create Main DB and Guard DB
psql_super postgres -c "CREATE DATABASE ${MAIN_DB};"
psql_super postgres -c "CREATE DATABASE ${GUARD_DB};"

# Apply role bootstraps as superuser (idempotent — run twice to prove idempotency!)
for pass_idx in 1 2; do
  psql_super "$MAIN_DB" \
    -v pw_migrator="$PW_MIGRATOR" \
    -v pw_core="$PW_CORE" \
    -v pw_engine="$PW_ENGINE" \
    -v pw_egress="$PW_EGRESS" \
    -v pw_sandboxd="$PW_SANDBOXD" \
    -v pw_keys="$PW_KEYS" \
    -v pw_queue_picker="$PW_QUEUE_PICKER" \
    -v pw_audit_writer="$PW_AUDIT_WRITER" \
    -v pw_pseudonym_reader="$PW_PSEUDONYM_READER" \
    -v pw_retention="$PW_RETENTION" \
    -f "${REPO_ROOT}/migrations/main/000_roles.sql"

  psql_super "$GUARD_DB" \
    -v pw_guard_migrator="$PW_GUARD_MIGRATOR" \
    -v pw_guard="$PW_GUARD" \
    -f "${REPO_ROOT}/migrations/guard/000_roles.sql"
done
pass "Applied Main (10 roles) & Guard (2 roles) role bootstraps idempotently (2x)"

# Apply DDL migrations strictly as non-superuser owners
psql_role migrator "$PW_MIGRATOR" "$MAIN_DB" -q -f "${REPO_ROOT}/migrations/main/001_m0_core.sql"
pass "Applied migrations/main/001_m0_core.sql as non-superuser migrator"

psql_role guard_migrator "$PW_GUARD_MIGRATOR" "$GUARD_DB" -q -f "${REPO_ROOT}/migrations/guard/001_guard.sql"
pass "Applied migrations/guard/001_guard.sql as non-superuser guard_migrator"

# ----------------------------------------------------------------------------
# (a) 100% RLS + FORCE RLS & Policy Coverage Across Both DBs
# ----------------------------------------------------------------------------
echo ""
echo "--- (a) RLS & FORCE RLS 100% Coverage Audit ---"

MAIN_TABLES="$(psql_super "$MAIN_DB" -tA -c "
  SELECT count(*) FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE c.relkind IN ('r', 'p')
    AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast');
")"
MAIN_UNGUARDED="$(psql_super "$MAIN_DB" -tA -c "
  SELECT count(*) FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE c.relkind IN ('r', 'p')
    AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
    AND (NOT c.relrowsecurity OR NOT c.relforcerowsecurity);
")"
MAIN_ZERO_POLICIES="$(psql_super "$MAIN_DB" -tA -c "
  SELECT count(*) FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE c.relkind IN ('r', 'p')
    AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
    AND NOT EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid);
")"
MAIN_POLICIES="$(psql_super "$MAIN_DB" -tA -c "
  SELECT count(*) FROM pg_policy p
  JOIN pg_class c ON c.oid = p.polrelid
  JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast');
")"

GUARD_TABLES="$(psql_super "$GUARD_DB" -tA -c "
  SELECT count(*) FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE c.relkind IN ('r', 'p')
    AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast');
")"
GUARD_UNGUARDED="$(psql_super "$GUARD_DB" -tA -c "
  SELECT count(*) FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE c.relkind IN ('r', 'p')
    AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
    AND (NOT c.relrowsecurity OR NOT c.relforcerowsecurity);
")"
GUARD_ZERO_POLICIES="$(psql_super "$GUARD_DB" -tA -c "
  SELECT count(*) FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE c.relkind IN ('r', 'p')
    AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
    AND NOT EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid);
")"
GUARD_POLICIES="$(psql_super "$GUARD_DB" -tA -c "
  SELECT count(*) FROM pg_policy p
  JOIN pg_class c ON c.oid = p.polrelid
  JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast');
")"

assert_eq "$MAIN_UNGUARDED" "0" "Main DB unguarded tables (missing ENABLE/FORCE RLS)"
assert_eq "$MAIN_ZERO_POLICIES" "0" "Main DB tables with 0 RLS policies"
assert_eq "$GUARD_TABLES" "8" "Guard DB table count"
assert_eq "$GUARD_UNGUARDED" "0" "Guard DB unguarded tables (missing ENABLE/FORCE RLS)"
assert_eq "$GUARD_ZERO_POLICIES" "0" "Guard DB tables with 0 RLS policies"

echo "[INFO] Main DB:  ${MAIN_TABLES} tables, ${MAIN_POLICIES} RLS policies (100% ENABLE+FORCE RLS)"
echo "[INFO] Guard DB: ${GUARD_TABLES} tables, ${GUARD_POLICIES} RLS policies (100% ENABLE+FORCE RLS)"

# Verify initial platform seeds
SEED_SUMMARY="$(psql_role core "$PW_CORE" "$MAIN_DB" -tA -c "
  SELECT
    (SELECT count(*) FROM platform.kind_slot_table) || ',' ||
    (SELECT count(*) FROM platform.always_approve_catalog) || ',' ||
    (SELECT count(*) FROM platform.sandbox_profile) || ',' ||
    (SELECT count(*) FROM platform.platform_template);
")"
assert_eq "$SEED_SUMMARY" "1,1,3,3" "Platform initial seed counts (kind_slot, always_approve, sandbox_profile, platform_template)"

ASSEMBLER_SEED="$(psql_role engine "$PW_ENGINE" "$MAIN_DB" -tA -c "SELECT count(*) FROM platform.assembler_definition;")"
assert_eq "$ASSEMBLER_SEED" "1" "Platform assembler_definition seed readable by engine"

# ----------------------------------------------------------------------------
# (b) 12 Roles: NOSUPERUSER, NOBYPASSRLS, NOINHERIT (10 runtime), Zero Schema CREATE
# ----------------------------------------------------------------------------
echo ""
echo "--- (b) 12 Roles Security Attribute Audit ---"

ROLE_COUNT="$(psql_super "$MAIN_DB" -tA -c "
  SELECT count(*) FROM pg_roles
  WHERE rolname IN (
    'migrator','core','engine','egress','sandboxd','keys',
    'queue_picker','audit_writer','pseudonym_reader','retention',
    'guard_migrator','guard'
  );
")"
assert_eq "$ROLE_COUNT" "12" "Total DuckDuck roles present in cluster"

ROLE_VIOLATIONS="$(psql_super "$MAIN_DB" -tA -c "
  SELECT count(*) FROM pg_roles
  WHERE rolname IN (
    'migrator','core','engine','egress','sandboxd','keys',
    'queue_picker','audit_writer','pseudonym_reader','retention',
    'guard_migrator','guard'
  )
  AND (
    rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolreplication
    OR (rolname NOT IN ('migrator','guard_migrator') AND rolinherit)
  );
")"
assert_eq "$ROLE_VIOLATIONS" "0" "Role attribute violations (super/bypassrls/createdb/createrole/replication/inherit)"

MAIN_SCHEMA_CREATE_LEAKS="$(psql_super "$MAIN_DB" -tA -c "
  SELECT count(*)
  FROM pg_namespace n
  CROSS JOIN (VALUES ('core'),('engine'),('egress'),('sandboxd'),('keys'),('queue_picker'),('audit_writer'),('pseudonym_reader'),('retention')) AS r(rolname)
  WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname <> 'information_schema'
    AND has_schema_privilege(r.rolname, n.nspname, 'CREATE');
")"
assert_eq "$MAIN_SCHEMA_CREATE_LEAKS" "0" "Main DB runtime roles with schema CREATE privilege"

GUARD_SCHEMA_CREATE_LEAKS="$(psql_super "$GUARD_DB" -tA -c "
  SELECT count(*)
  FROM pg_namespace n
  WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname <> 'information_schema'
    AND has_schema_privilege('guard', n.nspname, 'CREATE');
")"
assert_eq "$GUARD_SCHEMA_CREATE_LEAKS" "0" "Guard DB runtime role with schema CREATE privilege"

assert_role_fails core "$PW_CORE" "$MAIN_DB" "permission denied" "core cannot escalate via SET ROLE migrator" "SET ROLE migrator;"

# ----------------------------------------------------------------------------
# (c) Cross-Workspace Isolation, Fail-Closed, Composite FK, Least-Privilege Columns
# ----------------------------------------------------------------------------
echo ""
echo "--- (c) Cross-Workspace Isolation & Fail-Closed Tests ---"

WS_A="11111111-1111-4111-8111-111111111111"
WS_B="22222222-2222-4222-8222-222222222222"
ACCT_A="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
AGENT_A="aaaa1111-1111-4111-8111-111111111111"
AGENT_B="bbbb2222-2222-4222-8222-222222222222"

# Insert WS-A data under WS-A context
psql_role core "$PW_CORE" "$MAIN_DB" <<SQL
BEGIN;
DO \$\$ BEGIN
  PERFORM set_config('ddk.ctx', 'workspace', true);
  PERFORM set_config('ddk.workspace_id', '${WS_A}', true);
  PERFORM set_config('ddk.account_id', '${ACCT_A}', true);
END \$\$;
INSERT INTO app.workspace (id, status, grade, provenance, wrapped_dek, key_version, body)
VALUES ('${WS_A}', 'active', 'D-C1', ARRAY['owner'], E'\\\\x010203', 1, E'\\\\xdeadbeef');
INSERT INTO app.agent (id, workspace_id, grade, provenance, wrapped_dek, key_version, body)
VALUES ('${AGENT_A}', '${WS_A}', 'D-C1', ARRAY['owner'], E'\\\\x010203', 1, E'\\\\xdeadbeef');
INSERT INTO app.workspace_usage_stat (workspace_id, grade, provenance, wrapped_dek, key_version, body)
VALUES ('${WS_A}', 'D-C1', ARRAY['platform'], E'\\\\x010203', 1, E'\\\\x01');
COMMIT;
SQL

# Insert WS-B data under WS-B context
psql_role core "$PW_CORE" "$MAIN_DB" <<SQL
BEGIN;
DO \$\$ BEGIN
  PERFORM set_config('ddk.ctx', 'workspace', true);
  PERFORM set_config('ddk.workspace_id', '${WS_B}', true);
END \$\$;
INSERT INTO app.workspace (id, status, grade, provenance, wrapped_dek, key_version, body)
VALUES ('${WS_B}', 'active', 'D-C1', ARRAY['owner'], E'\\\\x010203', 1, E'\\\\xfeedface');
INSERT INTO app.agent (id, workspace_id, grade, provenance, wrapped_dek, key_version, body)
VALUES ('${AGENT_B}', '${WS_B}', 'D-C1', ARRAY['owner'], E'\\\\x010203', 1, E'\\\\xfeedface');
INSERT INTO app.workspace_usage_stat (workspace_id, grade, provenance, wrapped_dek, key_version, body)
VALUES ('${WS_B}', 'D-C1', ARRAY['platform'], E'\\\\x010203', 1, E'\\\\x02');
COMMIT;
SQL

# Query under WS-A context -> only WS-A, 0 rows from WS-B
WS_A_VISIBLE="$(psql_role core "$PW_CORE" "$MAIN_DB" -tA <<SQL
BEGIN;
DO \$\$ BEGIN
  PERFORM set_config('ddk.ctx', 'workspace', true);
  PERFORM set_config('ddk.workspace_id', '${WS_A}', true);
END \$\$;
SELECT count(*) FILTER (WHERE workspace_id = '${WS_A}') || ',' ||
       count(*) FILTER (WHERE workspace_id = '${WS_B}')
FROM app.agent;
COMMIT;
SQL
)"
assert_eq "$WS_A_VISIBLE" "1,0" "WS-A context sees 1 WS-A agent and 0 WS-B agents"

# Query with NO context -> 0 rows (fail-closed)
NO_CTX_ROWS="$(psql_role core "$PW_CORE" "$MAIN_DB" -tA -c "SELECT (SELECT count(*) FROM app.workspace) + (SELECT count(*) FROM app.agent);")"
assert_eq "$NO_CTX_ROWS" "0" "No-context query returns 0 rows (fail-closed)"

# Query with WRONG context kind ('account' instead of 'workspace') -> 0 rows
WRONG_CTX_ROWS="$(psql_role core "$PW_CORE" "$MAIN_DB" -tA <<SQL
BEGIN;
DO \$\$ BEGIN
  PERFORM set_config('ddk.ctx', 'account', true);
  PERFORM set_config('ddk.workspace_id', '${WS_A}', true);
  PERFORM set_config('ddk.account_id', '${ACCT_A}', true);
END \$\$;
SELECT count(*) FROM app.agent;
COMMIT;
SQL
)"
assert_eq "$WRONG_CTX_ROWS" "0" "Wrong context kind ('account') ignores ddk.workspace_id (0 rows)"

# Lookup context with 2-version key rotation hashes (ctx.lookup, ctx.lookup_kind, ctx.lookup_hashes)
EMAIL_HASH_HEX="00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
ALT_HASH_HEX="ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"
psql_role core "$PW_CORE" "$MAIN_DB" <<SQL
BEGIN;
DO \$\$ BEGIN
  PERFORM set_config('ddk.ctx', 'account', true);
  PERFORM set_config('ddk.account_id', '${ACCT_A}', true);
END \$\$;
INSERT INTO acct.account (id, email_lookup, lookup_key_version, wrapped_dek, key_version, body)
VALUES ('${ACCT_A}', decode('${EMAIL_HASH_HEX}', 'hex'), 1, E'\\\\x01', 1, E'\\\\x02');
COMMIT;
SQL
LOOKUP_CHECK="$(psql_role core "$PW_CORE" "$MAIN_DB" -tA <<SQL
BEGIN;
DO \$\$ BEGIN
  PERFORM set_config('ddk.ctx', 'lookup', true);
  PERFORM set_config('ddk.lookup_kind', 'login_email', true);
  PERFORM set_config('ddk.lookup_hash', '${ALT_HASH_HEX},${EMAIL_HASH_HEX}', true);
END \$\$;
SELECT ctx.lookup_kind() || ',' || cardinality(ctx.lookup_hashes()) || ',' || (SELECT count(*) FROM acct.account);
COMMIT;
SQL
)"
assert_eq "$LOOKUP_CHECK" "login_email,2,1" "Lookup context (2-version hash rotation) resolves account via ctx.lookup*"

# Composite FK cross-tenant reference rejection (WS-A brain_version referencing AGENT_B from WS-B)
assert_role_fails core "$PW_CORE" "$MAIN_DB" "foreign key constraint" \
  "Composite FK rejects cross-workspace agent reference (WS-A -> AGENT_B)" \
  "BEGIN;
   SELECT set_config('ddk.ctx', 'workspace', true), set_config('ddk.workspace_id', '${WS_A}', true);
   INSERT INTO app.brain_version (workspace_id, agent_id, number, source_hash, grade, provenance, wrapped_dek, key_version, body)
   VALUES ('${WS_A}', '${AGENT_B}', 1, sha256('x'::bytea), 'D-C2', ARRAY['owner'], E'\\\\x01', 1, E'\\\\x02');
   COMMIT;"

# usage_agg context (M-01): sees workspace_usage_stat across tenants, 0 rows on app.agent
USAGE_AGG_CHECK="$(psql_role core "$PW_CORE" "$MAIN_DB" -tA <<SQL
BEGIN;
DO \$\$ BEGIN PERFORM set_config('ddk.ctx', 'usage_agg', true); END \$\$;
SELECT (SELECT count(*) FROM app.workspace_usage_stat) || ',' || (SELECT count(*) FROM app.agent);
COMMIT;
SQL
)"
assert_eq "$USAGE_AGG_CHECK" "2,0" "usage_agg context sees 2 usage rows and 0 agent rows"

# Column & schema least-privilege checks
assert_role_fails retention "$PW_RETENTION" "$MAIN_DB" "permission denied" \
  "retention cannot read encrypted app.agent.body" \
  "BEGIN;
   SELECT set_config('ddk.ctx', 'workspace', true), set_config('ddk.workspace_id', '${WS_A}', true);
   SELECT body FROM app.agent;
   COMMIT;"

assert_role_fails core "$PW_CORE" "$MAIN_DB" "permission denied" \
  "core cannot access secret.secret_entry" \
  "SELECT count(*) FROM secret.secret_entry;"

assert_role_fails core "$PW_CORE" "$MAIN_DB" "permission denied" \
  "core cannot access audit_pseudo.pseudonym_map" \
  "SELECT count(*) FROM audit_pseudo.pseudonym_map;"

# queue_picker column restriction test on ops.workspace_job
psql_role core "$PW_CORE" "$MAIN_DB" <<SQL
BEGIN;
DO \$\$ BEGIN
  PERFORM set_config('ddk.ctx', 'workspace', true);
  PERFORM set_config('ddk.workspace_id', '${WS_A}', true);
END \$\$;
INSERT INTO ops.workspace_job (workspace_id, kind, target_ref, run_at)
VALUES ('${WS_A}', 'cleanup', '{"job":"nightly"}'::jsonb, now() - interval '1 second');
COMMIT;
SQL

assert_role_fails queue_picker "$PW_QUEUE_PICKER" "$MAIN_DB" "permission denied" \
  "queue_picker cannot read ops.workspace_job.target_ref" \
  "SELECT target_ref FROM ops.workspace_job;"

PICKED_GEN="$(psql_role queue_picker "$PW_QUEUE_PICKER" "$MAIN_DB" -tA <<SQL
BEGIN;
WITH picked AS (
  SELECT workspace_id, id FROM ops.workspace_job
  WHERE finished_at IS NULL AND run_at <= now()
  ORDER BY run_at LIMIT 1 FOR UPDATE SKIP LOCKED
)
UPDATE ops.workspace_job j
SET lease_owner = 'worker-1',
    lease_expires_at = now() + interval '30 seconds',
    lease_generation = j.lease_generation + 1
FROM picked
WHERE j.workspace_id = picked.workspace_id AND j.id = picked.id
RETURNING j.lease_generation;
COMMIT;
SQL
)"
PICKED_GEN="$(echo "$PICKED_GEN" | tr -d '[:space:]')"
assert_eq "$PICKED_GEN" "1" "queue_picker claims lease via FOR UPDATE SKIP LOCKED (lease_generation=1)"

# ----------------------------------------------------------------------------
# (d) Audit Immutability, Tamper Rejection & OD-168 Constraints
# ----------------------------------------------------------------------------
echo ""
echo "--- (d) Audit Immutability & OD-168 Constraints ---"

AUDIT_ID_1="90000000-0000-4000-8000-000000000001"
AUDIT_ID_2="90000000-0000-4000-8000-000000000002"
AUDIT_ID_3="90000000-0000-4000-8000-000000000003"
AUDIT_ID_OLD="90000000-0000-4000-8000-000000000004"

# audit_writer inserts workspace event seq=1 and old event (400 days ago) seq=2
psql_role audit_writer "$PW_AUDIT_WRITER" "$MAIN_DB" <<SQL
BEGIN;
DO \$\$ BEGIN
  PERFORM set_config('ddk.ctx', 'workspace', true);
  PERFORM set_config('ddk.workspace_id', '${WS_A}', true);
END \$\$;
INSERT INTO audit.audit_event (
  id, chain_scope, workspace_id, event_kind, actor_pseudonym, occurred_at,
  prev_hash, entry_hash, chain_seq, wrapped_dek, key_version, body
) VALUES (
  '${AUDIT_ID_1}', 'workspace', '${WS_A}', 'workspace_created', sha256('actor1'::bytea), now(),
  decode(repeat('00', 32), 'hex'), sha256('entry1'::bytea), 1, E'\\\\x01', 1, E'\\\\xaa'
);
INSERT INTO audit.audit_event (
  id, chain_scope, workspace_id, event_kind, actor_pseudonym, occurred_at,
  prev_hash, entry_hash, chain_seq, wrapped_dek, key_version, body
) VALUES (
  '${AUDIT_ID_OLD}', 'workspace', '${WS_A}', 'agent_settings_changed', sha256('actor1'::bytea), now() - interval '400 days',
  sha256('entry1'::bytea), sha256('entry_old'::bytea), 2, E'\\\\x01', 1, E'\\\\xbb'
);
COMMIT;
SQL
pass "audit_writer inserted workspace audit events (chain_seq=1,2)"

# Duplicate workspace chain_seq rejected
assert_role_fails audit_writer "$PW_AUDIT_WRITER" "$MAIN_DB" "audit_event_uk1" \
  "Duplicate workspace (chain_scope, workspace_id, chain_seq) rejected" \
  "BEGIN;
   SELECT set_config('ddk.ctx', 'workspace', true), set_config('ddk.workspace_id', '${WS_A}', true);
   INSERT INTO audit.audit_event (
     id, chain_scope, workspace_id, event_kind, occurred_at,
     prev_hash, entry_hash, chain_seq, wrapped_dek, key_version, body
   ) VALUES (
     '${AUDIT_ID_2}', 'workspace', '${WS_A}', 'sign_in', now(),
     decode(repeat('00', 32), 'hex'), sha256('dup'::bytea), 1, E'\\\\x01', 1, E'\\\\xaa'
   );
   COMMIT;"

# Installation chain (workspace_id IS NULL) UNIQUE NULLS NOT DISTINCT test
psql_role audit_writer "$PW_AUDIT_WRITER" "$MAIN_DB" <<SQL
BEGIN;
DO \$\$ BEGIN PERFORM set_config('ddk.ctx', 'installation', true); END \$\$;
INSERT INTO audit.audit_event (
  id, chain_scope, workspace_id, event_kind, occurred_at,
  prev_hash, entry_hash, chain_seq, wrapped_dek, key_version, body
) VALUES (
  '${AUDIT_ID_3}', 'installation', NULL, 'installation_setup_completed', now(),
  decode(repeat('00', 32), 'hex'), sha256('inst1'::bytea), 1, E'\\\\x01', 1, E'\\\\xcc'
);
COMMIT;
SQL
assert_role_fails audit_writer "$PW_AUDIT_WRITER" "$MAIN_DB" "audit_event_uk1" \
  "Duplicate installation NULL workspace_id chain_seq rejected (UNIQUE NULLS NOT DISTINCT)" \
  "BEGIN;
   SELECT set_config('ddk.ctx', 'installation', true);
   INSERT INTO audit.audit_event (
     id, chain_scope, workspace_id, event_kind, occurred_at,
     prev_hash, entry_hash, chain_seq, wrapped_dek, key_version, body
   ) VALUES (
     gen_random_uuid(), 'installation', NULL, 'sign_in', now(),
     decode(repeat('00', 32), 'hex'), sha256('inst2'::bytea), 1, E'\\\\x01', 1, E'\\\\xdd'
   );
   COMMIT;"

# Invalid non-snake_case event_kind rejected (OD-168)
assert_role_fails audit_writer "$PW_AUDIT_WRITER" "$MAIN_DB" "audit_event_ck6" \
  "Invalid CamelCase event_kind rejected by snake_case CHECK" \
  "BEGIN;
   SELECT set_config('ddk.ctx', 'workspace', true), set_config('ddk.workspace_id', '${WS_A}', true);
   INSERT INTO audit.audit_event (
     id, chain_scope, workspace_id, event_kind, occurred_at,
     prev_hash, entry_hash, chain_seq, wrapped_dek, key_version, body
   ) VALUES (
     gen_random_uuid(), 'workspace', '${WS_A}', 'InvalidCamel', now(),
     sha256('entry_old'::bytea), sha256('bad'::bytea), 3, E'\\\\x01', 1, E'\\\\xee'
   );
   COMMIT;"

# audit_writer tamper rejections (UPDATE, DELETE, SELECT body)
assert_role_fails audit_writer "$PW_AUDIT_WRITER" "$MAIN_DB" "permission denied" \
  "audit_writer UPDATE on audit.audit_event rejected" \
  "UPDATE audit.audit_event SET event_kind = 'tampered';"

assert_role_fails audit_writer "$PW_AUDIT_WRITER" "$MAIN_DB" "permission denied" \
  "audit_writer DELETE on audit.audit_event rejected" \
  "DELETE FROM audit.audit_event;"

assert_role_fails audit_writer "$PW_AUDIT_WRITER" "$MAIN_DB" "permission denied" \
  "audit_writer cannot read encrypted audit.audit_event.body" \
  "SELECT body FROM audit.audit_event;"

# Even owner migrator blocked by BEFORE TRUNCATE trigger (and UPDATE/DELETE triggers if superuser)!
assert_role_fails migrator "$PW_MIGRATOR" "$MAIN_DB" "append-only" \
  "migrator TRUNCATE on audit.audit_event blocked by immutability trigger" \
  "TRUNCATE TABLE audit.audit_event;"

# Verify BEFORE UPDATE and BEFORE DELETE triggers directly even as superuser
if psql_super "$MAIN_DB" -c "UPDATE audit.audit_event SET event_kind = 'tampered' WHERE id = '${AUDIT_ID_1}';" 2>/dev/null; then
  fail "BEFORE UPDATE trigger failed to block update on audit.audit_event"
fi
pass "audit_event_no_update trigger blocks UPDATE unconditionally"

if psql_super "$MAIN_DB" -c "DELETE FROM audit.audit_event WHERE id = '${AUDIT_ID_1}';" 2>/dev/null; then
  fail "BEFORE DELETE retention-only trigger failed to block non-retention delete"
fi
pass "audit_event_retention_only_delete trigger blocks non-retention DELETE unconditionally"

# audit_pseudo.pseudonym_map UNIQUE NULLS NOT DISTINCT test
psql_role audit_writer "$PW_AUDIT_WRITER" "$MAIN_DB" <<SQL
BEGIN;
DO \$\$ BEGIN PERFORM set_config('ddk.ctx', 'installation', true); END \$\$;
INSERT INTO audit_pseudo.pseudonym_map (
  workspace_id, account_id, pseudonym, grade, provenance, wrapped_dek, key_version, body
) VALUES (
  NULL, '${ACCT_A}', sha256('pseudo1'::bytea), 'D-C2', ARRAY['platform'], E'\\\\x01', 1, E'\\\\x02'
);
COMMIT;
SQL
assert_role_fails audit_writer "$PW_AUDIT_WRITER" "$MAIN_DB" "pseudonym_map_uk1" \
  "audit_pseudo.pseudonym_map rejects duplicate (NULL, account_id, key_version)" \
  "BEGIN;
   SELECT set_config('ddk.ctx', 'installation', true);
   INSERT INTO audit_pseudo.pseudonym_map (
     workspace_id, account_id, pseudonym, grade, provenance, wrapped_dek, key_version, body
   ) VALUES (
     NULL, '${ACCT_A}', sha256('pseudo2'::bytea), 'D-C2', ARRAY['platform'], E'\\\\x01', 1, E'\\\\x03'
   );
   COMMIT;"

# ----------------------------------------------------------------------------
# (e) Guard DB Isolation & N-7 / OD-162 Verification
# ----------------------------------------------------------------------------
echo ""
echo "--- (e) Guard DB Isolation & N-7 / OD-162 Verification ---"

assert_role_fails engine "$PW_ENGINE" "$GUARD_DB" "permission denied for database" \
  "engine role cannot CONNECT to Guard DB" \
  "SELECT 1;"

assert_role_fails core "$PW_CORE" "$GUARD_DB" "permission denied for database" \
  "core role cannot CONNECT to Guard DB" \
  "SELECT 1;"

GUARD_V1="$(psql_role guard "$PW_GUARD" "$GUARD_DB" -tA -c "
  SELECT (SELECT edition FROM guard.safety_policy_edition WHERE edition = 1) || ',' ||
         (SELECT edition FROM guard.detection_rule_edition WHERE edition = 1);
")"
assert_eq "$GUARD_V1" "1,1" "guard_migrator seeded safety_policy_edition v1 and detection_rule_edition v1"

# guard appends edition v2 to both edition tables (OD-162 N-7)
psql_role guard "$PW_GUARD" "$GUARD_DB" -q <<SQL
INSERT INTO guard.safety_policy_edition (edition, policy_text, safety_cases, content_hash)
VALUES (2, 'DuckDuck Platform Safety Policy v2', '[]'::jsonb, sha256('policy-v2'::bytea));
INSERT INTO guard.detection_rule_edition (edition, rules, signature, content_hash)
VALUES (2, '{"bundle_version":2,"detectors":[]}'::jsonb, '{"alg":"ed25519"}'::jsonb, sha256('rules-v2'::bytea));
SQL
GUARD_V2="$(psql_role guard "$PW_GUARD" "$GUARD_DB" -tA -c "
  SELECT (SELECT count(*) FROM guard.safety_policy_edition) || ',' ||
         (SELECT count(*) FROM guard.detection_rule_edition);
")"
assert_eq "$GUARD_V2" "2,2" "guard inserted safety_policy_edition v2 and detection_rule_edition v2"

assert_role_fails guard "$PW_GUARD" "$GUARD_DB" "permission denied" \
  "guard UPDATE on guard.safety_policy_edition rejected" \
  "UPDATE guard.safety_policy_edition SET policy_text = 'tampered' WHERE edition = 1;"

assert_role_fails guard "$PW_GUARD" "$GUARD_DB" "permission denied" \
  "guard DELETE on guard.safety_policy_edition rejected" \
  "DELETE FROM guard.safety_policy_edition WHERE edition = 1;"

assert_role_fails guard "$PW_GUARD" "$GUARD_DB" "permission denied" \
  "guard UPDATE on guard.detection_rule_edition rejected" \
  "UPDATE guard.detection_rule_edition SET rules = '{}'::jsonb WHERE edition = 1;"

assert_role_fails guard "$PW_GUARD" "$GUARD_DB" "permission denied" \
  "guard DELETE on guard.detection_rule_edition rejected" \
  "DELETE FROM guard.detection_rule_edition WHERE edition = 1;"

# Guard DB cross-workspace isolation
psql_role guard "$PW_GUARD" "$GUARD_DB" <<SQL
BEGIN;
DO \$\$ BEGIN
  PERFORM set_config('ddk.ctx', 'workspace', true);
  PERFORM set_config('ddk.workspace_id', '${WS_A}', true);
END \$\$;
INSERT INTO guard.pseudonym_mapping (workspace_id, run_id, grade, provenance, wrapped_dek, key_version, body)
VALUES ('${WS_A}', gen_random_uuid(), 'D-C3', ARRAY['owner'], E'\\\\x01', 1, E'\\\\xaa');
COMMIT;
BEGIN;
DO \$\$ BEGIN
  PERFORM set_config('ddk.ctx', 'workspace', true);
  PERFORM set_config('ddk.workspace_id', '${WS_B}', true);
END \$\$;
INSERT INTO guard.pseudonym_mapping (workspace_id, run_id, grade, provenance, wrapped_dek, key_version, body)
VALUES ('${WS_B}', gen_random_uuid(), 'D-C3', ARRAY['owner'], E'\\\\x01', 1, E'\\\\xbb');
COMMIT;
SQL
GUARD_ISO="$(psql_role guard "$PW_GUARD" "$GUARD_DB" -tA <<SQL
BEGIN;
DO \$\$ BEGIN
  PERFORM set_config('ddk.ctx', 'workspace', true);
  PERFORM set_config('ddk.workspace_id', '${WS_A}', true);
END \$\$;
SELECT count(*) FILTER (WHERE workspace_id = '${WS_A}') || ',' ||
       count(*) FILTER (WHERE workspace_id = '${WS_B}')
FROM guard.pseudonym_mapping;
COMMIT;
SQL
)"
assert_eq "$GUARD_ISO" "1,0" "Guard DB cross-workspace isolation on guard.pseudonym_mapping"

GUARD_NO_CTX="$(psql_role guard "$PW_GUARD" "$GUARD_DB" -tA -c "SELECT count(*) FROM guard.pseudonym_mapping;")"
assert_eq "$GUARD_NO_CTX" "0" "Guard DB no-context query returns 0 rows (fail-closed)"

# ----------------------------------------------------------------------------
# (f) ops.append_realtime_event (E-112 + OD-168 pg_advisory_xact_lock)
# ----------------------------------------------------------------------------
echo ""
echo "--- (f) ops.append_realtime_event Monotonic Seq Serialization (OD-168) ---"

SEQ1="$(psql_role core "$PW_CORE" "$MAIN_DB" -tA <<SQL
BEGIN;
DO \$\$ BEGIN
  PERFORM set_config('ddk.ctx', 'workspace', true);
  PERFORM set_config('ddk.workspace_id', '${WS_A}', true);
END \$\$;
SELECT ops.append_realtime_event(
  '${WS_A}', '${ACCT_A}', 'notification', '{"entity_kind":"notification"}'::jsonb,
  'D-C2', ARRAY['platform'], false, now() + interval '24 hours', E'\\\\x01', 1, E'\\\\x11'
);
COMMIT;
SQL
)"

SEQ2="$(psql_role engine "$PW_ENGINE" "$MAIN_DB" -tA <<SQL
BEGIN;
DO \$\$ BEGIN
  PERFORM set_config('ddk.ctx', 'workspace', true);
  PERFORM set_config('ddk.workspace_id', '${WS_A}', true);
END \$\$;
SELECT ops.append_realtime_event(
  '${WS_A}', '${ACCT_A}', 'answer_chunk', '{"entity_kind":"message"}'::jsonb,
  'D-C2', ARRAY['model'], false, now() + interval '24 hours', E'\\\\x01', 1, E'\\\\x22'
);
COMMIT;
SQL
)"

SEQ3="$(psql_role engine "$PW_ENGINE" "$MAIN_DB" -tA <<SQL
BEGIN;
DO \$\$ BEGIN
  PERFORM set_config('ddk.ctx', 'workspace', true);
  PERFORM set_config('ddk.workspace_id', '${WS_A}', true);
END \$\$;
SELECT ops.append_realtime_event(
  '${WS_A}', '${ACCT_A}', 'approval_card_update', '{"entity_kind":"approval_request"}'::jsonb,
  'D-C3', ARRAY['platform'], false, now() + interval '24 hours', E'\\\\x01', 1, E'\\\\x33'
);
COMMIT;
SQL
)"

if ! (( SEQ1 < SEQ2 && SEQ2 < SEQ3 )); then
  fail "ops.append_realtime_event non-monotonic seq: ${SEQ1}, ${SEQ2}, ${SEQ3}"
fi
pass "ops.append_realtime_event returned strictly monotonic seq (${SEQ1} < ${SEQ2} < ${SEQ3}) for core & engine"

assert_role_fails engine "$PW_ENGINE" "$MAIN_DB" "permission denied" \
  "engine cannot read ops.realtime_event.body" \
  "BEGIN;
   SELECT set_config('ddk.ctx', 'workspace', true), set_config('ddk.workspace_id', '${WS_A}', true);
   SELECT body FROM ops.realtime_event;
   COMMIT;"

assert_role_fails engine "$PW_ENGINE" "$MAIN_DB" "row-level security policy" \
  "ops.append_realtime_event rejects mismatched workspace_id (SECURITY INVOKER)" \
  "BEGIN;
   SELECT set_config('ddk.ctx', 'workspace', true), set_config('ddk.workspace_id', '${WS_A}', true);
   SELECT ops.append_realtime_event(
     '${WS_B}', '${ACCT_A}', 'answer_chunk', '{}'::jsonb,
     'D-C2', ARRAY['model'], false, now() + interval '24 hours', E'\\\\x01', 1, E'\\\\x44'
   );
   COMMIT;"

MEMBERS_EVENTS="$(psql_role core "$PW_CORE" "$MAIN_DB" -tA <<SQL
BEGIN;
DO \$\$ BEGIN
  PERFORM set_config('ddk.ctx', 'members', true);
  PERFORM set_config('ddk.account_id', '${ACCT_A}', true);
  PERFORM set_config('ddk.member_workspaces', '${WS_A}', true);
END \$\$;
SELECT count(*) FROM ops.realtime_event WHERE recipient_account_id = '${ACCT_A}' AND seq > 0;
COMMIT;
SQL
)"
assert_eq "$MEMBERS_EVENTS" "3" "core reads all 3 realtime events under members context"

# ----------------------------------------------------------------------------
# (g) retention VACUUM via PG 17 MAINTAIN Without Superuser + Audit Cutoff
# ----------------------------------------------------------------------------
echo ""
echo "--- (g) PG 17 MAINTAIN VACUUM as Non-Superuser retention ---"

psql_role core "$PW_CORE" "$MAIN_DB" <<SQL
BEGIN;
DO \$\$ BEGIN
  PERFORM set_config('ddk.ctx', 'workspace', true);
  PERFORM set_config('ddk.workspace_id', '${WS_A}', true);
END \$\$;
INSERT INTO app.c3_side_value (workspace_id, owner_kind, owner_id, delete_after, wrapped_dek, key_version, body)
VALUES ('${WS_A}', 'conversation_message', gen_random_uuid(), now() - interval '1 day', E'\\\\x01', 1, E'\\\\x99');
COMMIT;
SQL

RET_DEL_C3="$(psql_role retention "$PW_RETENTION" "$MAIN_DB" -tA <<SQL
BEGIN;
DO \$\$ BEGIN
  PERFORM set_config('ddk.ctx', 'workspace', true);
  PERFORM set_config('ddk.workspace_id', '${WS_A}', true);
END \$\$;
WITH del AS (
  DELETE FROM app.c3_side_value WHERE delete_after < now() RETURNING id
)
SELECT count(*) FROM del;
COMMIT;
SQL
)"
assert_eq "$RET_DEL_C3" "1" "retention deleted 1 expired app.c3_side_value row without reading body"

psql_role retention "$PW_RETENTION" "$MAIN_DB" -c "VACUUM app.c3_side_value;"
pass "retention executed VACUUM app.c3_side_value via PG 17 MAINTAIN privilege (non-superuser, non-owner)"

# Audit retention delete guard: recent (<365d) stays untouched, old (400d) deleted under valid cutoff
RET_AUDIT_DEL="$(psql_role retention "$PW_RETENTION" "$MAIN_DB" -tA <<SQL
BEGIN;
DO \$\$ BEGIN
  PERFORM set_config('ddk.ctx', 'workspace', true);
  PERFORM set_config('ddk.workspace_id', '${WS_A}', true);
  PERFORM set_config('ddk.retention_cutoff', (now() - interval '366 days')::text, true);
END \$\$;
WITH del AS (
  DELETE FROM audit.audit_event RETURNING id
)
SELECT count(*) FROM del;
COMMIT;
SQL
)"
assert_eq "$RET_AUDIT_DEL" "1" "retention deleted only the 400-day-old audit event (recent event preserved)"

psql_role retention "$PW_RETENTION" "$MAIN_DB" -c "VACUUM audit.audit_event;"
pass "retention executed VACUUM audit.audit_event via PG 17 MAINTAIN privilege"

# ----------------------------------------------------------------------------
# (h) EXPLAIN (COSTS OFF) Index Scan Verification with ctx.workspace_id()
# ----------------------------------------------------------------------------
echo ""
echo "--- (h) EXPLAIN (COSTS OFF) Index Usage With ctx.workspace_id() ---"

SLOT_ID="$(psql_role core "$PW_CORE" "$MAIN_DB" -tA -c "SELECT id FROM platform.kind_slot_table WHERE edition = 1;")"
REV_A="c0000000-0000-4000-8000-000000000001"
REV_B="c0000000-0000-4000-8000-000000000002"
AGENT_A2="aaaa1111-1111-4111-8111-111111111112"

# Seed assembly, brain_version, agent_revision for WS-A and WS-B
psql_role core "$PW_CORE" "$MAIN_DB" <<SQL
BEGIN;
DO \$\$ BEGIN
  PERFORM set_config('ddk.ctx', 'workspace', true);
  PERFORM set_config('ddk.workspace_id', '${WS_A}', true);
END \$\$;
INSERT INTO app.agent (id, workspace_id, grade, provenance, wrapped_dek, key_version, body)
VALUES ('${AGENT_A2}', '${WS_A}', 'D-C1', ARRAY['owner'], E'\\\\x01', 1, E'\\\\x02');
INSERT INTO app.assembly (id, workspace_id, agent_id, slot_table_edition_id, content_hash, grade, provenance, wrapped_dek, key_version, body)
VALUES ('d0000000-0000-4000-8000-000000000001', '${WS_A}', '${AGENT_A}', '${SLOT_ID}', sha256('asmA'::bytea), 'D-C1', ARRAY['owner'], E'\\\\x01', 1, E'\\\\x02');
INSERT INTO app.brain_version (id, workspace_id, agent_id, number, source_hash, grade, provenance, wrapped_dek, key_version, body)
VALUES ('e0000000-0000-4000-8000-000000000001', '${WS_A}', '${AGENT_A}', 1, sha256('brnA'::bytea), 'D-C2', ARRAY['owner'], E'\\\\x01', 1, E'\\\\x02');
INSERT INTO app.agent_revision (id, workspace_id, agent_id, number, assembly_id, brain_version_id, slot_table_edition_id, grade, provenance, wrapped_dek, key_version, body)
VALUES ('${REV_A}', '${WS_A}', '${AGENT_A}', 1, 'd0000000-0000-4000-8000-000000000001', 'e0000000-0000-4000-8000-000000000001', '${SLOT_ID}', 'D-C1', ARRAY['owner'], E'\\\\x01', 1, E'\\\\x02');
COMMIT;

BEGIN;
DO \$\$ BEGIN
  PERFORM set_config('ddk.ctx', 'workspace', true);
  PERFORM set_config('ddk.workspace_id', '${WS_B}', true);
END \$\$;
INSERT INTO app.assembly (id, workspace_id, agent_id, slot_table_edition_id, content_hash, grade, provenance, wrapped_dek, key_version, body)
VALUES ('d0000000-0000-4000-8000-000000000002', '${WS_B}', '${AGENT_B}', '${SLOT_ID}', sha256('asmB'::bytea), 'D-C1', ARRAY['owner'], E'\\\\x01', 1, E'\\\\x02');
INSERT INTO app.brain_version (id, workspace_id, agent_id, number, source_hash, grade, provenance, wrapped_dek, key_version, body)
VALUES ('e0000000-0000-4000-8000-000000000002', '${WS_B}', '${AGENT_B}', 1, sha256('brnB'::bytea), 'D-C2', ARRAY['owner'], E'\\\\x01', 1, E'\\\\x02');
INSERT INTO app.agent_revision (id, workspace_id, agent_id, number, assembly_id, brain_version_id, slot_table_edition_id, grade, provenance, wrapped_dek, key_version, body)
VALUES ('${REV_B}', '${WS_B}', '${AGENT_B}', 1, 'd0000000-0000-4000-8000-000000000002', 'e0000000-0000-4000-8000-000000000002', '${SLOT_ID}', 'D-C1', ARRAY['owner'], E'\\\\x01', 1, E'\\\\x02');
COMMIT;
SQL

# Seed 600 runs (50 for AGENT_A, 250 for AGENT_A2 in WS-A, 300 for AGENT_B in WS-B)
psql_role engine "$PW_ENGINE" "$MAIN_DB" <<SQL
BEGIN;
DO \$\$ BEGIN
  PERFORM set_config('ddk.ctx', 'workspace', true);
  PERFORM set_config('ddk.workspace_id', '${WS_A}', true);
END \$\$;
INSERT INTO app.run (workspace_id, agent_id, revision_id, status, started_at, grade, provenance, wrapped_dek, key_version, body)
SELECT '${WS_A}', '${AGENT_A}', '${REV_A}', 'completed', now() - (g || ' minutes')::interval, 'D-C2', ARRAY['owner'], E'\\\\x01', 1, E'\\\\x02'
FROM generate_series(1, 50) AS g;
INSERT INTO app.run (workspace_id, agent_id, revision_id, status, started_at, grade, provenance, wrapped_dek, key_version, body)
SELECT '${WS_A}', '${AGENT_A2}', '${REV_A}', 'completed', now() - (g || ' minutes')::interval, 'D-C2', ARRAY['owner'], E'\\\\x01', 1, E'\\\\x02'
FROM generate_series(1, 250) AS g;
COMMIT;

BEGIN;
DO \$\$ BEGIN
  PERFORM set_config('ddk.ctx', 'workspace', true);
  PERFORM set_config('ddk.workspace_id', '${WS_B}', true);
END \$\$;
INSERT INTO app.run (workspace_id, agent_id, revision_id, status, started_at, grade, provenance, wrapped_dek, key_version, body)
SELECT '${WS_B}', '${AGENT_B}', '${REV_B}', 'completed', now() - (g || ' minutes')::interval, 'D-C2', ARRAY['owner'], E'\\\\x01', 1, E'\\\\x02'
FROM generate_series(1, 300) AS g;
COMMIT;
SQL

psql_role retention "$PW_RETENTION" "$MAIN_DB" -c "ANALYZE app.run;"

EXPLAIN_PLAN="$(psql_role engine "$PW_ENGINE" "$MAIN_DB" -tA <<SQL
BEGIN;
DO \$\$ BEGIN
  PERFORM set_config('ddk.ctx', 'workspace', true);
  PERFORM set_config('ddk.workspace_id', '${WS_A}', true);
END \$\$;
EXPLAIN (COSTS OFF)
SELECT id, status, started_at
FROM app.run
WHERE agent_id = '${AGENT_A}'
ORDER BY started_at DESC
LIMIT 10;
COMMIT;
SQL
)"

echo "--- EXPLAIN (COSTS OFF) Output ---"
echo "$EXPLAIN_PLAN"
echo "----------------------------------"

if [[ "$EXPLAIN_PLAN" != *"Index Scan"* && "$EXPLAIN_PLAN" != *"Index Only Scan"* ]]; then
  fail "EXPLAIN plan did not use Index Scan on app.run!"
fi
if [[ "$EXPLAIN_PLAN" != *"run_ix1"* ]]; then
  fail "EXPLAIN plan did not use composite tenant index run_ix1!"
fi
pass "EXPLAIN (COSTS OFF) confirmed Index Scan using composite tenant index run_ix1 with ctx.workspace_id()"

# Verify OD-168 E-46 & E-49 plaintext cascade columns work without decryption
psql_role engine "$PW_ENGINE" "$MAIN_DB" <<SQL
BEGIN;
DO \$\$ BEGIN
  PERFORM set_config('ddk.ctx', 'workspace', true);
  PERFORM set_config('ddk.workspace_id', '${WS_A}', true);
END \$\$;
INSERT INTO app.compiled_brain_cache (
  workspace_id, agent_id, brain_version_id, agent_revision_id, inputs_hash, expires_at,
  grade, provenance, wrapped_dek, key_version, body
) VALUES (
  '${WS_A}', '${AGENT_A}', 'e0000000-0000-4000-8000-000000000001', '${REV_A}',
  sha256('in1'::bytea), now() + interval '1 hour', 'D-C1', ARRAY['platform'], E'\\\\x01', 1, E'\\\\x02'
);
COMMIT;
SQL

SAMPLE_RUN_ID="$(psql_role engine "$PW_ENGINE" "$MAIN_DB" -tA <<SQL
BEGIN;
DO \$\$ BEGIN
  PERFORM set_config('ddk.ctx', 'workspace', true);
  PERFORM set_config('ddk.workspace_id', '${WS_A}', true);
END \$\$;
SELECT id FROM app.run WHERE agent_id = '${AGENT_A}' LIMIT 1;
COMMIT;
SQL
)"

psql_role core "$PW_CORE" "$MAIN_DB" <<SQL
BEGIN;
DO \$\$ BEGIN
  PERFORM set_config('ddk.ctx', 'workspace', true);
  PERFORM set_config('ddk.workspace_id', '${WS_A}', true);
END \$\$;
INSERT INTO app.brain_change_proposal (
  workspace_id, agent_id, source_run_id, grade, provenance, wrapped_dek, key_version, body
) VALUES (
  '${WS_A}', '${AGENT_A}', '${SAMPLE_RUN_ID}', 'D-C2', ARRAY['model'], E'\\\\x01', 1, E'\\\\x02'
);
COMMIT;
SQL

OD168_RET_CHECK="$(psql_role retention "$PW_RETENTION" "$MAIN_DB" -tA <<SQL
BEGIN;
DO \$\$ BEGIN
  PERFORM set_config('ddk.ctx', 'workspace', true);
  PERFORM set_config('ddk.workspace_id', '${WS_A}', true);
END \$\$;
SELECT
  (SELECT count(*) FROM app.compiled_brain_cache WHERE brain_version_id = 'e0000000-0000-4000-8000-000000000001' AND agent_revision_id = '${REV_A}')
  || ',' ||
  (SELECT count(*) FROM app.brain_change_proposal WHERE source_run_id = '${SAMPLE_RUN_ID}');
COMMIT;
SQL
)"
assert_eq "$OD168_RET_CHECK" "1,1" "OD-168 E-49 (brain_version_id, agent_revision_id) & E-46 (source_run_id) readable by retention without decryption"

echo ""
echo "========================================================================"
echo " SUMMARY: ALL SP-03 LIVE VERIFICATION ASSERTIONS PASSED (exit 0)"
echo "   Main DB:  ${MAIN_TABLES} tables | ${MAIN_POLICIES} RLS policies | 10 NOBYPASSRLS roles"
echo "   Guard DB: ${GUARD_TABLES} tables | ${GUARD_POLICIES} RLS policies | 2 NOBYPASSRLS roles"
echo "   Total:    $((MAIN_TABLES + GUARD_TABLES)) tables | $((MAIN_POLICIES + GUARD_POLICIES)) RLS policies | 12 NOBYPASSRLS roles"
echo "========================================================================"
