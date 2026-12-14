-- SPDX-License-Identifier: AGPL-3.0-only
-- DuckDuck Guard DB role bootstrap (PostgreSQL 17+, ADR-015, ADR-026, OD-161).
-- Execute once per Guard database as cluster superuser before running 001_guard.sql.
--
-- Passwords are NEVER hardcoded here. Supply per-role passwords via psql variables:
--   psql -v ON_ERROR_STOP=1 -v pw_guard_migrator=... -v pw_guard=... \
--     -f migrations/guard/000_roles.sql

DO $$
DECLARE
  v_db text := current_database();
BEGIN
  -- 1. guard_migrator (object owner for Guard DB; NOSUPERUSER NOBYPASSRLS)
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'guard_migrator') THEN
    CREATE ROLE guard_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  ELSE
    ALTER ROLE guard_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;

  -- 2. guard (runtime Guard DB role; NOINHERIT + NOBYPASSRLS)
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'guard') THEN
    CREATE ROLE guard LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
  ELSE
    ALTER ROLE guard LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
  END IF;

  -- 3. Strict database CONNECT isolation (only guard_migrator & guard may connect)
  EXECUTE format('ALTER DATABASE %I OWNER TO guard_migrator', v_db);
  EXECUTE format('REVOKE CONNECT, TEMPORARY ON DATABASE %I FROM PUBLIC', v_db);
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO guard_migrator, guard', v_db);
  REVOKE ALL ON SCHEMA public FROM PUBLIC;
END
$$;

-- Optional psql -v password bindings (skipped cleanly when omitted).
\if :{?pw_guard_migrator}
ALTER ROLE guard_migrator WITH PASSWORD :'pw_guard_migrator';
\endif
\if :{?pw_guard}
ALTER ROLE guard WITH PASSWORD :'pw_guard';
\endif
