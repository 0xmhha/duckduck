-- SPDX-License-Identifier: AGPL-3.0-only
-- DuckDuck Main DB role bootstrap (PostgreSQL 17+, ADR-026, ADR-028).
-- Execute once per cluster/database as cluster superuser before running 001_m0_core.sql.
--
-- Passwords are NEVER hardcoded here. Supply per-role passwords via psql variables:
--   psql -v ON_ERROR_STOP=1 \
--     -v pw_migrator=... -v pw_core=... -v pw_engine=... -v pw_egress=... \
--     -v pw_sandboxd=... -v pw_keys=... -v pw_queue_picker=... \
--     -v pw_audit_writer=... -v pw_pseudonym_reader=... -v pw_retention=... \
--     -f migrations/main/000_roles.sql

DO $$
DECLARE
  r_name text;
  v_db   text := current_database();
BEGIN
  -- 1. migrator (object owner for Main DB; NOSUPERUSER NOBYPASSRLS)
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'migrator') THEN
    CREATE ROLE migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  ELSE
    ALTER ROLE migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;

  -- 2. Nine runtime & narrow least-privilege roles (all NOINHERIT + NOBYPASSRLS)
  FOREACH r_name IN ARRAY ARRAY[
    'core',
    'engine',
    'egress',
    'sandboxd',
    'keys',
    'queue_picker',
    'audit_writer',
    'pseudonym_reader',
    'retention'
  ]
  LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r_name) THEN
      EXECUTE format(
        'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT',
        r_name
      );
    ELSE
      EXECUTE format(
        'ALTER ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT',
        r_name
      );
    END IF;
  END LOOP;

  -- 3. Database ownership & CONNECT isolation (ADR-026 / physical-schema.md 4.2)
  EXECUTE format('ALTER DATABASE %I OWNER TO migrator', v_db);
  EXECUTE format('REVOKE CONNECT, TEMPORARY ON DATABASE %I FROM PUBLIC', v_db);
  EXECUTE format(
    'GRANT CONNECT ON DATABASE %I TO migrator, core, engine, egress, sandboxd, keys, queue_picker, audit_writer, pseudonym_reader, retention',
    v_db
  );
  REVOKE ALL ON SCHEMA public FROM PUBLIC;
END
$$;

-- Optional psql -v password bindings (skipped cleanly when omitted).
\if :{?pw_migrator}
ALTER ROLE migrator WITH PASSWORD :'pw_migrator';
\endif
\if :{?pw_core}
ALTER ROLE core WITH PASSWORD :'pw_core';
\endif
\if :{?pw_engine}
ALTER ROLE engine WITH PASSWORD :'pw_engine';
\endif
\if :{?pw_egress}
ALTER ROLE egress WITH PASSWORD :'pw_egress';
\endif
\if :{?pw_sandboxd}
ALTER ROLE sandboxd WITH PASSWORD :'pw_sandboxd';
\endif
\if :{?pw_keys}
ALTER ROLE keys WITH PASSWORD :'pw_keys';
\endif
\if :{?pw_queue_picker}
ALTER ROLE queue_picker WITH PASSWORD :'pw_queue_picker';
\endif
\if :{?pw_audit_writer}
ALTER ROLE audit_writer WITH PASSWORD :'pw_audit_writer';
\endif
\if :{?pw_pseudonym_reader}
ALTER ROLE pseudonym_reader WITH PASSWORD :'pw_pseudonym_reader';
\endif
\if :{?pw_retention}
ALTER ROLE retention WITH PASSWORD :'pw_retention';
\endif
