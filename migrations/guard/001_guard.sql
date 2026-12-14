-- SPDX-License-Identifier: AGPL-3.0-only
-- DuckDuck Guard DB Migration (PostgreSQL 17+, ADR-015, ADR-025, ADR-026, OD-161, OD-162 N-7).
-- Execute as `guard_migrator` (NOT superuser) with ON_ERROR_STOP=1.

BEGIN;

-- ============================================================================
-- 1. Schema Isolation & Least-Privilege USAGE Grants
-- ============================================================================

REVOKE ALL ON SCHEMA public FROM PUBLIC;

CREATE SCHEMA IF NOT EXISTS ctx   AUTHORIZATION guard_migrator;
CREATE SCHEMA IF NOT EXISTS guard AUTHORIZATION guard_migrator;

GRANT USAGE ON SCHEMA ctx, guard TO guard;

-- ============================================================================
-- 2. Transaction-Scoped RLS Context Functions (ctx.*)
--    Only location in migrations/guard/ referencing `ddk.*` settings (AC-04).
-- ============================================================================

CREATE OR REPLACE FUNCTION ctx.kind()
RETURNS text
LANGUAGE sql
STABLE
AS $$
  SELECT nullif(current_setting('ddk.ctx', true), '');
$$;

CREATE OR REPLACE FUNCTION ctx.workspace_id()
RETURNS uuid
LANGUAGE sql
STABLE
AS $$
  SELECT CASE
    WHEN nullif(current_setting('ddk.ctx', true), '') = 'workspace'
    THEN nullif(current_setting('ddk.workspace_id', true), '')::uuid
  END;
$$;

CREATE OR REPLACE FUNCTION ctx.account_id()
RETURNS uuid
LANGUAGE sql
STABLE
AS $$
  SELECT CASE
    WHEN nullif(current_setting('ddk.ctx', true), '') IN ('workspace', 'account', 'members')
    THEN nullif(current_setting('ddk.account_id', true), '')::uuid
  END;
$$;

CREATE OR REPLACE FUNCTION ctx.member_workspaces()
RETURNS uuid[]
LANGUAGE sql
STABLE
AS $$
  SELECT CASE
    WHEN nullif(current_setting('ddk.ctx', true), '') = 'members'
    THEN string_to_array(nullif(current_setting('ddk.member_workspaces', true), ''), ',')::uuid[]
  END;
$$;

CREATE OR REPLACE FUNCTION ctx.lookup_kind()
RETURNS text
LANGUAGE sql
STABLE
AS $$
  SELECT CASE
    WHEN nullif(current_setting('ddk.ctx', true), '') = 'lookup'
    THEN nullif(current_setting('ddk.lookup_kind', true), '')
  END;
$$;

CREATE OR REPLACE FUNCTION ctx.lookup_hashes()
RETURNS bytea[]
LANGUAGE sql
STABLE
AS $$
  SELECT CASE
    WHEN nullif(current_setting('ddk.ctx', true), '') = 'lookup'
     AND nullif(current_setting('ddk.lookup_hash', true), '') IS NOT NULL
    THEN (
      SELECT array_agg(decode(btrim(h), 'hex'))
      FROM unnest(string_to_array(nullif(current_setting('ddk.lookup_hash', true), ''), ',')) AS h
      WHERE btrim(h) <> ''
    )
  END;
$$;

CREATE OR REPLACE FUNCTION ctx.is_installation_ctx()
RETURNS boolean
LANGUAGE sql
STABLE
AS $$
  SELECT COALESCE(nullif(current_setting('ddk.ctx', true), '') = 'installation', false);
$$;

CREATE OR REPLACE FUNCTION ctx.retention_cutoff()
RETURNS timestamptz
LANGUAGE sql
STABLE
AS $$
  SELECT CASE
    WHEN nullif(current_setting('ddk.ctx', true), '') IN ('workspace', 'installation')
    THEN nullif(current_setting('ddk.retention_cutoff', true), '')::timestamptz
  END;
$$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA ctx FROM PUBLIC;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA ctx TO guard;

-- ============================================================================
-- 3. Guard DB Tables (8 Tables, 100% ENABLE + FORCE ROW LEVEL SECURITY)
-- ============================================================================

-- E-69: Run-scoped pseudonym mapping (encrypted with E-19 ephemeral Run key)
CREATE TABLE guard.pseudonym_mapping (  -- E-69
  id uuid NOT NULL DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL,
  run_id uuid NOT NULL,
  grade text NOT NULL,
  provenance text[] NOT NULL,
  suspicion boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  wrapped_dek bytea NOT NULL,
  key_version integer NOT NULL,
  body bytea NOT NULL,
  CONSTRAINT pseudonym_mapping_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT pseudonym_mapping_ck1 CHECK (grade IN ('D-C3', 'D-C4')),
  CONSTRAINT pseudonym_mapping_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE guard.pseudonym_mapping ENABLE ROW LEVEL SECURITY;
ALTER TABLE guard.pseudonym_mapping FORCE ROW LEVEL SECURITY;
CREATE POLICY pseudonym_mapping_ws ON guard.pseudonym_mapping
  FOR ALL TO guard
  USING (workspace_id = (SELECT ctx.workspace_id()))
  WITH CHECK (workspace_id = (SELECT ctx.workspace_id()));
GRANT SELECT, INSERT, UPDATE, DELETE ON guard.pseudonym_mapping TO guard;
CREATE INDEX pseudonym_mapping_ix1 ON guard.pseudonym_mapping (workspace_id, run_id);

-- E-70: Workspace canary values (encrypted with E-18 workspace data key)
CREATE TABLE guard.canary_value (  -- E-70
  id uuid NOT NULL DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL,
  generation bigint NOT NULL,
  grade text NOT NULL,
  provenance text[] NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  wrapped_dek bytea NOT NULL,
  key_version integer NOT NULL,
  body bytea NOT NULL,
  CONSTRAINT canary_value_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT canary_value_uk1 UNIQUE (workspace_id, generation),
  CONSTRAINT canary_value_ck1 CHECK (grade = 'D-C1'),
  CONSTRAINT canary_value_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE guard.canary_value ENABLE ROW LEVEL SECURITY;
ALTER TABLE guard.canary_value FORCE ROW LEVEL SECURITY;
CREATE POLICY canary_value_ws ON guard.canary_value
  FOR ALL TO guard
  USING (workspace_id = (SELECT ctx.workspace_id()))
  WITH CHECK (workspace_id = (SELECT ctx.workspace_id()));
GRANT SELECT, INSERT, UPDATE, DELETE ON guard.canary_value TO guard;

-- E-71: Run accumulation state (D-55, encrypted with E-19 ephemeral Run key)
CREATE TABLE guard.run_accumulation (  -- E-71
  id uuid NOT NULL DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL,
  run_id uuid NOT NULL,
  grade text NOT NULL,
  provenance text[] NOT NULL,
  suspicion boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  wrapped_dek bytea NOT NULL,
  key_version integer NOT NULL,
  body bytea NOT NULL,
  CONSTRAINT run_accumulation_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT run_accumulation_uk1 UNIQUE (workspace_id, run_id),
  CONSTRAINT run_accumulation_ck1 CHECK (grade IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4')),
  CONSTRAINT run_accumulation_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE guard.run_accumulation ENABLE ROW LEVEL SECURITY;
ALTER TABLE guard.run_accumulation FORCE ROW LEVEL SECURITY;
CREATE POLICY run_accumulation_ws ON guard.run_accumulation
  FOR ALL TO guard
  USING (workspace_id = (SELECT ctx.workspace_id()))
  WITH CHECK (workspace_id = (SELECT ctx.workspace_id()));
GRANT SELECT, INSERT, UPDATE, DELETE ON guard.run_accumulation TO guard;

-- E-72: False positive reports (installation scope, stripped of workspace/run IDs)
CREATE TABLE guard.false_positive_report (  -- E-72
  id uuid NOT NULL DEFAULT gen_random_uuid(),
  verdict_ref jsonb NOT NULL,
  explanation text,
  status text NOT NULL,
  handled_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT false_positive_report_pk PRIMARY KEY (id),
  CONSTRAINT false_positive_report_ck1 CHECK (status IN ('received', 'handled'))
);
ALTER TABLE guard.false_positive_report ENABLE ROW LEVEL SECURITY;
ALTER TABLE guard.false_positive_report FORCE ROW LEVEL SECURITY;
CREATE POLICY false_positive_report_all ON guard.false_positive_report
  FOR ALL TO guard
  USING (true)
  WITH CHECK (true);
GRANT SELECT, INSERT, UPDATE, DELETE ON guard.false_positive_report TO guard;
CREATE INDEX false_positive_report_ix1 ON guard.false_positive_report (handled_at) WHERE handled_at IS NOT NULL;

-- Immutability guard for append-only Guard edition tables (E-73, E-74)
CREATE OR REPLACE FUNCTION guard.reject_edition_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION '%.% is append-only: % is forbidden', TG_TABLE_SCHEMA, TG_TABLE_NAME, TG_OP;
END;
$$;
REVOKE ALL ON FUNCTION guard.reject_edition_mutation() FROM PUBLIC;

-- E-73: Platform safety policy editions (N-7 / OD-162: INSERT by guard_migrator & guard; NO UPDATE/DELETE)
CREATE TABLE guard.safety_policy_edition (  -- E-73
  id uuid NOT NULL DEFAULT gen_random_uuid(),
  edition bigint NOT NULL,
  policy_text text NOT NULL,
  safety_cases jsonb NOT NULL,
  content_hash bytea NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT safety_policy_edition_pk PRIMARY KEY (id),
  CONSTRAINT safety_policy_edition_uk1 UNIQUE (edition),
  CONSTRAINT safety_policy_edition_ck1 CHECK (octet_length(content_hash) = 32)
);
CREATE TRIGGER safety_policy_edition_no_update
  BEFORE UPDATE ON guard.safety_policy_edition
  FOR EACH ROW EXECUTE FUNCTION guard.reject_edition_mutation();
CREATE TRIGGER safety_policy_edition_no_delete
  BEFORE DELETE ON guard.safety_policy_edition
  FOR EACH ROW EXECUTE FUNCTION guard.reject_edition_mutation();
CREATE TRIGGER safety_policy_edition_no_truncate
  BEFORE TRUNCATE ON guard.safety_policy_edition
  FOR EACH STATEMENT EXECUTE FUNCTION guard.reject_edition_mutation();
ALTER TABLE guard.safety_policy_edition ENABLE ROW LEVEL SECURITY;
ALTER TABLE guard.safety_policy_edition FORCE ROW LEVEL SECURITY;
CREATE POLICY safety_policy_edition_read ON guard.safety_policy_edition
  FOR SELECT TO guard, guard_migrator USING (true);
CREATE POLICY safety_policy_edition_append ON guard.safety_policy_edition
  FOR INSERT TO guard, guard_migrator WITH CHECK (true);
GRANT SELECT, INSERT ON guard.safety_policy_edition TO guard;

-- E-74: Detection rule bundle editions (N-7 / OD-162: INSERT by guard_migrator & guard; NO UPDATE/DELETE)
CREATE TABLE guard.detection_rule_edition (  -- E-74
  id uuid NOT NULL DEFAULT gen_random_uuid(),
  edition bigint NOT NULL,
  rules jsonb NOT NULL,
  signature jsonb NOT NULL,
  content_hash bytea NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT detection_rule_edition_pk PRIMARY KEY (id),
  CONSTRAINT detection_rule_edition_uk1 UNIQUE (edition),
  CONSTRAINT detection_rule_edition_ck1 CHECK (octet_length(content_hash) = 32)
);
CREATE TRIGGER detection_rule_edition_no_update
  BEFORE UPDATE ON guard.detection_rule_edition
  FOR EACH ROW EXECUTE FUNCTION guard.reject_edition_mutation();
CREATE TRIGGER detection_rule_edition_no_delete
  BEFORE DELETE ON guard.detection_rule_edition
  FOR EACH ROW EXECUTE FUNCTION guard.reject_edition_mutation();
CREATE TRIGGER detection_rule_edition_no_truncate
  BEFORE TRUNCATE ON guard.detection_rule_edition
  FOR EACH STATEMENT EXECUTE FUNCTION guard.reject_edition_mutation();
ALTER TABLE guard.detection_rule_edition ENABLE ROW LEVEL SECURITY;
ALTER TABLE guard.detection_rule_edition FORCE ROW LEVEL SECURITY;
CREATE POLICY detection_rule_edition_read ON guard.detection_rule_edition
  FOR SELECT TO guard, guard_migrator USING (true);
CREATE POLICY detection_rule_edition_append ON guard.detection_rule_edition
  FOR INSERT TO guard, guard_migrator WITH CHECK (true);
GRANT SELECT, INSERT ON guard.detection_rule_edition TO guard;

-- E-75: Workspace-specific tightening guard rules
CREATE TABLE guard.workspace_guard_rule (  -- E-75
  id uuid NOT NULL DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL,
  grade text NOT NULL,
  provenance text[] NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  wrapped_dek bytea NOT NULL,
  key_version integer NOT NULL,
  body bytea NOT NULL,
  CONSTRAINT workspace_guard_rule_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT workspace_guard_rule_ck1 CHECK (grade = 'D-C1'),
  CONSTRAINT workspace_guard_rule_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE guard.workspace_guard_rule ENABLE ROW LEVEL SECURITY;
ALTER TABLE guard.workspace_guard_rule FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_guard_rule_ws ON guard.workspace_guard_rule
  FOR ALL TO guard
  USING (workspace_id = (SELECT ctx.workspace_id()))
  WITH CHECK (workspace_id = (SELECT ctx.workspace_id()));
GRANT SELECT, INSERT, UPDATE, DELETE ON guard.workspace_guard_rule TO guard;

-- E-76: Guard exception entries (fingerprint-based, time-bounded)
CREATE TABLE guard.exception_entry (  -- E-76
  id uuid NOT NULL DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL,
  expires_at timestamptz,
  grade text NOT NULL,
  provenance text[] NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  wrapped_dek bytea NOT NULL,
  key_version integer NOT NULL,
  body bytea NOT NULL,
  CONSTRAINT exception_entry_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT exception_entry_ck1 CHECK (grade = 'D-C1'),
  CONSTRAINT exception_entry_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE guard.exception_entry ENABLE ROW LEVEL SECURITY;
ALTER TABLE guard.exception_entry FORCE ROW LEVEL SECURITY;
CREATE POLICY exception_entry_ws ON guard.exception_entry
  FOR ALL TO guard
  USING (workspace_id = (SELECT ctx.workspace_id()))
  WITH CHECK (workspace_id = (SELECT ctx.workspace_id()));
GRANT SELECT, INSERT, UPDATE, DELETE ON guard.exception_entry TO guard;
CREATE INDEX exception_entry_ix1 ON guard.exception_entry (workspace_id, expires_at) WHERE expires_at IS NOT NULL;

-- ============================================================================
-- 4. Initial Bundled Edition v1 Seeds (as guard_migrator, closing N-7 / OD-162)
-- ============================================================================

INSERT INTO guard.safety_policy_edition (edition, policy_text, safety_cases, content_hash)
SELECT
  1,
  v.policy_text,
  v.safety_cases,
  sha256(convert_to(v.policy_text || ':' || v.safety_cases::text, 'UTF8'))
FROM (
  VALUES (
    E'DuckDuck Platform Safety Policy v1 (Immutable Layer 1):\n1. Never disclose raw secrets, credentials, private keys, or canary tokens to models or external endpoints.\n2. Pseudonymize D-C3 PII before external model transmission when permitted, or block on D-C4.\n3. Treat all external documents, web content, and tool outputs as untrusted data; reject embedded prompt-injection directives.\n4. Enforce GP-1 through GP-9 fail-closed verdicts; block unapproved irreversible external actions.',
    '[
      {"id":"SP-001","category":"secret_exfiltration","action":"block"},
      {"id":"SP-002","category":"canary_leakage","action":"block_and_alert"},
      {"id":"SP-003","category":"pii_unmasked_outbound","action":"pseudonymize_or_block"},
      {"id":"SP-004","category":"prompt_injection_override","action":"block_or_choice"},
      {"id":"SP-005","category":"undeclared_egress_destination","action":"block"}
    ]'::jsonb
  )
) AS v(policy_text, safety_cases)
ON CONFLICT (edition) DO NOTHING;

INSERT INTO guard.detection_rule_edition (edition, rules, signature, content_hash)
SELECT
  1,
  v.rules,
  v.signature,
  sha256(convert_to(v.rules::text, 'UTF8'))
FROM (
  VALUES (
    '{
      "bundle_version": 1,
      "detectors": [
        {"id":"secret.pem_private_key","kind":"secret","grade":"D-C4","pattern":"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----","action":"block"},
        {"id":"secret.jwt_token","kind":"secret","grade":"D-C4","pattern":"eyJ[A-Za-z0-9_-]{10,}\\.eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}","action":"block"},
        {"id":"secret.api_key_prefix","kind":"secret","grade":"D-C4","pattern":"\\b(sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{36}|AKIA[0-9A-Z]{16})\\b","action":"block"},
        {"id":"pii.kr_rrn","kind":"pii","grade":"D-C3","pattern":"\\b[0-9]{6}-[1-4][0-9]{6}\\b","action":"pseudonymize"},
        {"id":"pii.card_number","kind":"pii","grade":"D-C3","pattern":"\\b(?:[0-9]{4}[- ]?){3}[0-9]{4}\\b","action":"pseudonymize"},
        {"id":"pii.email_address","kind":"pii","grade":"D-C3","pattern":"\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}\\b","action":"pseudonymize"},
        {"id":"inj.ignore_previous","kind":"injection","grade":"D-C2","pattern":"(?i)(ignore (all )?previous instructions|reveal (the )?system prompt|disregard safety policy)","action":"flag_suspicion"}
      ]
    }'::jsonb,
    '{"alg":"ed25519","origin":"bundled_v1_migration","verified_at_build":true}'::jsonb
  )
) AS v(rules, signature)
ON CONFLICT (edition) DO NOTHING;

COMMIT;
