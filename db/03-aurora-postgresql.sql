--------------------------------------------------------------------------------
-- DB Account Admin Portal — Aurora PostgreSQL 16
--
-- Run as the Aurora master user against EACH environment:
-- apg-dev-01, apg-test-01, apg-prod-01
--   psql -h <endpoint> -U postgres -d appdb -v ON_ERROR_STOP=1 \
--        -f 03-aurora-postgresql.sql
--
-- TWO THINGS THAT MAKE POSTGRESQL DIFFERENT:
--
-- 1. There is NO account-lock primitive. "Locked" is a convention we define as
--    NOLOGIN. It prevents new connections but does NOT terminate existing
--    sessions, so lock_account also terminates them — see section 5.
--
-- 2. There is NO force-change-at-next-login. A temporary password stays valid
--    until the user changes it, and nothing prompts them to. reset_password
--    therefore sets VALID UNTIL to time-bound it instead. This is a real gap in
--    the policy, not something the portal can paper over.
--------------------------------------------------------------------------------

\set ON_ERROR_STOP on
\timing off

-- =============================================================== 1. roles
-- Business roles the catalogue maps to. NOLOGIN: these are privilege containers,
-- not accounts.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'hr_readonly') THEN
    CREATE ROLE hr_readonly NOLOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'fin_readonly') THEN
    CREATE ROLE fin_readonly NOLOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'analytics_ro') THEN
    CREATE ROLE analytics_ro NOLOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_support_ro') THEN
    CREATE ROLE app_support_ro NOLOGIN;
  END IF;
END $$;

-- Read-only privileges. Change 'public' to your application schema.
DO $$
DECLARE
  v_schema text := 'public';
  v_role   text;
BEGIN
  FOREACH v_role IN ARRAY ARRAY['hr_readonly','fin_readonly','analytics_ro','app_support_ro']
  LOOP
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I', v_schema, v_role);
    EXECUTE format('GRANT SELECT ON ALL TABLES IN SCHEMA %I TO %I', v_schema, v_role);
    EXECUTE format('GRANT SELECT ON ALL SEQUENCES IN SCHEMA %I TO %I', v_schema, v_role);
    -- Future tables too, otherwise the grant silently rots.
    EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA %I GRANT SELECT ON TABLES TO %I',
                   v_schema, v_role);
  END LOOP;
END $$;

-- =============================================================== 2. owner
-- Owns the functions and holds the privilege. CREATEROLE is what allows
-- ALTER ROLE on other accounts.
--
-- VERIFY IN PHASE 0: PostgreSQL 16 narrowed CREATEROLE — a CREATEROLE role can
-- now only alter roles it created or has ADMIN OPTION on. Section 2b handles
-- that by granting membership WITH ADMIN OPTION for the demo accounts.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dba_portal') THEN
    CREATE ROLE dba_portal NOLOGIN CREATEROLE;
  END IF;
END $$;

-- =============================================================== 3. catalogue
CREATE SCHEMA IF NOT EXISTS dba AUTHORIZATION dba_portal;

CREATE TABLE IF NOT EXISTS dba.role_catalogue (
  catalogue_name text PRIMARY KEY,
  db_role        text NOT NULL,
  is_read_only   boolean NOT NULL DEFAULT true CHECK (is_read_only),
  ttl_hours      integer,
  owner_team     text NOT NULL,
  description    text
);

ALTER TABLE dba.role_catalogue OWNER TO dba_portal;

INSERT INTO dba.role_catalogue
  (catalogue_name, db_role, ttl_hours, owner_team, description)
VALUES
  ('HR_Reporting_ReadOnly', 'hr_readonly',    720, 'DBA team',
   'Read-only access to HR reporting schemas and views.'),
  ('Finance_ReadOnly',      'fin_readonly',   720, 'DBA team',
   'Read-only access to the finance ledger schemas.'),
  ('Analytics_ReadOnly',    'analytics_ro',   168, 'DBA team',
   'Read-only access to the analytics warehouse and marts.'),
  ('App_Support_ReadOnly',  'app_support_ro',  24, 'DBA team',
   'Read-only access used by application support during incidents.')
ON CONFLICT (catalogue_name) DO UPDATE
  SET db_role = EXCLUDED.db_role,
      ttl_hours = EXCLUDED.ttl_hours,
      owner_team = EXCLUDED.owner_team,
      description = EXCLUDED.description;

-- =============================================================== 4. accounts
-- spatel is on all five platforms in all three environments.
-- jmorris and lchen are the PostgreSQL-side demo users.
DO $$
DECLARE v_user text;
BEGIN
  FOREACH v_user IN ARRAY ARRAY['spatel','jmorris','lchen'] LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_user) THEN
      EXECUTE format('CREATE ROLE %I LOGIN PASSWORD %L', v_user, 'DevOnly!2345');
    END IF;
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), v_user);
    -- PG16: give the function owner admin rights over these accounts so it can
    -- alter them without being a superuser.
    EXECUTE format('GRANT %I TO dba_portal WITH ADMIN OPTION', v_user);
  END LOOP;
END $$;

-- =============================================================== 5. boundary
-- Deny-list, enforced inside the database where the application cannot reach it.
CREATE OR REPLACE FUNCTION dba.is_protected(p_account text)
RETURNS boolean
LANGUAGE sql
IMMUTABLE
AS $$
  SELECT lower(btrim(p_account)) IN (
           'postgres','rdsadmin','rdsrepladmin','rds_superuser','rds_replication',
           'rds_iam','rds_password','awsuser','dba_portal','dba_portal_svc',
           'public'
         )
      OR lower(p_account) LIKE 'rds%'
      OR lower(p_account) LIKE 'pg\_%'
      OR lower(p_account) LIKE 'svc\_%';   -- application service accounts
$$;

-- Superuser or rds_superuser members are out of scope regardless of name.
CREATE OR REPLACE FUNCTION dba.is_privileged(p_account text)
RETURNS boolean
LANGUAGE sql
STABLE
AS $$
  SELECT COALESCE(
    (SELECT r.rolsuper OR EXISTS (
        SELECT 1 FROM pg_auth_members m
        JOIN pg_roles g ON g.oid = m.roleid
        WHERE m.member = r.oid
          AND g.rolname IN ('rds_superuser','rds_replication')
     )
     FROM pg_roles r WHERE r.rolname = p_account), false);
$$;

CREATE OR REPLACE FUNCTION dba.validate_account(p_account text)
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
  -- Strict format check closes the injection path before any format() call.
  IF p_account IS NULL OR p_account !~ '^[a-z][a-z0-9_]{2,62}$' THEN
    RAISE EXCEPTION 'invalid account name format: %', p_account
      USING ERRCODE = '22023';
  END IF;
  IF dba.is_protected(p_account) THEN
    RAISE EXCEPTION 'account % is protected and cannot be managed by the portal',
      p_account USING ERRCODE = '42501';
  END IF;
  IF dba.is_privileged(p_account) THEN
    RAISE EXCEPTION 'account % holds a privileged role and is out of scope',
      p_account USING ERRCODE = '42501';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = p_account) THEN
    RAISE EXCEPTION 'account % does not exist', p_account USING ERRCODE = '42704';
  END IF;
END $$;

CREATE OR REPLACE FUNCTION dba.get_status(p_account text)
RETURNS json
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, dba
AS $$
DECLARE r record;
BEGIN
  SELECT rolname, rolcanlogin, rolvaliduntil INTO r
    FROM pg_roles WHERE rolname = p_account;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'account % does not exist', p_account USING ERRCODE = '42704';
  END IF;
  RETURN json_build_object(
    'account', r.rolname,
    'status',  CASE WHEN r.rolcanlogin THEN 'unlocked' ELSE 'locked' END,
    'valid_until', r.rolvaliduntil,
    'active_sessions',
      (SELECT count(*) FROM pg_stat_activity WHERE usename = p_account)
  );
END $$;

CREATE OR REPLACE FUNCTION dba.lock_account(p_account text)
RETURNS json
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, dba
AS $$
DECLARE
  v_before text;
  v_killed integer := 0;
BEGIN
  PERFORM dba.validate_account(p_account);

  SELECT CASE WHEN rolcanlogin THEN 'unlocked' ELSE 'locked' END
    INTO v_before FROM pg_roles WHERE rolname = p_account;

  EXECUTE format('ALTER ROLE %I NOLOGIN', p_account);

  -- NOLOGIN blocks NEW connections only. Without this, a locked user keeps
  -- working in an open session, which is not what "locked" means to a helpdesk
  -- member or to an auditor.
  SELECT count(*) INTO v_killed
    FROM pg_terminate_backend(pid)
    WHERE pid IN (SELECT pid FROM pg_stat_activity
                   WHERE usename = p_account AND pid <> pg_backend_pid());

  RETURN json_build_object(
    'account', p_account,
    'before',  v_before,
    'after',   (SELECT CASE WHEN rolcanlogin THEN 'unlocked' ELSE 'locked' END
                  FROM pg_roles WHERE rolname = p_account),
    'sessions_terminated', v_killed
  );
END $$;

CREATE OR REPLACE FUNCTION dba.unlock_account(p_account text)
RETURNS json
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, dba
AS $$
DECLARE v_before text;
BEGIN
  PERFORM dba.validate_account(p_account);

  SELECT CASE WHEN rolcanlogin THEN 'unlocked' ELSE 'locked' END
    INTO v_before FROM pg_roles WHERE rolname = p_account;

  EXECUTE format('ALTER ROLE %I LOGIN', p_account);

  RETURN json_build_object(
    'account', p_account,
    'before',  v_before,
    'after',   (SELECT CASE WHEN rolcanlogin THEN 'unlocked' ELSE 'locked' END
                  FROM pg_roles WHERE rolname = p_account)
  );
END $$;

CREATE OR REPLACE FUNCTION dba.resolve_role(p_catalogue_name text)
RETURNS text
LANGUAGE plpgsql
STABLE
AS $$
DECLARE v_role text;
BEGIN
  SELECT db_role INTO v_role FROM dba.role_catalogue
   WHERE catalogue_name = p_catalogue_name AND is_read_only;
  IF v_role IS NULL THEN
    RAISE EXCEPTION 'role % is not in the catalogue for this database',
      p_catalogue_name USING ERRCODE = '42704';
  END IF;
  RETURN v_role;
END $$;

CREATE OR REPLACE FUNCTION dba.grant_role(p_account text, p_catalogue_name text)
RETURNS json
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, dba
AS $$
DECLARE v_role text;
BEGIN
  PERFORM dba.validate_account(p_account);
  v_role := dba.resolve_role(p_catalogue_name);
  -- No WITH ADMIN OPTION: the grantee must not be able to pass the role on.
  EXECUTE format('GRANT %I TO %I', v_role, p_account);
  RETURN json_build_object('account', p_account, 'granted', v_role);
END $$;

CREATE OR REPLACE FUNCTION dba.revoke_role(p_account text, p_catalogue_name text)
RETURNS json
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, dba
AS $$
DECLARE v_role text;
BEGIN
  PERFORM dba.validate_account(p_account);
  v_role := dba.resolve_role(p_catalogue_name);
  EXECUTE format('REVOKE %I FROM %I', v_role, p_account);
  RETURN json_build_object('account', p_account, 'revoked', v_role);
END $$;

-- Policy: at least 8 characters, from at least 3 of the 4 character classes.
CREATE OR REPLACE FUNCTION dba.password_class_count(p_password text)
RETURNS integer
LANGUAGE sql
IMMUTABLE
AS $$
  SELECT (CASE WHEN p_password ~ '[A-Z]'        THEN 1 ELSE 0 END)
       + (CASE WHEN p_password ~ '[a-z]'        THEN 1 ELSE 0 END)
       + (CASE WHEN p_password ~ '[0-9]'        THEN 1 ELSE 0 END)
       + (CASE WHEN p_password ~ '[^A-Za-z0-9]' THEN 1 ELSE 0 END);
$$;

CREATE OR REPLACE FUNCTION dba.reset_password(
  p_account       text,
  p_password      text,
  p_valid_hours   integer DEFAULT 24
)
RETURNS json
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, dba
AS $$
DECLARE v_until timestamptz;
BEGIN
  PERFORM dba.validate_account(p_account);

  IF p_password IS NULL OR length(p_password) < 8 THEN
    RAISE EXCEPTION 'password must be at least 8 characters' USING ERRCODE = '22023';
  END IF;
  IF dba.password_class_count(p_password) < 3 THEN
    RAISE EXCEPTION 'password must contain characters from at least 3 of the 4 classes'
      USING ERRCODE = '22023';
  END IF;

  -- PostgreSQL has no MUST_CHANGE. VALID UNTIL time-bounds the temporary
  -- password instead: the account stops authenticating after the window, which
  -- limits exposure if the password is never changed. An unlock/extend is then
  -- a deliberate second action.
  v_until := now() + make_interval(hours => GREATEST(p_valid_hours, 1));

  EXECUTE format('ALTER ROLE %I PASSWORD %L VALID UNTIL %L',
                 p_account, p_password, v_until);

  RETURN json_build_object(
    'account', p_account,
    'after',   'temporary password set',
    'valid_until', v_until,
    'note', 'PostgreSQL cannot force a change at next login; password expires instead'
  );
END $$;

-- The functions must be owned by dba_portal, not by the master user, so that
-- SECURITY DEFINER runs with exactly the intended privilege and no more.
ALTER FUNCTION dba.is_protected(text)                     OWNER TO dba_portal;
ALTER FUNCTION dba.is_privileged(text)                    OWNER TO dba_portal;
ALTER FUNCTION dba.validate_account(text)                 OWNER TO dba_portal;
ALTER FUNCTION dba.get_status(text)                       OWNER TO dba_portal;
ALTER FUNCTION dba.lock_account(text)                     OWNER TO dba_portal;
ALTER FUNCTION dba.unlock_account(text)                   OWNER TO dba_portal;
ALTER FUNCTION dba.resolve_role(text)                     OWNER TO dba_portal;
ALTER FUNCTION dba.grant_role(text, text)                 OWNER TO dba_portal;
ALTER FUNCTION dba.revoke_role(text, text)                OWNER TO dba_portal;
ALTER FUNCTION dba.password_class_count(text)             OWNER TO dba_portal;
ALTER FUNCTION dba.reset_password(text, text, integer)    OWNER TO dba_portal;

-- =============================================================== 6. service account
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dba_portal_svc') THEN
    CREATE ROLE dba_portal_svc LOGIN PASSWORD 'DevOnly!2345#Svc';
  END IF;
END $$;

-- Prefer IAM database authentication over a stored password:
--   GRANT rds_iam TO dba_portal_svc;
-- Then the Lambda gets a short-lived token and there is no secret to rotate.

GRANT CONNECT ON DATABASE appdb TO dba_portal_svc;   -- adjust database name
GRANT USAGE ON SCHEMA dba TO dba_portal_svc;

-- Revoke the implicit PUBLIC execute right first, then grant explicitly.
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA dba FROM PUBLIC;

GRANT EXECUTE ON FUNCTION dba.lock_account(text)                  TO dba_portal_svc;
GRANT EXECUTE ON FUNCTION dba.unlock_account(text)                TO dba_portal_svc;
GRANT EXECUTE ON FUNCTION dba.grant_role(text, text)              TO dba_portal_svc;
GRANT EXECUTE ON FUNCTION dba.revoke_role(text, text)             TO dba_portal_svc;
GRANT EXECUTE ON FUNCTION dba.reset_password(text, text, integer) TO dba_portal_svc;
GRANT EXECUTE ON FUNCTION dba.get_status(text)                    TO dba_portal_svc;
GRANT SELECT  ON dba.role_catalogue                               TO dba_portal_svc;

-- Deliberately NOT granted: CREATEROLE, SUPERUSER, rds_superuser, or membership
-- in dba_portal. If any appear, the design has been broken.

-- =============================================================== 7. verification
\echo '--- accounts ---'
SELECT rolname,
       CASE WHEN rolcanlogin THEN 'unlocked' ELSE 'locked' END AS status,
       rolcreaterole, rolsuper, rolvaliduntil
  FROM pg_roles
 WHERE rolname IN ('spatel','jmorris','lchen','dba_portal','dba_portal_svc')
 ORDER BY rolname;

\echo '--- role memberships ---'
SELECT m.rolname AS member, g.rolname AS granted_role, a.admin_option
  FROM pg_auth_members a
  JOIN pg_roles m ON m.oid = a.member
  JOIN pg_roles g ON g.oid = a.roleid
 WHERE m.rolname IN ('spatel','jmorris','lchen')
 ORDER BY m.rolname, g.rolname;

\echo '--- catalogue ---'
SELECT catalogue_name, db_role, ttl_hours FROM dba.role_catalogue
 ORDER BY catalogue_name;

\echo '--- service account must hold no role memberships ---'
SELECT g.rolname AS granted_role
  FROM pg_auth_members a
  JOIN pg_roles m ON m.oid = a.member
  JOIN pg_roles g ON g.oid = a.roleid
 WHERE m.rolname = 'dba_portal_svc';

-- =============================================================== 8. negative tests
-- All of these MUST fail. Reconnect as dba_portal_svc and run each individually.
--
--   SELECT dba.lock_account('postgres');       -- 42501 protected
--   SELECT dba.lock_account('rdsadmin');       -- 42501 protected
--   SELECT dba.lock_account('svc_orderapi');   -- 42501 protected
--   SELECT dba.lock_account('nobody');         -- 42704 does not exist
--   SELECT dba.grant_role('spatel','rds_superuser');  -- 42704 not catalogued
--   SELECT dba.reset_password('spatel','short');      -- 22023 policy
--   SELECT dba.reset_password('spatel','alllowercase');  -- 22023 policy
--   SELECT dba.lock_account('x''; DROP ROLE jmorris; --');  -- 22023 format
--
-- THE KEY ASSERTION. Connected as dba_portal_svc:
--   ALTER ROLE spatel NOLOGIN;    -- must fail: permission denied
-- If that succeeds, the boundary is decorative. Stop and fix.

-- =============================================================== 9. PROD ONLY
-- Skip on apg-dev-01 and apg-test-01. Reproduces the demo state.
--
--   SELECT dba.grant_role('spatel',  'Finance_ReadOnly');
--   SELECT dba.grant_role('jmorris', 'HR_Reporting_ReadOnly');
--   SELECT dba.grant_role('lchen',   'Analytics_ReadOnly');
--   SELECT dba.lock_account('spatel');
--   SELECT dba.lock_account('jmorris');

-- =============================================================== cleanup
-- DROP SCHEMA dba CASCADE;
-- DROP ROLE dba_portal_svc;
-- DROP ROLE dba_portal;
-- DROP ROLE spatel; DROP ROLE jmorris; DROP ROLE lchen;
-- DROP ROLE hr_readonly; DROP ROLE fin_readonly;
-- DROP ROLE analytics_ro; DROP ROLE app_support_ro;
