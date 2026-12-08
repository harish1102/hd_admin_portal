-- Phase 0 spike: Aurora PostgreSQL
-- DEV ONLY. Synthetic accounts only. Do not run against production.
--
-- Run as the Aurora master user:
--   psql -h <endpoint> -U <master> -d <db> -v ON_ERROR_STOP=1 -f 01-postgres.sql
--
-- PostgreSQL has NO account-lock primitive. "Locked" is a convention we define as NOLOGIN.
-- That is the central finding this script verifies.

\set ON_ERROR_STOP on
\timing on

-- ---------------------------------------------------------------------------
-- 1. Setup: synthetic accounts and a read-only business role
-- ---------------------------------------------------------------------------
DROP ROLE IF EXISTS t_user_001;
DROP ROLE IF EXISTS t_user_002;
DROP ROLE IF EXISTS hr_readonly;

CREATE ROLE hr_readonly NOLOGIN;                      -- business role, not a login
CREATE ROLE t_user_001 LOGIN PASSWORD 'DevOnly!2345';
CREATE ROLE t_user_002 LOGIN PASSWORD 'DevOnly!2345';

-- ---------------------------------------------------------------------------
-- 2. Verify the lock mechanic: NOLOGIN
-- ---------------------------------------------------------------------------
SELECT rolname, rolcanlogin FROM pg_roles WHERE rolname = 't_user_001';   -- expect true

ALTER ROLE t_user_001 NOLOGIN;
SELECT rolname, rolcanlogin FROM pg_roles WHERE rolname = 't_user_001';   -- expect false

ALTER ROLE t_user_001 LOGIN;
SELECT rolname, rolcanlogin FROM pg_roles WHERE rolname = 't_user_001';   -- expect true

-- FINDING TO RECORD: NOLOGIN prevents NEW connections but does NOT terminate existing sessions.
-- Open a session as t_user_001 in a second window, run ALTER ROLE ... NOLOGIN here, and confirm
-- the existing session keeps working. Decide whether lock should also call pg_terminate_backend.
SELECT pid, usename, state FROM pg_stat_activity WHERE usename = 't_user_001';

-- ---------------------------------------------------------------------------
-- 3. Verify the grant mechanic
-- ---------------------------------------------------------------------------
GRANT hr_readonly TO t_user_001;
SELECT r.rolname AS member, g.rolname AS granted_role
FROM pg_auth_members m
JOIN pg_roles r ON r.oid = m.member
JOIN pg_roles g ON g.oid = m.roleid
WHERE r.rolname = 't_user_001';                        -- expect one row: hr_readonly

REVOKE hr_readonly FROM t_user_001;

-- ---------------------------------------------------------------------------
-- 4. The privilege boundary: a SECURITY DEFINER procedure with an embedded deny-list
--    The portal's service account gets EXECUTE on these and nothing else.
-- ---------------------------------------------------------------------------
CREATE SCHEMA IF NOT EXISTS dba;

CREATE OR REPLACE FUNCTION dba.is_protected(p_account text)
RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
  SELECT lower(p_account) = ANY (ARRAY[
    'postgres','rdsadmin','rdsrepladmin','rds_superuser','awsuser',
    'app_service','portal_service'
  ])
  OR lower(p_account) LIKE 'rds%'
  OR lower(p_account) LIKE 'pg_%';
$$;

CREATE OR REPLACE FUNCTION dba.lock_account(p_account text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, dba AS $$
DECLARE v_before boolean;
BEGIN
  IF p_account !~ '^[a-z][a-z0-9_]{2,62}$' THEN
    RAISE EXCEPTION 'invalid account name format: %', p_account;
  END IF;
  IF dba.is_protected(p_account) THEN
    RAISE EXCEPTION 'account % is protected and cannot be managed via the portal', p_account;
  END IF;
  SELECT rolcanlogin INTO v_before FROM pg_roles WHERE rolname = p_account;
  IF v_before IS NULL THEN
    RAISE EXCEPTION 'account % does not exist', p_account;
  END IF;
  EXECUTE format('ALTER ROLE %I NOLOGIN', p_account);
  RETURN format('{"account":"%s","before":"%s","after":"locked"}',
                p_account, CASE WHEN v_before THEN 'unlocked' ELSE 'locked' END);
END;
$$;

CREATE OR REPLACE FUNCTION dba.unlock_account(p_account text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, dba AS $$
DECLARE v_before boolean;
BEGIN
  IF p_account !~ '^[a-z][a-z0-9_]{2,62}$' THEN
    RAISE EXCEPTION 'invalid account name format: %', p_account;
  END IF;
  IF dba.is_protected(p_account) THEN
    RAISE EXCEPTION 'account % is protected and cannot be managed via the portal', p_account;
  END IF;
  SELECT rolcanlogin INTO v_before FROM pg_roles WHERE rolname = p_account;
  IF v_before IS NULL THEN
    RAISE EXCEPTION 'account % does not exist', p_account;
  END IF;
  EXECUTE format('ALTER ROLE %I LOGIN', p_account);
  RETURN format('{"account":"%s","before":"%s","after":"unlocked"}',
                p_account, CASE WHEN v_before THEN 'unlocked' ELSE 'locked' END);
END;
$$;

-- ---------------------------------------------------------------------------
-- 5. Verify the procedures behave
-- ---------------------------------------------------------------------------
SELECT dba.lock_account('t_user_001');      -- expect before=unlocked, after=locked
SELECT rolcanlogin FROM pg_roles WHERE rolname = 't_user_001';   -- expect false
SELECT dba.unlock_account('t_user_001');    -- expect before=locked, after=unlocked

-- These five MUST all fail. If any succeeds, the boundary is broken — stop and fix.
-- Run each individually; ON_ERROR_STOP will halt the script on the first one.
--   SELECT dba.lock_account('postgres');       -- protected
--   SELECT dba.lock_account('rdsadmin');       -- protected
--   SELECT dba.lock_account('app_service');    -- protected
--   SELECT dba.lock_account('no_such_user');   -- does not exist
--   SELECT dba.lock_account('x''; DROP ROLE t_user_002; --');  -- invalid format

-- ---------------------------------------------------------------------------
-- 6. Verify the portal's service account is correctly constrained
-- ---------------------------------------------------------------------------
DROP ROLE IF EXISTS portal_svc_test;
CREATE ROLE portal_svc_test LOGIN PASSWORD 'DevOnly!2345';
GRANT USAGE ON SCHEMA dba TO portal_svc_test;
GRANT EXECUTE ON FUNCTION dba.lock_account(text)   TO portal_svc_test;
GRANT EXECUTE ON FUNCTION dba.unlock_account(text) TO portal_svc_test;

-- Now reconnect AS portal_svc_test and confirm:
--   SELECT dba.lock_account('t_user_002');     -- expect SUCCESS
--   ALTER ROLE t_user_002 NOLOGIN;             -- expect PERMISSION DENIED  <-- the key assertion
--   SELECT dba.lock_account('postgres');       -- expect EXCEPTION (protected)
-- Record the result of the middle one in spike/README.md. It is the whole point of the design.

-- ---------------------------------------------------------------------------
-- 7. Cleanup
-- ---------------------------------------------------------------------------
-- DROP ROLE IF EXISTS portal_svc_test;
-- DROP ROLE IF EXISTS t_user_001;
-- DROP ROLE IF EXISTS t_user_002;
-- DROP ROLE IF EXISTS hr_readonly;
-- DROP SCHEMA IF EXISTS dba CASCADE;
