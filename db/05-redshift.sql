--------------------------------------------------------------------------------
-- DB Account Admin Portal — Redshift Serverless
--
-- Run as the namespace admin against EACH environment:
-- rs-dev-01, rs-test-01, rs-prod-01
--   psql -h <workgroup>.<account>.<region>.redshift-serverless.amazonaws.com \
--        -p 5439 -U admin -d dev -v ON_ERROR_STOP=1 -f 05-redshift.sql
--
-- READ THIS FIRST. Redshift is the least certain of the five platforms and the
-- one most likely to change the design. Three issues:
--
-- 1. NO ACCOUNT LOCK. There is no ALTER USER … ACCOUNT LOCK. The options are
--    CONNECTION LIMIT 0 (blocks new connections; used below) and
--    PASSWORD DISABLE (removes password authentication). Neither is a true
--    lock. CONFIRM BOTH on your cluster version before trusting this file.
--
-- 2. FEDERATED USERS MAY NOT EXIST LOCALLY. Users arriving through IAM or
--    Entra federation are often not local Redshift users at all, so there is
--    nothing to lock or reset. The portal must refuse rather than no-op.
--    This is open question Q1 in spike/README.md.
--
-- 3. RBAC AND STORED PROCEDURES need a recent version. CREATE ROLE and
--    GRANT ROLE arrived with Redshift RBAC; SECURITY DEFINER procedures are
--    supported but the PL/pgSQL subset is narrower than PostgreSQL's.
--
-- Everything marked VERIFY below must be checked in phase 0.
--------------------------------------------------------------------------------

\set ON_ERROR_STOP on

-- =============================================================== 1. roles
-- VERIFY: requires Redshift RBAC support.
CREATE ROLE analytics_ro;

-- Read-only on the analytics schema. Change the schema name as needed.
GRANT USAGE ON SCHEMA public TO ROLE analytics_ro;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO ROLE analytics_ro;
-- Future tables too, otherwise the grant silently rots as the warehouse grows.
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO ROLE analytics_ro;

-- =============================================================== 2. accounts
-- spatel is on all five platforms in all three environments.
-- lchen is the analytics demo user.
--
-- ewilson is deliberately NOT created: in the demo that account is IAM
-- federated, which is exactly the case where no local user exists and the
-- portal must refuse with an explanation.
CREATE USER spatel PASSWORD 'DevOnly!2345' CONNECTION LIMIT UNLIMITED;
CREATE USER lchen  PASSWORD 'DevOnly!2345' CONNECTION LIMIT UNLIMITED;

GRANT USAGE ON SCHEMA public TO spatel;
GRANT USAGE ON SCHEMA public TO lchen;

-- =============================================================== 3. owner
-- Owns the procedures and holds the privilege. The portal service account
-- never holds CREATEUSER.
--
-- VERIFY: on Redshift, altering another user's password or connection limit
-- requires the CREATEUSER (superuser) attribute. If a non-superuser owner
-- cannot do it, the procedures must be owned by a superuser — in which case
-- record that as a deviation from the other four platforms, because a
-- superuser-owned SECURITY DEFINER procedure is a much bigger blast radius if
-- the validation inside it is ever wrong.
CREATE USER dba_portal PASSWORD 'DevOnly!2345#Owner' CREATEUSER;

CREATE SCHEMA IF NOT EXISTS dba AUTHORIZATION dba_portal;

-- =============================================================== 4. catalogue
CREATE TABLE IF NOT EXISTS dba.role_catalogue (
  catalogue_name VARCHAR(64)  NOT NULL,
  db_role        VARCHAR(64)  NOT NULL,
  is_read_only   BOOLEAN      NOT NULL DEFAULT TRUE,
  ttl_hours      INTEGER,
  owner_team     VARCHAR(64)  NOT NULL,
  description    VARCHAR(400),
  PRIMARY KEY (catalogue_name)
);

-- Redshift has no ON CONFLICT, so delete-then-insert.
DELETE FROM dba.role_catalogue WHERE catalogue_name = 'Analytics_ReadOnly';
INSERT INTO dba.role_catalogue
  (catalogue_name, db_role, is_read_only, ttl_hours, owner_team, description)
VALUES
  ('Analytics_ReadOnly', 'analytics_ro', TRUE, 168, 'DBA team',
   'Read-only access to the analytics warehouse and marts.');

ALTER TABLE dba.role_catalogue OWNER TO dba_portal;

-- =============================================================== 5. boundary

-- Deny-list, enforced inside the database where the application cannot reach it.
CREATE OR REPLACE FUNCTION dba.is_protected(p_account VARCHAR(128))
RETURNS BOOLEAN
STABLE
AS $$
  SELECT LOWER(BTRIM($1)) IN (
           'rdsdb','awsuser','admin','superuser','dba_portal','dba_portal_svc',
           'public'
         )
      OR LOWER($1) LIKE 'rds%'
      OR LOWER($1) LIKE 'pg\\_%'
      OR LOWER($1) LIKE 'svc\\_%'
      OR LOWER($1) LIKE 'iam:%'      -- federated identities
      OR LOWER($1) LIKE 'iamr:%';
$$ LANGUAGE sql;

-- Status read. pg_user_info carries the connection limit and superuser flag.
CREATE OR REPLACE PROCEDURE dba.get_status(p_account IN VARCHAR(128))
AS $$
DECLARE
  v_limit  VARCHAR(32);
  v_super  BOOLEAN;
BEGIN
  SELECT COALESCE(useconnlimit::VARCHAR, 'UNLIMITED'), usesuper
    INTO v_limit, v_super
    FROM pg_user_info
   WHERE usename = p_account;

  IF v_limit IS NULL THEN
    RAISE EXCEPTION 'account % does not exist as a local Redshift user. '
                    'If it authenticates through IAM federation there is nothing '
                    'to lock here.', p_account;
  END IF;

  RAISE INFO 'account=% connection_limit=% superuser=% status=%',
    p_account, v_limit, v_super,
    CASE WHEN v_limit = '0' THEN 'locked' ELSE 'unlocked' END;
END;
$$ LANGUAGE plpgsql;

-- Shared validation.
CREATE OR REPLACE PROCEDURE dba.validate_account(p_account IN VARCHAR(128))
AS $$
DECLARE
  v_count  INTEGER := 0;
  v_super  BOOLEAN := FALSE;
BEGIN
  IF p_account IS NULL OR p_account !~ '^[a-z][a-z0-9_]{2,62}$' THEN
    RAISE EXCEPTION 'invalid account name format: %', p_account;
  END IF;

  IF dba.is_protected(p_account) THEN
    RAISE EXCEPTION 'account % is protected and cannot be managed by the portal',
      p_account;
  END IF;

  SELECT COUNT(*), BOOL_OR(usesuper) INTO v_count, v_super
    FROM pg_user_info WHERE usename = p_account;

  IF v_count = 0 THEN
    RAISE EXCEPTION 'account % does not exist as a local Redshift user', p_account;
  END IF;

  IF v_super THEN
    RAISE EXCEPTION 'account % is a superuser and is out of scope', p_account;
  END IF;
END;
$$ LANGUAGE plpgsql;

-- "Lock" on Redshift = CONNECTION LIMIT 0.
--
-- VERIFY: this blocks NEW connections. It does not terminate existing ones, and
-- it does not prevent authentication, so an auditor may not accept it as a lock.
-- The alternative, ALTER USER … PASSWORD DISABLE, removes password auth but
-- leaves IAM auth working. Decide in phase 0 which one the portal uses, and
-- make the UI say which it did.
CREATE OR REPLACE PROCEDURE dba.lock_account(p_account IN VARCHAR(128))
AS $$
DECLARE v_before VARCHAR(32);
BEGIN
  CALL dba.validate_account(p_account);

  SELECT CASE WHEN COALESCE(useconnlimit, -1) = 0 THEN 'locked' ELSE 'unlocked' END
    INTO v_before FROM pg_user_info WHERE usename = p_account;

  EXECUTE 'ALTER USER ' || QUOTE_IDENT(p_account) || ' CONNECTION LIMIT 0';

  RAISE INFO 'account=% before=% after=locked method=connection_limit_0',
    p_account, v_before;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE PROCEDURE dba.unlock_account(p_account IN VARCHAR(128))
AS $$
DECLARE v_before VARCHAR(32);
BEGIN
  CALL dba.validate_account(p_account);

  SELECT CASE WHEN COALESCE(useconnlimit, -1) = 0 THEN 'locked' ELSE 'unlocked' END
    INTO v_before FROM pg_user_info WHERE usename = p_account;

  EXECUTE 'ALTER USER ' || QUOTE_IDENT(p_account) || ' CONNECTION LIMIT UNLIMITED';

  RAISE INFO 'account=% before=% after=unlocked', p_account, v_before;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE PROCEDURE dba.grant_role(p_account IN VARCHAR(128),
                                           p_catalogue_name IN VARCHAR(64))
AS $$
DECLARE v_role VARCHAR(64);
BEGIN
  CALL dba.validate_account(p_account);

  SELECT db_role INTO v_role FROM dba.role_catalogue
   WHERE catalogue_name = p_catalogue_name AND is_read_only = TRUE;

  IF v_role IS NULL THEN
    RAISE EXCEPTION 'role % is not in the catalogue for this database',
      p_catalogue_name;
  END IF;

  EXECUTE 'GRANT ROLE ' || QUOTE_IDENT(v_role) || ' TO ' || QUOTE_IDENT(p_account);
  RAISE INFO 'account=% granted=%', p_account, v_role;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE PROCEDURE dba.revoke_role(p_account IN VARCHAR(128),
                                            p_catalogue_name IN VARCHAR(64))
AS $$
DECLARE v_role VARCHAR(64);
BEGIN
  CALL dba.validate_account(p_account);

  SELECT db_role INTO v_role FROM dba.role_catalogue
   WHERE catalogue_name = p_catalogue_name;

  IF v_role IS NULL THEN
    RAISE EXCEPTION 'role % is not in the catalogue for this database',
      p_catalogue_name;
  END IF;

  EXECUTE 'REVOKE ROLE ' || QUOTE_IDENT(v_role) || ' FROM ' || QUOTE_IDENT(p_account);
  RAISE INFO 'account=% revoked=%', p_account, v_role;
END;
$$ LANGUAGE plpgsql;

-- Policy: at least 8 characters, from at least 3 of the 4 character classes.
CREATE OR REPLACE FUNCTION dba.password_class_count(p_password VARCHAR(128))
RETURNS INTEGER
STABLE
AS $$
  SELECT (CASE WHEN $1 ~ '[A-Z]'        THEN 1 ELSE 0 END)
       + (CASE WHEN $1 ~ '[a-z]'        THEN 1 ELSE 0 END)
       + (CASE WHEN $1 ~ '[0-9]'        THEN 1 ELSE 0 END)
       + (CASE WHEN $1 ~ '[^A-Za-z0-9]' THEN 1 ELSE 0 END);
$$ LANGUAGE sql;

-- Redshift has NO force-change-at-next-login and NO VALID UNTIL on passwords,
-- so unlike PostgreSQL there is not even an expiry fallback. A temporary
-- password here stays valid indefinitely.
--
-- Mitigation worth considering instead: move Redshift human access entirely to
-- IAM/Entra federation via GetCredentials, so no database password exists and
-- this procedure is never needed.
CREATE OR REPLACE PROCEDURE dba.reset_password(p_account IN VARCHAR(128),
                                               p_password IN VARCHAR(128))
AS $$
BEGIN
  CALL dba.validate_account(p_account);

  IF p_password IS NULL OR LENGTH(p_password) < 8 THEN
    RAISE EXCEPTION 'password must be at least 8 characters';
  END IF;

  IF dba.password_class_count(p_password) < 3 THEN
    RAISE EXCEPTION 'password must contain characters from at least 3 of the 4 classes';
  END IF;

  IF POSITION('''' IN p_password) > 0 THEN
    RAISE EXCEPTION 'password must not contain a single quote';
  END IF;

  EXECUTE 'ALTER USER ' || QUOTE_IDENT(p_account)
          || ' PASSWORD ''' || p_password || '''';

  RAISE INFO 'account=% after=temporary_password_set '
             'note=redshift_cannot_force_change_at_next_login', p_account;
END;
$$ LANGUAGE plpgsql;

-- =============================================================== 6. service account
CREATE USER dba_portal_svc PASSWORD 'DevOnly!2345#Svc' CONNECTION LIMIT 10;

-- Strongly preferred on Redshift: do not store a password at all. Have the
-- adapter Lambda call redshift-serverless:GetCredentials and connect with a
-- short-lived token.

GRANT USAGE ON SCHEMA dba TO dba_portal_svc;
GRANT EXECUTE ON PROCEDURE dba.lock_account(VARCHAR)                  TO dba_portal_svc;
GRANT EXECUTE ON PROCEDURE dba.unlock_account(VARCHAR)                TO dba_portal_svc;
GRANT EXECUTE ON PROCEDURE dba.grant_role(VARCHAR, VARCHAR)           TO dba_portal_svc;
GRANT EXECUTE ON PROCEDURE dba.revoke_role(VARCHAR, VARCHAR)          TO dba_portal_svc;
GRANT EXECUTE ON PROCEDURE dba.reset_password(VARCHAR, VARCHAR)       TO dba_portal_svc;
GRANT EXECUTE ON PROCEDURE dba.get_status(VARCHAR)                    TO dba_portal_svc;
GRANT SELECT ON dba.role_catalogue                                    TO dba_portal_svc;

-- Deliberately NOT granted: CREATEUSER, superuser, or any namespace IAM role.
--
-- Separate but related: the IAM roles attached to the Redshift namespace for
-- COPY and UNLOAD are a privilege-escalation path out of the warehouse into S3.
-- Those trust policies and S3 scopes need review by someone outside the DBA
-- team — see access-model.md section 5a.

-- =============================================================== 7. verification
SELECT usename,
       COALESCE(useconnlimit::VARCHAR, 'UNLIMITED') AS connection_limit,
       CASE WHEN COALESCE(useconnlimit, -1) = 0 THEN 'locked' ELSE 'unlocked' END
         AS status,
       usesuper
  FROM pg_user_info
 WHERE usename IN ('spatel','lchen','dba_portal','dba_portal_svc')
 ORDER BY usename;

-- VERIFY: view name for role membership differs by version. Try both.
--   SELECT * FROM svv_user_grants WHERE user_name IN ('spatel','lchen');
--   SELECT * FROM svv_role_grants;

SELECT catalogue_name, db_role, ttl_hours FROM dba.role_catalogue
 ORDER BY catalogue_name;

-- =============================================================== 8. negative tests
-- All of these MUST fail. Reconnect as dba_portal_svc and run each individually.
--
--   CALL dba.lock_account('rdsdb');        -- protected
--   CALL dba.lock_account('awsuser');      -- protected
--   CALL dba.lock_account('admin');        -- protected
--   CALL dba.lock_account('ewilson');      -- does not exist locally (federated)
--   CALL dba.grant_role('spatel','sys:superuser');   -- not catalogued
--   CALL dba.reset_password('spatel','short');       -- policy
--   CALL dba.reset_password('spatel','alllowercase');-- policy
--
-- THE KEY ASSERTION. Connected as dba_portal_svc:
--   ALTER USER spatel CONNECTION LIMIT 0;   -- must fail: permission denied
-- If that succeeds, the service account holds raw privilege and the boundary is
-- decorative. Stop and fix.

-- =============================================================== 9. PROD ONLY
-- Skip on rs-dev-01 and rs-test-01. Reproduces the demo state.
--
--   CALL dba.grant_role('lchen', 'Analytics_ReadOnly');
--   CALL dba.lock_account('spatel');

-- =============================================================== cleanup
-- DROP SCHEMA dba CASCADE;
-- DROP USER dba_portal_svc;
-- DROP USER dba_portal;
-- DROP USER spatel;
-- DROP USER lchen;
-- DROP ROLE analytics_ro;
