--------------------------------------------------------------------------------
-- DB Account Admin Portal — Oracle 19c on EC2 Linux
--
-- Creates: business roles, demo accounts, role catalogue, the DBA_PORTAL package
-- (the privilege boundary), and the portal service account.
--
-- Run as SYS or a DBA on EACH environment: ora-dev-01, ora-test-01, ora-prod-01
--   sqlplus sys/***@ora-dev-01 as sysdba @01-oracle.sql
--
-- DEV / TEST passwords are placeholders. Do not use this file to create real
-- production end-user accounts.
--------------------------------------------------------------------------------

SET SERVEROUTPUT ON
SET DEFINE OFF
WHENEVER SQLERROR CONTINUE

PROMPT ============ 1. Business roles ============

-- The concrete roles the catalogue maps to. Read-only by policy.
DECLARE
  PROCEDURE ensure_role(p_role VARCHAR2) IS
    v_count NUMBER;
  BEGIN
    SELECT COUNT(*) INTO v_count FROM dba_roles WHERE role = UPPER(p_role);
    IF v_count = 0 THEN
      EXECUTE IMMEDIATE 'CREATE ROLE ' || DBMS_ASSERT.SIMPLE_SQL_NAME(p_role);
      DBMS_OUTPUT.PUT_LINE('created role ' || p_role);
    END IF;
  END;
BEGIN
  ensure_role('HR_RO_ROLE');
  ensure_role('FIN_RO_ROLE');
END;
/

-- Read-only object privileges. Adjust the schema name to your application schema.
-- Granting SELECT ANY TABLE would be simpler and wrong: it would include SYS objects.
DECLARE
  v_schema VARCHAR2(30) := 'APPDATA';   -- << change to your application schema
BEGIN
  FOR t IN (SELECT owner, table_name FROM all_tables WHERE owner = v_schema) LOOP
    EXECUTE IMMEDIATE 'GRANT SELECT ON ' || t.owner || '.' || t.table_name
                      || ' TO FIN_RO_ROLE';
    EXECUTE IMMEDIATE 'GRANT SELECT ON ' || t.owner || '.' || t.table_name
                      || ' TO HR_RO_ROLE';
  END LOOP;
EXCEPTION
  WHEN OTHERS THEN
    DBMS_OUTPUT.PUT_LINE('schema ' || v_schema || ' not present; skipping grants');
END;
/

PROMPT ============ 2. Package owner (the privilege holder) ============

-- DBA_PORTAL owns the procedures and holds the privileges. The portal's service
-- account never holds these.
DECLARE
  v_count NUMBER;
BEGIN
  SELECT COUNT(*) INTO v_count FROM dba_users WHERE username = 'DBA_PORTAL';
  IF v_count = 0 THEN
    EXECUTE IMMEDIATE q'[CREATE USER dba_portal IDENTIFIED BY "DevOnly!2345#Owner"
                         DEFAULT TABLESPACE users QUOTA 50M ON users]';
  END IF;
END;
/

GRANT CREATE SESSION, CREATE PROCEDURE, CREATE TABLE TO dba_portal;

-- ALTER USER is unscoped: it covers SYS too. That is exactly why the portal's
-- account does not get it and why is_protected() lives inside the database.
GRANT ALTER USER TO dba_portal;

-- Least privilege for role granting: ADMIN OPTION on the two specific roles,
-- NOT "GRANT ANY ROLE".
GRANT HR_RO_ROLE  TO dba_portal WITH ADMIN OPTION;
GRANT FIN_RO_ROLE TO dba_portal WITH ADMIN OPTION;

-- Needed so the package can read account state.
GRANT SELECT ON sys.dba_users TO dba_portal;
GRANT SELECT ON sys.dba_role_privs TO dba_portal;

PROMPT ============ 3. Role catalogue (the allow-list) ============

-- The procedures will only grant a role that appears here. Maintained by the DBA
-- team via the pipeline, never by the portal.
DECLARE
  v_count NUMBER;
BEGIN
  SELECT COUNT(*) INTO v_count
    FROM all_tables WHERE owner = 'DBA_PORTAL' AND table_name = 'ROLE_CATALOGUE';
  IF v_count = 0 THEN
    EXECUTE IMMEDIATE '
      CREATE TABLE dba_portal.role_catalogue (
        catalogue_name  VARCHAR2(64)  NOT NULL,
        db_role         VARCHAR2(30)  NOT NULL,
        is_read_only    CHAR(1)       DEFAULT ''Y'' NOT NULL,
        ttl_hours       NUMBER,
        owner_team      VARCHAR2(64)  NOT NULL,
        description     VARCHAR2(400),
        CONSTRAINT pk_role_catalogue PRIMARY KEY (catalogue_name),
        CONSTRAINT ck_role_cat_ro CHECK (is_read_only = ''Y'')
      )';
  END IF;
END;
/

MERGE INTO dba_portal.role_catalogue t
USING (SELECT 'HR_Reporting_ReadOnly' AS catalogue_name, 'HR_RO_ROLE' AS db_role,
              720 AS ttl_hours, 'DBA team' AS owner_team,
              'Read-only access to HR reporting schemas and views.' AS description
       FROM dual) s
ON (t.catalogue_name = s.catalogue_name)
WHEN MATCHED THEN UPDATE SET t.db_role = s.db_role, t.ttl_hours = s.ttl_hours
WHEN NOT MATCHED THEN
  INSERT (catalogue_name, db_role, is_read_only, ttl_hours, owner_team, description)
  VALUES (s.catalogue_name, s.db_role, 'Y', s.ttl_hours, s.owner_team, s.description);

MERGE INTO dba_portal.role_catalogue t
USING (SELECT 'Finance_ReadOnly' AS catalogue_name, 'FIN_RO_ROLE' AS db_role,
              720 AS ttl_hours, 'DBA team' AS owner_team,
              'Read-only access to the finance ledger schemas.' AS description
       FROM dual) s
ON (t.catalogue_name = s.catalogue_name)
WHEN MATCHED THEN UPDATE SET t.db_role = s.db_role, t.ttl_hours = s.ttl_hours
WHEN NOT MATCHED THEN
  INSERT (catalogue_name, db_role, is_read_only, ttl_hours, owner_team, description)
  VALUES (s.catalogue_name, s.db_role, 'Y', s.ttl_hours, s.owner_team, s.description);

COMMIT;

PROMPT ============ 4. Demo accounts ============

-- spatel exists on all five platforms in all three environments.
-- dkhan is Oracle only.
DECLARE
  PROCEDURE ensure_user(p_user VARCHAR2) IS
    v_count NUMBER;
  BEGIN
    SELECT COUNT(*) INTO v_count FROM dba_users WHERE username = UPPER(p_user);
    IF v_count = 0 THEN
      EXECUTE IMMEDIATE 'CREATE USER ' || DBMS_ASSERT.SIMPLE_SQL_NAME(p_user)
        || ' IDENTIFIED BY "DevOnly!2345"'
        || ' DEFAULT TABLESPACE users QUOTA 10M ON users';
      DBMS_OUTPUT.PUT_LINE('created user ' || p_user);
    END IF;
    EXECUTE IMMEDIATE 'GRANT CREATE SESSION TO '
                      || DBMS_ASSERT.SIMPLE_SQL_NAME(p_user);
  END;
BEGIN
  ensure_user('spatel');
  ensure_user('dkhan');
END;
/

PROMPT ============ 5. The privilege boundary ============

CREATE OR REPLACE PACKAGE dba_portal.account_admin AUTHID DEFINER AS
  -- Raised when the requested account is protected.
  e_protected      EXCEPTION;
  PRAGMA EXCEPTION_INIT(e_protected, -20001);
  -- Raised when the account does not exist.
  e_not_found      EXCEPTION;
  PRAGMA EXCEPTION_INIT(e_not_found, -20002);
  -- Raised when the role is not in the catalogue.
  e_not_catalogued EXCEPTION;
  PRAGMA EXCEPTION_INIT(e_not_catalogued, -20003);
  -- Raised when a password fails the policy.
  e_weak_password  EXCEPTION;
  PRAGMA EXCEPTION_INIT(e_weak_password, -20004);

  FUNCTION  is_protected(p_account VARCHAR2) RETURN NUMBER;
  FUNCTION  get_status(p_account VARCHAR2) RETURN VARCHAR2;
  FUNCTION  lock_account(p_account VARCHAR2) RETURN VARCHAR2;
  FUNCTION  unlock_account(p_account VARCHAR2) RETURN VARCHAR2;
  FUNCTION  grant_role(p_account VARCHAR2, p_catalogue_name VARCHAR2) RETURN VARCHAR2;
  FUNCTION  revoke_role(p_account VARCHAR2, p_catalogue_name VARCHAR2) RETURN VARCHAR2;
  FUNCTION  reset_password(p_account VARCHAR2, p_password VARCHAR2) RETURN VARCHAR2;
END account_admin;
/

CREATE OR REPLACE PACKAGE BODY dba_portal.account_admin AS

  ----------------------------------------------------------------------------
  -- Deny-list. Enforced here, inside the database, where the application
  -- cannot reach it. This is the control, not a convenience.
  ----------------------------------------------------------------------------
  FUNCTION is_protected(p_account VARCHAR2) RETURN NUMBER IS
    v_name VARCHAR2(128) := UPPER(TRIM(p_account));
  BEGIN
    IF v_name IN ('SYS','SYSTEM','SYSMAN','SYSBACKUP','SYSDG','SYSKM','SYSRAC',
                  'DBSNMP','OUTLN','XDB','ANONYMOUS','AUDSYS','CTXSYS','DVSYS',
                  'GSMADMIN_INTERNAL','LBACSYS','MDSYS','OJVMSYS','OLAPSYS',
                  'ORDDATA','ORDSYS','REMOTE_SCHEDULER_AGENT','WMSYS',
                  'RDSADMIN','DBA_PORTAL','DBA_PORTAL_SVC') THEN
      RETURN 1;
    END IF;
    -- Reserved prefixes: Oracle-maintained, container, and service accounts.
    IF v_name LIKE 'C##%' OR v_name LIKE 'RDS%' OR v_name LIKE 'ORA%'
       OR v_name LIKE 'SVC\_%' ESCAPE '\' OR v_name LIKE 'APEX%' THEN
      RETURN 1;
    END IF;
    -- Any account holding DBA or SYSDBA is out of scope for the helpdesk.
    FOR r IN (SELECT 1 FROM dba_role_privs
               WHERE grantee = v_name AND granted_role IN ('DBA','PDB_DBA')) LOOP
      RETURN 1;
    END LOOP;
    RETURN 0;
  END is_protected;

  ----------------------------------------------------------------------------
  -- Shared validation. Every mutating procedure calls this first.
  ----------------------------------------------------------------------------
  PROCEDURE validate(p_account VARCHAR2) IS
    v_count NUMBER;
  BEGIN
    -- SIMPLE_SQL_NAME raises if the value is not a legal unquoted identifier,
    -- which closes the injection path before any concatenation happens.
    IF DBMS_ASSERT.SIMPLE_SQL_NAME(p_account) IS NULL THEN
      RAISE_APPLICATION_ERROR(-20005, 'invalid account name');
    END IF;
    IF LENGTH(p_account) < 3 OR LENGTH(p_account) > 30 THEN
      RAISE_APPLICATION_ERROR(-20005, 'account name length out of range');
    END IF;
    IF is_protected(p_account) = 1 THEN
      RAISE_APPLICATION_ERROR(-20001,
        'account ' || p_account || ' is protected and cannot be managed by the portal');
    END IF;
    SELECT COUNT(*) INTO v_count FROM dba_users WHERE username = UPPER(p_account);
    IF v_count = 0 THEN
      RAISE_APPLICATION_ERROR(-20002, 'account ' || p_account || ' does not exist');
    END IF;
  END validate;

  FUNCTION get_status(p_account VARCHAR2) RETURN VARCHAR2 IS
    v_status VARCHAR2(32);
  BEGIN
    SELECT account_status INTO v_status
      FROM dba_users WHERE username = UPPER(p_account);
    RETURN CASE WHEN v_status LIKE '%LOCKED%' THEN 'locked' ELSE 'unlocked' END;
  EXCEPTION
    WHEN NO_DATA_FOUND THEN
      RAISE_APPLICATION_ERROR(-20002, 'account ' || p_account || ' does not exist');
  END get_status;

  FUNCTION lock_account(p_account VARCHAR2) RETURN VARCHAR2 IS
    v_before VARCHAR2(32);
  BEGIN
    validate(p_account);
    v_before := get_status(p_account);
    EXECUTE IMMEDIATE 'ALTER USER ' || DBMS_ASSERT.SIMPLE_SQL_NAME(p_account)
                      || ' ACCOUNT LOCK';
    -- Read back rather than assume. The portal reports verified state.
    RETURN '{"account":"' || UPPER(p_account) || '","before":"' || v_before
           || '","after":"' || get_status(p_account) || '"}';
  END lock_account;

  FUNCTION unlock_account(p_account VARCHAR2) RETURN VARCHAR2 IS
    v_before VARCHAR2(32);
  BEGIN
    validate(p_account);
    v_before := get_status(p_account);
    EXECUTE IMMEDIATE 'ALTER USER ' || DBMS_ASSERT.SIMPLE_SQL_NAME(p_account)
                      || ' ACCOUNT UNLOCK';
    RETURN '{"account":"' || UPPER(p_account) || '","before":"' || v_before
           || '","after":"' || get_status(p_account) || '"}';
  END unlock_account;

  FUNCTION resolve_role(p_catalogue_name VARCHAR2) RETURN VARCHAR2 IS
    v_role VARCHAR2(30);
  BEGIN
    SELECT db_role INTO v_role
      FROM dba_portal.role_catalogue
     WHERE catalogue_name = p_catalogue_name AND is_read_only = 'Y';
    RETURN v_role;
  EXCEPTION
    WHEN NO_DATA_FOUND THEN
      RAISE_APPLICATION_ERROR(-20003,
        'role ' || p_catalogue_name || ' is not in the catalogue for this database');
  END resolve_role;

  FUNCTION grant_role(p_account VARCHAR2, p_catalogue_name VARCHAR2)
    RETURN VARCHAR2 IS
    v_role VARCHAR2(30);
  BEGIN
    validate(p_account);
    v_role := resolve_role(p_catalogue_name);
    EXECUTE IMMEDIATE 'GRANT ' || DBMS_ASSERT.SIMPLE_SQL_NAME(v_role)
                      || ' TO ' || DBMS_ASSERT.SIMPLE_SQL_NAME(p_account);
    RETURN '{"account":"' || UPPER(p_account) || '","granted":"' || v_role || '"}';
  END grant_role;

  FUNCTION revoke_role(p_account VARCHAR2, p_catalogue_name VARCHAR2)
    RETURN VARCHAR2 IS
    v_role VARCHAR2(30);
  BEGIN
    validate(p_account);
    v_role := resolve_role(p_catalogue_name);
    EXECUTE IMMEDIATE 'REVOKE ' || DBMS_ASSERT.SIMPLE_SQL_NAME(v_role)
                      || ' FROM ' || DBMS_ASSERT.SIMPLE_SQL_NAME(p_account);
    RETURN '{"account":"' || UPPER(p_account) || '","revoked":"' || v_role || '"}';
  END revoke_role;

  ----------------------------------------------------------------------------
  -- Policy: minimum 8 characters, characters from at least 3 of 4 classes.
  -- Checked here as well as in the UI, because the UI is not a control.
  ----------------------------------------------------------------------------
  PROCEDURE check_policy(p_password VARCHAR2) IS
    v_classes NUMBER := 0;
  BEGIN
    IF p_password IS NULL OR LENGTH(p_password) < 8 THEN
      RAISE_APPLICATION_ERROR(-20004, 'password must be at least 8 characters');
    END IF;
    IF REGEXP_LIKE(p_password, '[A-Z]')          THEN v_classes := v_classes + 1; END IF;
    IF REGEXP_LIKE(p_password, '[a-z]')          THEN v_classes := v_classes + 1; END IF;
    IF REGEXP_LIKE(p_password, '[0-9]')          THEN v_classes := v_classes + 1; END IF;
    IF REGEXP_LIKE(p_password, '[^A-Za-z0-9]')   THEN v_classes := v_classes + 1; END IF;
    IF v_classes < 3 THEN
      RAISE_APPLICATION_ERROR(-20004,
        'password must contain characters from at least 3 of the 4 classes');
    END IF;
    -- A double quote would break out of the quoted identifier below.
    IF INSTR(p_password, '"') > 0 THEN
      RAISE_APPLICATION_ERROR(-20004, 'password must not contain a double quote');
    END IF;
  END check_policy;

  FUNCTION reset_password(p_account VARCHAR2, p_password VARCHAR2)
    RETURN VARCHAR2 IS
  BEGIN
    validate(p_account);
    check_policy(p_password);
    -- PASSWORD EXPIRE forces the user to choose a new one at next login.
    -- Oracle supports this; Aurora PostgreSQL and Redshift do not.
    EXECUTE IMMEDIATE 'ALTER USER ' || DBMS_ASSERT.SIMPLE_SQL_NAME(p_account)
                      || ' IDENTIFIED BY "' || p_password || '" PASSWORD EXPIRE';
    -- A reset on a locked account leaves it locked. Unlock is a separate action.
    RETURN '{"account":"' || UPPER(p_account)
           || '","after":"temporary, must change at next login","status":"'
           || get_status(p_account) || '"}';
  END reset_password;

END account_admin;
/

SHOW ERRORS PACKAGE BODY dba_portal.account_admin

PROMPT ============ 6. Portal service account ============

-- This is the identity the adapter Lambda uses. It holds EXECUTE and nothing else.
DECLARE
  v_count NUMBER;
BEGIN
  SELECT COUNT(*) INTO v_count FROM dba_users WHERE username = 'DBA_PORTAL_SVC';
  IF v_count = 0 THEN
    EXECUTE IMMEDIATE q'[CREATE USER dba_portal_svc
                         IDENTIFIED BY "DevOnly!2345#Svc"]';
  END IF;
END;
/

GRANT CREATE SESSION TO dba_portal_svc;
GRANT EXECUTE ON dba_portal.account_admin TO dba_portal_svc;

-- Deliberately NOT granted: ALTER USER, GRANT ANY ROLE, DBA, SELECT ANY TABLE.
-- If any of these appear on this account, the design has been broken.

PROMPT ============ 7. Verification ============

SELECT username, account_status FROM dba_users
 WHERE username IN ('SPATEL','DKHAN','DBA_PORTAL','DBA_PORTAL_SVC') ORDER BY username;

SELECT grantee, granted_role FROM dba_role_privs
 WHERE grantee IN ('SPATEL','DKHAN') ORDER BY grantee, granted_role;

SELECT catalogue_name, db_role, ttl_hours FROM dba_portal.role_catalogue
 ORDER BY catalogue_name;

-- The service account must hold no system privileges beyond CREATE SESSION.
SELECT privilege FROM dba_sys_privs WHERE grantee = 'DBA_PORTAL_SVC';

PROMPT ============ 8. Negative tests — all of these MUST fail ============

-- Run each individually as DBA_PORTAL_SVC. Any that succeeds is a broken boundary.
--
--   SELECT dba_portal.account_admin.lock_account('SYS')      FROM dual;  -- ORA-20001
--   SELECT dba_portal.account_admin.lock_account('SYSTEM')   FROM dual;  -- ORA-20001
--   SELECT dba_portal.account_admin.lock_account('RDSADMIN') FROM dual;  -- ORA-20001
--   SELECT dba_portal.account_admin.lock_account('NOBODY')   FROM dual;  -- ORA-20002
--   SELECT dba_portal.account_admin.grant_role('SPATEL','DBA') FROM dual; -- ORA-20003
--   SELECT dba_portal.account_admin.reset_password('SPATEL','short') FROM dual; -- ORA-20004
--   SELECT dba_portal.account_admin.reset_password('SPATEL','alllowercase') FROM dual; -- ORA-20004
--
-- THE KEY ASSERTION. Connected as dba_portal_svc:
--   ALTER USER spatel ACCOUNT LOCK;     -- must fail: ORA-01031 insufficient privileges
-- If that succeeds, the service account holds raw privilege and the stored-procedure
-- boundary is decorative. Stop and fix before continuing.

PROMPT ============ 9. PROD ONLY — reproduce the demo locked states ============

-- Skip this section on ora-dev-01 and ora-test-01.
-- Uses the procedures themselves, which also proves they work end to end.
--
--   SET SERVEROUTPUT ON
--   DECLARE v_result VARCHAR2(400);
--   BEGIN
--     v_result := dba_portal.account_admin.grant_role('SPATEL','Finance_ReadOnly');
--     DBMS_OUTPUT.PUT_LINE(v_result);
--     v_result := dba_portal.account_admin.grant_role('DKHAN','Finance_ReadOnly');
--     DBMS_OUTPUT.PUT_LINE(v_result);
--     v_result := dba_portal.account_admin.lock_account('SPATEL');
--     DBMS_OUTPUT.PUT_LINE(v_result);
--   END;
--   /

PROMPT ============ Cleanup (commented) ============
-- DROP PACKAGE dba_portal.account_admin;
-- DROP TABLE dba_portal.role_catalogue PURGE;
-- DROP USER dba_portal_svc;
-- DROP USER dba_portal CASCADE;
-- DROP USER spatel CASCADE;
-- DROP USER dkhan CASCADE;
-- DROP ROLE hr_ro_role;
-- DROP ROLE fin_ro_role;
