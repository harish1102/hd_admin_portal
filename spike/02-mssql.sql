-- Phase 0 spike: SQL Server on EC2
-- DEV ONLY. Synthetic accounts only. Do not run against production.
--
-- Run as a sysadmin:
--   sqlcmd -S <host> -d <db> -b -i 02-mssql.sql
--   (-b makes sqlcmd exit non-zero on error. Without it a failed script reports success.)
--
-- KEY DISTINCTION this script verifies:
--   LOGIN  = server-level principal, where enable/disable happens
--   USER   = database-level principal, where role membership happens
-- These are different objects. The adapter must handle both.

SET NOCOUNT ON;
GO

-- ---------------------------------------------------------------------------
-- 1. Setup
-- ---------------------------------------------------------------------------
IF EXISTS (SELECT 1 FROM sys.server_principals WHERE name = 't_user_001')
    DROP LOGIN t_user_001;
IF EXISTS (SELECT 1 FROM sys.server_principals WHERE name = 't_user_002')
    DROP LOGIN t_user_002;
GO

CREATE LOGIN t_user_001 WITH PASSWORD = 'DevOnly!2345', CHECK_POLICY = ON;
CREATE LOGIN t_user_002 WITH PASSWORD = 'DevOnly!2345', CHECK_POLICY = ON;
GO

CREATE USER t_user_001 FOR LOGIN t_user_001;
CREATE USER t_user_002 FOR LOGIN t_user_002;
GO

-- ---------------------------------------------------------------------------
-- 2. Verify the disable mechanic
-- ---------------------------------------------------------------------------
SELECT name, is_disabled FROM sys.sql_logins WHERE name = 't_user_001';   -- expect 0
GO
ALTER LOGIN t_user_001 DISABLE;
SELECT name, is_disabled FROM sys.sql_logins WHERE name = 't_user_001';   -- expect 1
GO
ALTER LOGIN t_user_001 ENABLE;
SELECT name, is_disabled FROM sys.sql_logins WHERE name = 't_user_001';   -- expect 0
GO

-- FINDING TO RECORD: policy lockout (too many bad passwords) is NOT the same state as DISABLE.
-- is_locked_out in LOGINPROPERTY reflects policy lockout, and clearing it historically required
-- setting the password with UNLOCK. Verify how your instance behaves, because helpdesk will call
-- both situations "locked" and the portal must handle whichever is real.
SELECT name,
       is_disabled,
       LOGINPROPERTY(name, 'IsLocked')  AS is_locked_out,
       LOGINPROPERTY(name, 'IsExpired') AS is_expired,
       LOGINPROPERTY(name, 'IsMustChange') AS must_change
FROM sys.sql_logins WHERE name LIKE 't_user_%';
GO

-- ---------------------------------------------------------------------------
-- 3. Verify the grant mechanic (database level, not server level)
-- ---------------------------------------------------------------------------
ALTER ROLE db_datareader ADD MEMBER t_user_001;
GO
SELECT r.name AS role_name, m.name AS member_name
FROM sys.database_role_members rm
JOIN sys.database_principals r ON r.principal_id = rm.role_principal_id
JOIN sys.database_principals m ON m.principal_id = rm.member_principal_id
WHERE m.name = 't_user_001';                        -- expect db_datareader
GO
ALTER ROLE db_datareader DROP MEMBER t_user_001;
GO

-- ---------------------------------------------------------------------------
-- 4. The privilege boundary
--    ALTER ANY LOGIN is unbounded — it covers 'sa' too. So the portal's account must NOT have it.
--    Instead: a procedure with EXECUTE AS OWNER, and EXECUTE granted to the portal account.
-- ---------------------------------------------------------------------------
IF SCHEMA_ID('dba') IS NULL EXEC('CREATE SCHEMA dba');
GO

CREATE OR ALTER FUNCTION dba.is_protected(@account SYSNAME)
RETURNS BIT
AS
BEGIN
    IF LOWER(@account) IN ('sa','##ms_policyeventprocessinglogin##','##ms_policytsqlexecutionlogin##',
                           'app_service','portal_service','nt authority\system')
        RETURN 1;
    IF LOWER(@account) LIKE '##%' OR LOWER(@account) LIKE 'nt %' OR LOWER(@account) LIKE '%\%$'
        RETURN 1;
    RETURN 0;
END
GO

CREATE OR ALTER PROCEDURE dba.lock_account @account SYSNAME
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;

    IF @account IS NULL OR @account NOT LIKE '[a-zA-Z][a-zA-Z0-9_]%'
        OR LEN(@account) < 3 OR LEN(@account) > 64
    BEGIN
        THROW 50001, 'invalid account name format', 1;
    END

    IF dba.is_protected(@account) = 1
    BEGIN
        THROW 50002, 'account is protected and cannot be managed via the portal', 1;
    END

    DECLARE @before BIT = (SELECT is_disabled FROM sys.sql_logins WHERE name = @account);
    IF @before IS NULL
    BEGIN
        THROW 50003, 'account does not exist', 1;
    END

    -- QUOTENAME prevents injection; the name has already been pattern-validated above.
    DECLARE @sql NVARCHAR(400) = N'ALTER LOGIN ' + QUOTENAME(@account) + N' DISABLE';
    EXEC sp_executesql @sql;

    SELECT @account AS account,
           CASE @before WHEN 1 THEN 'locked' ELSE 'unlocked' END AS [before],
           'locked' AS [after];
END
GO

CREATE OR ALTER PROCEDURE dba.unlock_account @account SYSNAME
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;

    IF @account IS NULL OR @account NOT LIKE '[a-zA-Z][a-zA-Z0-9_]%'
        OR LEN(@account) < 3 OR LEN(@account) > 64
    BEGIN
        THROW 50001, 'invalid account name format', 1;
    END

    IF dba.is_protected(@account) = 1
    BEGIN
        THROW 50002, 'account is protected and cannot be managed via the portal', 1;
    END

    DECLARE @before BIT = (SELECT is_disabled FROM sys.sql_logins WHERE name = @account);
    IF @before IS NULL
    BEGIN
        THROW 50003, 'account does not exist', 1;
    END

    DECLARE @sql NVARCHAR(400) = N'ALTER LOGIN ' + QUOTENAME(@account) + N' ENABLE';
    EXEC sp_executesql @sql;

    SELECT @account AS account,
           CASE @before WHEN 1 THEN 'locked' ELSE 'unlocked' END AS [before],
           'unlocked' AS [after];
END
GO

-- ---------------------------------------------------------------------------
-- 5. Verify the procedures behave
-- ---------------------------------------------------------------------------
EXEC dba.lock_account @account = 't_user_001';
SELECT name, is_disabled FROM sys.sql_logins WHERE name = 't_user_001';   -- expect 1
EXEC dba.unlock_account @account = 't_user_001';
GO

-- These MUST all fail. Run individually.
--   EXEC dba.lock_account @account = 'sa';              -- protected
--   EXEC dba.lock_account @account = 'app_service';     -- protected
--   EXEC dba.lock_account @account = 'no_such_user';    -- does not exist
--   EXEC dba.lock_account @account = 't_user_001]; DROP LOGIN t_user_002; --';  -- invalid format
GO

-- ---------------------------------------------------------------------------
-- 6. Verify the portal's service account is correctly constrained
-- ---------------------------------------------------------------------------
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = 'portal_svc_test')
    CREATE LOGIN portal_svc_test WITH PASSWORD = 'DevOnly!2345';
IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = 'portal_svc_test')
    CREATE USER portal_svc_test FOR LOGIN portal_svc_test;
GO
GRANT EXECUTE ON dba.lock_account   TO portal_svc_test;
GRANT EXECUTE ON dba.unlock_account TO portal_svc_test;
GO

-- EXECUTE AS OWNER crossing from database to server scope needs either TRUSTWORTHY on the database
-- or module signing. TRUSTWORTHY is a known escalation risk and should NOT be used.
-- Expect the procedure to fail for portal_svc_test until the module is signed.
-- RECORD THE OUTCOME — this is the main unknown for SQL Server and may be the hardest part of the
-- whole spike. Preferred resolution: sign the procedure with a certificate, create a
-- certificate-derived login, and grant that login ALTER ANY LOGIN.
--
-- Reconnect AS portal_svc_test and confirm:
--   EXEC dba.lock_account @account = 't_user_002';   -- expect SUCCESS once signing is in place
--   ALTER LOGIN t_user_002 DISABLE;                  -- expect PERMISSION DENIED  <-- key assertion
--   EXEC dba.lock_account @account = 'sa';           -- expect error 50002

-- ---------------------------------------------------------------------------
-- 7. Cleanup
-- ---------------------------------------------------------------------------
-- DROP PROCEDURE dba.lock_account;
-- DROP PROCEDURE dba.unlock_account;
-- DROP FUNCTION  dba.is_protected;
-- DROP USER t_user_001; DROP USER t_user_002; DROP USER portal_svc_test;
-- DROP LOGIN t_user_001; DROP LOGIN t_user_002; DROP LOGIN portal_svc_test;
