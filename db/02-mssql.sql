--------------------------------------------------------------------------------
-- DB Account Admin Portal — SQL Server 2022 on EC2 Windows
--
-- Run as sysadmin against EACH environment: mssql-dev-01, mssql-test-01,
-- mssql-prod-01
--   sqlcmd -S mssql-dev-01 -d appdb -b -i 02-mssql.sql
--
-- -b matters: without it, sqlcmd exits 0 even when the script failed, and your
-- pipeline reports a green deploy on a broken database.
--
-- THE HARD PART on SQL Server: ALTER LOGIN is a SERVER-level action but the
-- procedures live in a DATABASE. Crossing that boundary needs either
-- TRUSTWORTHY ON (a documented privilege-escalation path — do not use it) or
-- module signing with a certificate. Section 6 does the signing properly.
--------------------------------------------------------------------------------

SET NOCOUNT ON;
GO

PRINT '============ 1. Demo accounts ============';
GO

-- spatel exists on all five platforms in all three environments.
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = 'spatel')
    CREATE LOGIN spatel WITH PASSWORD = 'DevOnly!2345',
                             CHECK_POLICY = ON, CHECK_EXPIRATION = OFF;
GO
IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = 'spatel')
    CREATE USER spatel FOR LOGIN spatel;
GO

-- The protected service account the demo shows as unmanageable.
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = 'svc_orderapi')
    CREATE LOGIN svc_orderapi WITH PASSWORD = 'DevOnly!2345#Svc', CHECK_POLICY = ON;
GO
IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = 'svc_orderapi')
    CREATE USER svc_orderapi FOR LOGIN svc_orderapi;
GO

PRINT '============ 2. Business roles ============';
GO

-- SQL Server ships db_datareader, which is what the catalogue maps to. Creating
-- a named wrapper role makes the intent explicit and keeps the catalogue honest.
IF NOT EXISTS (SELECT 1 FROM sys.database_principals
               WHERE name = 'hr_readonly' AND type = 'R')
    CREATE ROLE hr_readonly;
GO
IF NOT EXISTS (SELECT 1 FROM sys.database_principals
               WHERE name = 'fin_readonly' AND type = 'R')
    CREATE ROLE fin_readonly;
GO

-- Read-only, and nothing more. Explicitly deny write so a future grant elsewhere
-- cannot quietly widen these.
ALTER ROLE db_datareader ADD MEMBER hr_readonly;
ALTER ROLE db_datareader ADD MEMBER fin_readonly;
GO
DENY INSERT, UPDATE, DELETE, EXECUTE TO hr_readonly;
DENY INSERT, UPDATE, DELETE, EXECUTE TO fin_readonly;
GO

PRINT '============ 3. dba schema and role catalogue ============';
GO

IF SCHEMA_ID('dba') IS NULL EXEC('CREATE SCHEMA dba');
GO

IF OBJECT_ID('dba.role_catalogue') IS NULL
BEGIN
    CREATE TABLE dba.role_catalogue (
        catalogue_name  SYSNAME       NOT NULL PRIMARY KEY,
        db_role         SYSNAME       NOT NULL,
        is_read_only    BIT           NOT NULL CONSTRAINT ck_rc_ro CHECK (is_read_only = 1),
        ttl_hours       INT           NULL,
        owner_team      NVARCHAR(64)  NOT NULL,
        description     NVARCHAR(400) NULL
    );
END
GO

MERGE dba.role_catalogue AS t
USING (VALUES
        (N'HR_Reporting_ReadOnly', N'hr_readonly',  720, N'DBA team',
         N'Read-only access to HR reporting schemas and views.'),
        (N'Finance_ReadOnly',      N'fin_readonly', 720, N'DBA team',
         N'Read-only access to the finance ledger schemas.')
      ) AS s (catalogue_name, db_role, ttl_hours, owner_team, description)
ON t.catalogue_name = s.catalogue_name
WHEN MATCHED THEN
    UPDATE SET db_role = s.db_role, ttl_hours = s.ttl_hours,
               owner_team = s.owner_team, description = s.description
WHEN NOT MATCHED THEN
    INSERT (catalogue_name, db_role, is_read_only, ttl_hours, owner_team, description)
    VALUES (s.catalogue_name, s.db_role, 1, s.ttl_hours, s.owner_team, s.description);
GO

PRINT '============ 4. Deny-list ============';
GO

-- Enforced inside the database, where the application cannot reach it.
CREATE OR ALTER FUNCTION dba.is_protected (@account SYSNAME)
RETURNS BIT
WITH SCHEMABINDING
AS
BEGIN
    DECLARE @n NVARCHAR(128) = LOWER(LTRIM(RTRIM(@account)));

    IF @n IN (N'sa', N'public', N'guest', N'dba_portal_svc', N'portal_cert_login')
        RETURN 1;

    -- Platform-maintained and Windows principals.
    IF @n LIKE N'##%'            -- ##MS_PolicyEventProcessingLogin## etc.
       OR @n LIKE N'nt authority\%'
       OR @n LIKE N'nt service\%'
       OR @n LIKE N'builtin\%'
       OR @n LIKE N'svc!_%' ESCAPE N'!'   -- application service accounts
        RETURN 1;

    RETURN 0;
END
GO

-- Any account holding sysadmin is out of scope regardless of its name. Kept
-- separate from is_protected because SCHEMABINDING forbids catalogue access.
CREATE OR ALTER FUNCTION dba.is_privileged (@account SYSNAME)
RETURNS BIT
AS
BEGIN
    IF EXISTS (
        SELECT 1
        FROM sys.server_role_members rm
        JOIN sys.server_principals r ON r.principal_id = rm.role_principal_id
        JOIN sys.server_principals m ON m.principal_id = rm.member_principal_id
        WHERE m.name = @account
          AND r.name IN (N'sysadmin', N'securityadmin', N'serveradmin')
    )
        RETURN 1;
    RETURN 0;
END
GO

PRINT '============ 5. Procedures — the privilege boundary ============';
GO

-- Shared validation. Raises rather than returning a code, so a caller cannot
-- ignore the result.
CREATE OR ALTER PROCEDURE dba.validate_account @account SYSNAME
AS
BEGIN
    SET NOCOUNT ON;

    IF @account IS NULL OR LEN(@account) < 3 OR LEN(@account) > 64
        THROW 50005, 'account name length out of range', 1;

    -- Strict allow-list on the name. Everything else is rejected before any
    -- dynamic SQL is built.
    IF @account LIKE N'%[^a-zA-Z0-9_.-]%'
        THROW 50005, 'account name contains disallowed characters', 1;

    IF dba.is_protected(@account) = 1
        THROW 50001, 'account is protected and cannot be managed by the portal', 1;

    IF dba.is_privileged(@account) = 1
        THROW 50001, 'account holds a privileged server role and is out of scope', 1;

    IF NOT EXISTS (SELECT 1 FROM sys.server_principals
                   WHERE name = @account AND type IN ('S','U','G'))
        THROW 50002, 'account does not exist', 1;
END
GO

CREATE OR ALTER PROCEDURE dba.get_status @account SYSNAME
AS
BEGIN
    SET NOCOUNT ON;
    SELECT name AS account,
           CASE WHEN is_disabled = 1 THEN 'locked' ELSE 'unlocked' END AS status,
           CAST(LOGINPROPERTY(name, 'IsLocked')  AS INT) AS policy_locked_out,
           CAST(LOGINPROPERTY(name, 'IsExpired') AS INT) AS password_expired,
           CAST(LOGINPROPERTY(name, 'IsMustChange') AS INT) AS must_change
    FROM sys.sql_logins
    WHERE name = @account;
END
GO

CREATE OR ALTER PROCEDURE dba.lock_account @account SYSNAME
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    EXEC dba.validate_account @account;

    DECLARE @before NVARCHAR(16) =
        (SELECT CASE WHEN is_disabled = 1 THEN 'locked' ELSE 'unlocked' END
         FROM sys.sql_logins WHERE name = @account);

    DECLARE @sql NVARCHAR(500) = N'ALTER LOGIN ' + QUOTENAME(@account) + N' DISABLE';
    EXEC sp_executesql @sql;

    -- Read back rather than assume success.
    SELECT @account AS account, @before AS [before],
           (SELECT CASE WHEN is_disabled = 1 THEN 'locked' ELSE 'unlocked' END
            FROM sys.sql_logins WHERE name = @account) AS [after];
END
GO

CREATE OR ALTER PROCEDURE dba.unlock_account @account SYSNAME
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    EXEC dba.validate_account @account;

    DECLARE @before NVARCHAR(16) =
        (SELECT CASE WHEN is_disabled = 1 THEN 'locked' ELSE 'unlocked' END
         FROM sys.sql_logins WHERE name = @account);

    DECLARE @sql NVARCHAR(500) = N'ALTER LOGIN ' + QUOTENAME(@account) + N' ENABLE';
    EXEC sp_executesql @sql;

    SELECT @account AS account, @before AS [before],
           (SELECT CASE WHEN is_disabled = 1 THEN 'locked' ELSE 'unlocked' END
            FROM sys.sql_logins WHERE name = @account) AS [after];
END
GO

CREATE OR ALTER PROCEDURE dba.grant_role
    @account SYSNAME, @catalogue_name SYSNAME
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    EXEC dba.validate_account @account;

    DECLARE @role SYSNAME = (SELECT db_role FROM dba.role_catalogue
                             WHERE catalogue_name = @catalogue_name
                               AND is_read_only = 1);
    IF @role IS NULL
        THROW 50003, 'role is not in the catalogue for this database', 1;

    -- The login must have a database user before it can hold a database role.
    IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = @account)
    BEGIN
        DECLARE @mk NVARCHAR(500) =
            N'CREATE USER ' + QUOTENAME(@account) + N' FOR LOGIN ' + QUOTENAME(@account);
        EXEC sp_executesql @mk;
    END

    DECLARE @sql NVARCHAR(500) =
        N'ALTER ROLE ' + QUOTENAME(@role) + N' ADD MEMBER ' + QUOTENAME(@account);
    EXEC sp_executesql @sql;

    SELECT @account AS account, @role AS granted;
END
GO

CREATE OR ALTER PROCEDURE dba.revoke_role
    @account SYSNAME, @catalogue_name SYSNAME
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    EXEC dba.validate_account @account;

    DECLARE @role SYSNAME = (SELECT db_role FROM dba.role_catalogue
                             WHERE catalogue_name = @catalogue_name);
    IF @role IS NULL
        THROW 50003, 'role is not in the catalogue for this database', 1;

    DECLARE @sql NVARCHAR(500) =
        N'ALTER ROLE ' + QUOTENAME(@role) + N' DROP MEMBER ' + QUOTENAME(@account);
    EXEC sp_executesql @sql;

    SELECT @account AS account, @role AS revoked;
END
GO

-- Policy: at least 8 characters, from at least 3 of the 4 character classes.
CREATE OR ALTER FUNCTION dba.password_class_count (@password NVARCHAR(128))
RETURNS INT
AS
BEGIN
    DECLARE @c INT = 0;
    IF @password COLLATE Latin1_General_BIN2 LIKE N'%[A-Z]%' SET @c = @c + 1;
    IF @password COLLATE Latin1_General_BIN2 LIKE N'%[a-z]%' SET @c = @c + 1;
    IF @password LIKE N'%[0-9]%'                             SET @c = @c + 1;
    IF @password LIKE N'%[^a-zA-Z0-9]%'                      SET @c = @c + 1;
    RETURN @c;
END
GO

CREATE OR ALTER PROCEDURE dba.reset_password
    @account SYSNAME, @password NVARCHAR(128), @must_change BIT = 1
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    EXEC dba.validate_account @account;

    IF @password IS NULL OR LEN(@password) < 8
        THROW 50004, 'password must be at least 8 characters', 1;
    IF dba.password_class_count(@password) < 3
        THROW 50004, 'password must contain characters from at least 3 of the 4 classes', 1;
    IF CHARINDEX(N'''', @password) > 0
        THROW 50004, 'password must not contain a single quote', 1;

    -- MUST_CHANGE requires CHECK_EXPIRATION ON, which in turn requires
    -- CHECK_POLICY ON. SQL Server supports forcing a change at next login;
    -- Aurora PostgreSQL and Redshift do not.
    DECLARE @sql NVARCHAR(1000) =
        N'ALTER LOGIN ' + QUOTENAME(@account) +
        N' WITH PASSWORD = N''' + REPLACE(@password, N'''', N'''''') + N'''' +
        CASE WHEN @must_change = 1
             THEN N' MUST_CHANGE, CHECK_POLICY = ON, CHECK_EXPIRATION = ON'
             ELSE N'' END;
    EXEC sp_executesql @sql;

    SELECT @account AS account,
           CASE WHEN @must_change = 1
                THEN 'temporary, must change at next login'
                ELSE 'temporary password set' END AS [after];
END
GO

PRINT '============ 6. Module signing (instead of TRUSTWORTHY) ============';
GO

-- EXECUTE AS OWNER gives the procedure the owner's DATABASE rights. ALTER LOGIN
-- is a SERVER right, so the procedures above will still fail for a non-privileged
-- caller until the modules are signed and the certificate login is granted
-- ALTER ANY LOGIN.
--
-- The alternative, ALTER DATABASE appdb SET TRUSTWORTHY ON, is a well-known
-- escalation path: any db_owner could then escalate to sysadmin. Do not use it.
--
-- This section needs filesystem access on the SQL Server host, so it is left
-- commented for a DBA to run deliberately. Confirm the path is writable by the
-- SQL Server service account.
/*
-- 6a. Certificate in the application database
IF NOT EXISTS (SELECT 1 FROM sys.certificates WHERE name = 'PortalModuleCert')
    CREATE CERTIFICATE PortalModuleCert
        ENCRYPTION BY PASSWORD = 'DevOnly!2345#Cert'
        WITH SUBJECT = 'DB Account Portal module signing',
             EXPIRY_DATE = '2030-12-31';
GO

-- 6b. Sign each module that performs a server-level action
ADD SIGNATURE TO dba.lock_account     BY CERTIFICATE PortalModuleCert
    WITH PASSWORD = 'DevOnly!2345#Cert';
ADD SIGNATURE TO dba.unlock_account   BY CERTIFICATE PortalModuleCert
    WITH PASSWORD = 'DevOnly!2345#Cert';
ADD SIGNATURE TO dba.reset_password   BY CERTIFICATE PortalModuleCert
    WITH PASSWORD = 'DevOnly!2345#Cert';
GO

-- 6c. Export the public key only
BACKUP CERTIFICATE PortalModuleCert
    TO FILE = 'C:\SQLCerts\PortalModuleCert.cer';
GO

-- 6d. Import into master and derive a login from it
USE master;
GO
IF NOT EXISTS (SELECT 1 FROM sys.certificates WHERE name = 'PortalModuleCert')
    CREATE CERTIFICATE PortalModuleCert
        FROM FILE = 'C:\SQLCerts\PortalModuleCert.cer';
GO
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = 'portal_cert_login')
    CREATE LOGIN portal_cert_login FROM CERTIFICATE PortalModuleCert;
GO

-- 6e. The ONLY place ALTER ANY LOGIN is granted: a login that cannot be used to
--     connect, usable only by the signed modules above.
GRANT ALTER ANY LOGIN TO portal_cert_login;
GO
USE appdb;
GO

-- NOTE: re-signing is required after ANY change to a signed procedure. ALTER
-- PROCEDURE drops the signature silently, which will surface as a permissions
-- error after a deploy. Add a pipeline step that re-signs and verifies.
*/
GO

PRINT '============ 7. Portal service account ============';
GO

USE master;
GO
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = 'dba_portal_svc')
    CREATE LOGIN dba_portal_svc WITH PASSWORD = 'DevOnly!2345#Svc',
                                     CHECK_POLICY = ON;
GO
USE appdb;
GO
IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = 'dba_portal_svc')
    CREATE USER dba_portal_svc FOR LOGIN dba_portal_svc;
GO

GRANT EXECUTE ON dba.lock_account    TO dba_portal_svc;
GRANT EXECUTE ON dba.unlock_account  TO dba_portal_svc;
GRANT EXECUTE ON dba.grant_role      TO dba_portal_svc;
GRANT EXECUTE ON dba.revoke_role     TO dba_portal_svc;
GRANT EXECUTE ON dba.reset_password  TO dba_portal_svc;
GRANT EXECUTE ON dba.get_status      TO dba_portal_svc;
GRANT SELECT  ON dba.role_catalogue  TO dba_portal_svc;
GO

-- Deliberately NOT granted: ALTER ANY LOGIN, db_owner, securityadmin, sysadmin,
-- CONTROL SERVER. If any appear here, the design has been broken.

PRINT '============ 8. Verification ============';
GO

SELECT name, is_disabled FROM sys.sql_logins
 WHERE name IN ('spatel','svc_orderapi','dba_portal_svc','sa') ORDER BY name;

SELECT r.name AS role_name, m.name AS member_name
FROM sys.database_role_members rm
JOIN sys.database_principals r ON r.principal_id = rm.role_principal_id
JOIN sys.database_principals m ON m.principal_id = rm.member_principal_id
WHERE m.name IN ('spatel','hr_readonly','fin_readonly')
ORDER BY m.name, r.name;

SELECT catalogue_name, db_role, ttl_hours FROM dba.role_catalogue
ORDER BY catalogue_name;

-- The service account must hold no server-level permissions beyond CONNECT.
SELECT pe.permission_name, pe.state_desc
FROM sys.server_permissions pe
JOIN sys.server_principals pr ON pr.principal_id = pe.grantee_principal_id
WHERE pr.name = 'dba_portal_svc';
GO

PRINT '============ 9. Negative tests — all MUST fail ============';
GO

-- Run each individually while connected AS dba_portal_svc.
--   EXEC dba.lock_account @account = 'sa';              -- 50001 protected
--   EXEC dba.lock_account @account = 'svc_orderapi';    -- 50001 protected
--   EXEC dba.lock_account @account = 'nobody';          -- 50002 does not exist
--   EXEC dba.grant_role   @account = 'spatel', @catalogue_name = 'db_owner';  -- 50003
--   EXEC dba.reset_password @account = 'spatel', @password = 'short';         -- 50004
--   EXEC dba.reset_password @account = 'spatel', @password = 'alllowercase';  -- 50004
--   EXEC dba.lock_account @account = 'spatel]; DROP LOGIN svc_orderapi; --';  -- 50005
--
-- THE KEY ASSERTION. Connected as dba_portal_svc:
--   ALTER LOGIN spatel DISABLE;   -- must fail: permission denied
-- If that succeeds, the service account holds raw privilege and the boundary is
-- decorative. Stop and fix.
--
-- Residual risk worth recording: a Windows local administrator on this host can
-- always escalate into SQL Server. That is detective, not preventive — enable
-- SQL Audit on sysadmin role changes and ship the log off-host.
GO

PRINT '============ 10. PROD ONLY — reproduce the demo state ============';
GO

-- Skip on mssql-dev-01 and mssql-test-01.
--   EXEC dba.grant_role   @account = 'spatel', @catalogue_name = 'Finance_ReadOnly';
--   EXEC dba.lock_account @account = 'spatel';
--   ALTER LOGIN svc_orderapi DISABLE;   -- demo shows 'sa' locked; mirror as needed
GO

PRINT '============ Cleanup (commented) ============';
-- DROP PROCEDURE dba.lock_account, dba.unlock_account, dba.grant_role,
--                dba.revoke_role, dba.reset_password, dba.get_status,
--                dba.validate_account;
-- DROP FUNCTION dba.is_protected, dba.is_privileged, dba.password_class_count;
-- DROP TABLE dba.role_catalogue;
-- DROP USER spatel; DROP USER svc_orderapi; DROP USER dba_portal_svc;
-- DROP LOGIN spatel; DROP LOGIN svc_orderapi; DROP LOGIN dba_portal_svc;
-- DROP ROLE hr_readonly; DROP ROLE fin_readonly;
GO
