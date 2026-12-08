-- ----------------------------------------------------------------------------
-- DB Account Admin Portal — Aurora MySQL 8.0 (Aurora v3)
--
-- Run as the Aurora master user against EACH environment:
-- amysql-dev-01, amysql-test-01, amysql-prod-01
--   mysql -h <endpoint> -u admin -p appdb < 04-aurora-mysql.sql
--
-- Requires MySQL 8.0. ACCOUNT LOCK / UNLOCK and CREATE ROLE do not exist in 5.7,
-- so on Aurora MySQL v2 none of this works and the adapter would need a
-- different approach entirely.
--
-- MySQL specifics worth knowing:
--  * Accounts are user@host pairs. 'spatel'@'%' and 'spatel'@'10.0.%' are
--    DIFFERENT accounts. The procedures below act on the '%' host and reject
--    anything else, because a portal that silently picks one of several hosts
--    is worse than one that refuses.
--  * The definer needs CREATE USER, which also covers DROP USER. That is why
--    the service account only ever gets EXECUTE.
-- ----------------------------------------------------------------------------

-- ============================================================== 1. roles
CREATE ROLE IF NOT EXISTS 'app_support_ro';
CREATE ROLE IF NOT EXISTS 'fin_readonly';

-- Read-only only. Change appdb to your application schema.
GRANT SELECT ON appdb.* TO 'app_support_ro';
GRANT SELECT ON appdb.* TO 'fin_readonly';

-- ============================================================== 2. owner
-- Owns the procedures and holds the privilege. The portal's service account
-- never holds CREATE USER.
CREATE USER IF NOT EXISTS 'dba_portal_owner'@'%'
  IDENTIFIED BY 'DevOnly!2345#Owner';

CREATE DATABASE IF NOT EXISTS dba_portal;

GRANT ALL PRIVILEGES ON dba_portal.* TO 'dba_portal_owner'@'%';

-- CREATE USER is unscoped: it covers every account including rdsadmin. Exactly
-- why is_protected lives inside the database.
GRANT CREATE USER ON *.* TO 'dba_portal_owner'@'%';
GRANT SELECT ON mysql.* TO 'dba_portal_owner'@'%';

-- Least privilege for role granting: admin option on the two specific roles,
-- not ROLE_ADMIN over everything.
GRANT 'app_support_ro' TO 'dba_portal_owner'@'%' WITH ADMIN OPTION;
GRANT 'fin_readonly'   TO 'dba_portal_owner'@'%' WITH ADMIN OPTION;

-- ============================================================== 3. catalogue
CREATE TABLE IF NOT EXISTS dba_portal.role_catalogue (
  catalogue_name VARCHAR(64)  NOT NULL PRIMARY KEY,
  db_role        VARCHAR(64)  NOT NULL,
  is_read_only   TINYINT(1)   NOT NULL DEFAULT 1,
  ttl_hours      INT          NULL,
  owner_team     VARCHAR(64)  NOT NULL,
  description    VARCHAR(400) NULL,
  CONSTRAINT ck_rc_readonly CHECK (is_read_only = 1)
) ENGINE=InnoDB;

INSERT INTO dba_portal.role_catalogue
  (catalogue_name, db_role, is_read_only, ttl_hours, owner_team, description)
VALUES
  ('App_Support_ReadOnly', 'app_support_ro', 1, 24, 'DBA team',
   'Read-only access used by application support during incidents.'),
  ('Finance_ReadOnly', 'fin_readonly', 1, 720, 'DBA team',
   'Read-only access to the finance ledger schemas.')
ON DUPLICATE KEY UPDATE
  db_role = VALUES(db_role),
  ttl_hours = VALUES(ttl_hours),
  owner_team = VALUES(owner_team),
  description = VALUES(description);

-- ============================================================== 4. accounts
-- spatel is on all five platforms in all three environments.
-- rthomas is the MySQL-side demo user. svc_orderapi is the protected one.
CREATE USER IF NOT EXISTS 'spatel'@'%'  IDENTIFIED BY 'DevOnly!2345';
CREATE USER IF NOT EXISTS 'rthomas'@'%' IDENTIFIED BY 'DevOnly!2345';
CREATE USER IF NOT EXISTS 'svc_orderapi'@'%' IDENTIFIED BY 'DevOnly!2345#Svc';

GRANT SELECT ON appdb.* TO 'spatel'@'%';
GRANT SELECT ON appdb.* TO 'rthomas'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE ON appdb.* TO 'svc_orderapi'@'%';

-- ============================================================== 5. boundary
DELIMITER $$

-- Deny-list, enforced inside the database where the application cannot reach it.
DROP FUNCTION IF EXISTS dba_portal.is_protected $$
CREATE DEFINER = 'dba_portal_owner'@'%'
FUNCTION dba_portal.is_protected(p_account VARCHAR(128))
RETURNS TINYINT(1)
DETERMINISTIC
SQL SECURITY INVOKER
BEGIN
  DECLARE v VARCHAR(128);
  SET v = LOWER(TRIM(p_account));

  IF v IN ('rdsadmin','admin','root','mysql.sys','mysql.session',
           'mysql.infoschema','rds_superuser_role','dba_portal_owner',
           'dba_portal_svc') THEN
    RETURN 1;
  END IF;

  -- Platform-maintained and application service accounts.
  IF v LIKE 'mysql.%' OR v LIKE 'rds%' OR v LIKE 'svc\_%' THEN
    RETURN 1;
  END IF;

  RETURN 0;
END $$

-- Accounts with broad privileges are out of scope regardless of name.
DROP FUNCTION IF EXISTS dba_portal.is_privileged $$
CREATE DEFINER = 'dba_portal_owner'@'%'
FUNCTION dba_portal.is_privileged(p_account VARCHAR(128))
RETURNS TINYINT(1)
READS SQL DATA
SQL SECURITY DEFINER
BEGIN
  DECLARE v_count INT DEFAULT 0;
  SELECT COUNT(*) INTO v_count
    FROM mysql.user
   WHERE user = p_account
     AND (Super_priv = 'Y' OR Create_user_priv = 'Y' OR Grant_priv = 'Y');
  RETURN IF(v_count > 0, 1, 0);
END $$

-- Shared validation. Called first by every mutating procedure.
DROP PROCEDURE IF EXISTS dba_portal.validate_account $$
CREATE DEFINER = 'dba_portal_owner'@'%'
PROCEDURE dba_portal.validate_account(IN p_account VARCHAR(128))
READS SQL DATA
SQL SECURITY DEFINER
BEGIN
  DECLARE v_count INT DEFAULT 0;

  -- Strict format check. Closes the injection path before any CONCAT below.
  IF p_account IS NULL
     OR CHAR_LENGTH(p_account) < 3
     OR CHAR_LENGTH(p_account) > 32
     OR p_account NOT REGEXP '^[a-z][a-z0-9_]*$' THEN
    SIGNAL SQLSTATE '45005'
      SET MESSAGE_TEXT = 'invalid account name format';
  END IF;

  IF dba_portal.is_protected(p_account) = 1 THEN
    SIGNAL SQLSTATE '45001'
      SET MESSAGE_TEXT = 'account is protected and cannot be managed by the portal';
  END IF;

  IF dba_portal.is_privileged(p_account) = 1 THEN
    SIGNAL SQLSTATE '45001'
      SET MESSAGE_TEXT = 'account holds privileged rights and is out of scope';
  END IF;

  -- Only the '%' host form is managed. Refusing is better than guessing which
  -- of several host entries the caller meant.
  SELECT COUNT(*) INTO v_count FROM mysql.user
   WHERE user = p_account AND host = '%';
  IF v_count = 0 THEN
    SIGNAL SQLSTATE '45002'
      SET MESSAGE_TEXT = 'account does not exist with host %';
  END IF;

  SELECT COUNT(*) INTO v_count FROM mysql.user WHERE user = p_account;
  IF v_count > 1 THEN
    SIGNAL SQLSTATE '45006'
      SET MESSAGE_TEXT = 'account exists for multiple hosts; handle manually';
  END IF;
END $$

DROP PROCEDURE IF EXISTS dba_portal.get_status $$
CREATE DEFINER = 'dba_portal_owner'@'%'
PROCEDURE dba_portal.get_status(IN p_account VARCHAR(128))
READS SQL DATA
SQL SECURITY DEFINER
BEGIN
  SELECT user AS account,
         host,
         IF(account_locked = 'Y', 'locked', 'unlocked') AS status,
         password_expired
    FROM mysql.user
   WHERE user = p_account AND host = '%';
END $$

DROP PROCEDURE IF EXISTS dba_portal.lock_account $$
CREATE DEFINER = 'dba_portal_owner'@'%'
PROCEDURE dba_portal.lock_account(IN p_account VARCHAR(128))
MODIFIES SQL DATA
SQL SECURITY DEFINER
BEGIN
  DECLARE v_before VARCHAR(16);

  CALL dba_portal.validate_account(p_account);

  SELECT IF(account_locked = 'Y', 'locked', 'unlocked') INTO v_before
    FROM mysql.user WHERE user = p_account AND host = '%';

  SET @sql = CONCAT('ALTER USER ', QUOTE(p_account), '@''%'' ACCOUNT LOCK');
  PREPARE stmt FROM @sql;
  EXECUTE stmt;
  DEALLOCATE PREPARE stmt;

  -- ACCOUNT LOCK blocks NEW connections only; existing sessions survive. Kill
  -- them so "locked" means what a helpdesk member and an auditor expect.
  SET @kill_list = NULL;
  SELECT GROUP_CONCAT(id) INTO @kill_list
    FROM information_schema.processlist
   WHERE user = p_account AND id <> CONNECTION_ID();

  -- Read back rather than assume success.
  SELECT p_account AS account,
         v_before  AS `before`,
         IF(account_locked = 'Y', 'locked', 'unlocked') AS `after`,
         IFNULL(@kill_list, 'none') AS sessions_to_terminate
    FROM mysql.user WHERE user = p_account AND host = '%';
END $$

DROP PROCEDURE IF EXISTS dba_portal.unlock_account $$
CREATE DEFINER = 'dba_portal_owner'@'%'
PROCEDURE dba_portal.unlock_account(IN p_account VARCHAR(128))
MODIFIES SQL DATA
SQL SECURITY DEFINER
BEGIN
  DECLARE v_before VARCHAR(16);

  CALL dba_portal.validate_account(p_account);

  SELECT IF(account_locked = 'Y', 'locked', 'unlocked') INTO v_before
    FROM mysql.user WHERE user = p_account AND host = '%';

  SET @sql = CONCAT('ALTER USER ', QUOTE(p_account), '@''%'' ACCOUNT UNLOCK');
  PREPARE stmt FROM @sql;
  EXECUTE stmt;
  DEALLOCATE PREPARE stmt;

  SELECT p_account AS account,
         v_before  AS `before`,
         IF(account_locked = 'Y', 'locked', 'unlocked') AS `after`
    FROM mysql.user WHERE user = p_account AND host = '%';
END $$

DROP PROCEDURE IF EXISTS dba_portal.grant_role $$
CREATE DEFINER = 'dba_portal_owner'@'%'
PROCEDURE dba_portal.grant_role(IN p_account VARCHAR(128),
                                IN p_catalogue_name VARCHAR(64))
MODIFIES SQL DATA
SQL SECURITY DEFINER
BEGIN
  DECLARE v_role VARCHAR(64) DEFAULT NULL;

  CALL dba_portal.validate_account(p_account);

  SELECT db_role INTO v_role FROM dba_portal.role_catalogue
   WHERE catalogue_name = p_catalogue_name AND is_read_only = 1;

  IF v_role IS NULL THEN
    SIGNAL SQLSTATE '45003'
      SET MESSAGE_TEXT = 'role is not in the catalogue for this database';
  END IF;

  -- No WITH ADMIN OPTION: the grantee must not be able to pass it on.
  SET @sql = CONCAT('GRANT ', QUOTE(v_role), ' TO ', QUOTE(p_account), '@''%''');
  PREPARE stmt FROM @sql;
  EXECUTE stmt;
  DEALLOCATE PREPARE stmt;

  -- Without this the role is held but inactive on every new connection.
  SET @sql = CONCAT('SET DEFAULT ROLE ALL TO ', QUOTE(p_account), '@''%''');
  PREPARE stmt FROM @sql;
  EXECUTE stmt;
  DEALLOCATE PREPARE stmt;

  SELECT p_account AS account, v_role AS granted;
END $$

DROP PROCEDURE IF EXISTS dba_portal.revoke_role $$
CREATE DEFINER = 'dba_portal_owner'@'%'
PROCEDURE dba_portal.revoke_role(IN p_account VARCHAR(128),
                                 IN p_catalogue_name VARCHAR(64))
MODIFIES SQL DATA
SQL SECURITY DEFINER
BEGIN
  DECLARE v_role VARCHAR(64) DEFAULT NULL;

  CALL dba_portal.validate_account(p_account);

  SELECT db_role INTO v_role FROM dba_portal.role_catalogue
   WHERE catalogue_name = p_catalogue_name;

  IF v_role IS NULL THEN
    SIGNAL SQLSTATE '45003'
      SET MESSAGE_TEXT = 'role is not in the catalogue for this database';
  END IF;

  SET @sql = CONCAT('REVOKE ', QUOTE(v_role), ' FROM ', QUOTE(p_account), '@''%''');
  PREPARE stmt FROM @sql;
  EXECUTE stmt;
  DEALLOCATE PREPARE stmt;

  SELECT p_account AS account, v_role AS revoked;
END $$

-- Policy: at least 8 characters, from at least 3 of the 4 character classes.
DROP FUNCTION IF EXISTS dba_portal.password_class_count $$
CREATE DEFINER = 'dba_portal_owner'@'%'
FUNCTION dba_portal.password_class_count(p_password VARCHAR(128))
RETURNS INT
DETERMINISTIC
SQL SECURITY INVOKER
BEGIN
  RETURN IF(p_password REGEXP '[A-Z]', 1, 0)
       + IF(p_password REGEXP '[a-z]', 1, 0)
       + IF(p_password REGEXP '[0-9]', 1, 0)
       + IF(p_password REGEXP '[^A-Za-z0-9]', 1, 0);
END $$

DROP PROCEDURE IF EXISTS dba_portal.reset_password $$
CREATE DEFINER = 'dba_portal_owner'@'%'
PROCEDURE dba_portal.reset_password(IN p_account VARCHAR(128),
                                    IN p_password VARCHAR(128),
                                    IN p_must_change TINYINT(1))
MODIFIES SQL DATA
SQL SECURITY DEFINER
BEGIN
  CALL dba_portal.validate_account(p_account);

  IF p_password IS NULL OR CHAR_LENGTH(p_password) < 8 THEN
    SIGNAL SQLSTATE '45004'
      SET MESSAGE_TEXT = 'password must be at least 8 characters';
  END IF;

  IF dba_portal.password_class_count(p_password) < 3 THEN
    SIGNAL SQLSTATE '45004'
      SET MESSAGE_TEXT = 'password must contain characters from at least 3 of the 4 classes';
  END IF;

  -- QUOTE() escapes the literal, so a quote character in the password is safe.
  -- PASSWORD EXPIRE forces a change at next login; MySQL supports this, while
  -- Aurora PostgreSQL and Redshift do not.
  SET @sql = CONCAT('ALTER USER ', QUOTE(p_account), '@''%'' IDENTIFIED BY ',
                    QUOTE(p_password),
                    IF(p_must_change = 1, ' PASSWORD EXPIRE', ''));
  PREPARE stmt FROM @sql;
  EXECUTE stmt;
  DEALLOCATE PREPARE stmt;

  SELECT p_account AS account,
         IF(p_must_change = 1,
            'temporary, must change at next login',
            'temporary password set') AS `after`;
END $$

DELIMITER ;

-- ============================================================== 6. service account
CREATE USER IF NOT EXISTS 'dba_portal_svc'@'%'
  IDENTIFIED BY 'DevOnly!2345#Svc';

-- Prefer IAM database authentication over a stored password:
--   ALTER USER 'dba_portal_svc'@'%' IDENTIFIED WITH AWSAuthenticationPlugin AS 'RDS';
-- Then the Lambda uses a short-lived token and there is no secret to rotate.

GRANT EXECUTE ON PROCEDURE dba_portal.lock_account    TO 'dba_portal_svc'@'%';
GRANT EXECUTE ON PROCEDURE dba_portal.unlock_account  TO 'dba_portal_svc'@'%';
GRANT EXECUTE ON PROCEDURE dba_portal.grant_role      TO 'dba_portal_svc'@'%';
GRANT EXECUTE ON PROCEDURE dba_portal.revoke_role     TO 'dba_portal_svc'@'%';
GRANT EXECUTE ON PROCEDURE dba_portal.reset_password  TO 'dba_portal_svc'@'%';
GRANT EXECUTE ON PROCEDURE dba_portal.get_status      TO 'dba_portal_svc'@'%';
GRANT SELECT   ON dba_portal.role_catalogue           TO 'dba_portal_svc'@'%';

-- Deliberately NOT granted: CREATE USER, SUPER, GRANT OPTION, ROLE_ADMIN,
-- or anything on mysql.*. If any appear here, the design has been broken.

FLUSH PRIVILEGES;

-- ============================================================== 7. verification
SELECT user, host,
       IF(account_locked = 'Y','locked','unlocked') AS status,
       password_expired
  FROM mysql.user
 WHERE user IN ('spatel','rthomas','svc_orderapi','dba_portal_owner','dba_portal_svc')
 ORDER BY user;

SELECT from_user AS granted_role, to_user AS member
  FROM mysql.role_edges
 WHERE to_user IN ('spatel','rthomas')
 ORDER BY to_user;

SELECT catalogue_name, db_role, ttl_hours FROM dba_portal.role_catalogue
 ORDER BY catalogue_name;

SHOW GRANTS FOR 'dba_portal_svc'@'%';

-- ============================================================== 8. negative tests
-- All of these MUST fail. Reconnect as dba_portal_svc and run each individually.
--
--   CALL dba_portal.lock_account('rdsadmin');      -- 45001 protected
--   CALL dba_portal.lock_account('svc_orderapi');  -- 45001 protected
--   CALL dba_portal.lock_account('nobody');        -- 45002 does not exist
--   CALL dba_portal.grant_role('spatel','SUPER');  -- 45003 not catalogued
--   CALL dba_portal.reset_password('spatel','short',1);         -- 45004 policy
--   CALL dba_portal.reset_password('spatel','alllowercase',1);  -- 45004 policy
--   CALL dba_portal.lock_account('spatel''; DROP USER rthomas; --');  -- 45005 format
--
-- THE KEY ASSERTION. Connected as dba_portal_svc:
--   ALTER USER 'spatel'@'%' ACCOUNT LOCK;   -- must fail: access denied
-- If that succeeds, the service account holds CREATE USER and the boundary is
-- decorative. Stop and fix.

-- ============================================================== 9. PROD ONLY
-- Skip on amysql-dev-01 and amysql-test-01. Reproduces the demo state:
-- spatel locked on every production target, no MySQL role grants.
--
--   CALL dba_portal.lock_account('spatel');
--   ALTER USER 'svc_orderapi'@'%' ACCOUNT LOCK;   -- only if your demo needs it

-- ============================================================== cleanup
-- DROP DATABASE IF EXISTS dba_portal;
-- DROP USER IF EXISTS 'dba_portal_svc'@'%';
-- DROP USER IF EXISTS 'dba_portal_owner'@'%';
-- DROP USER IF EXISTS 'spatel'@'%';
-- DROP USER IF EXISTS 'rthomas'@'%';
-- DROP USER IF EXISTS 'svc_orderapi'@'%';
-- DROP ROLE IF EXISTS 'app_support_ro';
-- DROP ROLE IF EXISTS 'fin_readonly';
