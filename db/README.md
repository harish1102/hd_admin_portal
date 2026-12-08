# Database objects

One file per platform. Each file is idempotent and creates the same five things:

1. **Business roles** — the concrete roles the catalogue maps to
2. **Demo accounts** — the users shown in the prototype
3. **Role catalogue table** — the allow-list the procedures check against
4. **Stored procedures** — the privilege boundary (`dba` schema / `dba_portal` database)
5. **Portal service account** — holding `EXECUTE` and nothing else

| File | Platform | Target naming |
|---|---|---|
| `01-oracle.sql` | Oracle 19c on EC2 Linux | `ora-{dev,test,prod}-01` |
| `02-mssql.sql` | SQL Server 2022 on EC2 Windows | `mssql-{dev,test,prod}-01` |
| `03-aurora-postgresql.sql` | Aurora PostgreSQL 16 | `apg-{dev,test,prod}-01` |
| `04-aurora-mysql.sql` | Aurora MySQL 8.0 | `amysql-{dev,test,prod}-01` |
| `05-redshift.sql` | Redshift Serverless | `rs-{dev,test,prod}-01` |

## Run order

Run the whole file against **each** environment of that platform. The final section of
each file is marked **PROD ONLY** and reproduces the locked states the demo shows; skip
it on dev and test.

```bash
# Oracle
sqlplus sys/***@ora-dev-01 as sysdba @01-oracle.sql

# SQL Server   (-b exits non-zero on error; without it a failed script reports success)
sqlcmd -S mssql-dev-01 -d appdb -b -i 02-mssql.sql

# Aurora PostgreSQL
psql -h apg-dev-01... -U postgres -d appdb -v ON_ERROR_STOP=1 -f 03-aurora-postgresql.sql

# Aurora MySQL
mysql -h amysql-dev-01... -u admin -p appdb < 04-aurora-mysql.sql

# Redshift
psql -h rs-dev-01... -U admin -d dev -v ON_ERROR_STOP=1 -f 05-redshift.sql
```

## The design these files implement

The portal's service account is granted **`EXECUTE` on the procedures and nothing else**.
It does not hold `ALTER USER`, `ALTER ANY LOGIN`, `CREATE USER` or `GRANT ANY ROLE`.

This matters because those privileges are unscoped on every one of these platforms —
`ALTER USER` in Oracle applies to `SYS` as much as to `spatel`. So the deny-list is
enforced *inside* the database by `is_protected()`, where the application cannot reach
it. A defect or a compromise in the Lambda layer still cannot touch a protected account.

Two independent enforcement points, one in the application and one in the database.

## Protected accounts

Each file hard-codes its own deny-list. Common to all: service accounts, platform-managed
accounts, DBA personal accounts, and anything matching a reserved prefix.

| Platform | Protected |
|---|---|
| Oracle | `SYS`, `SYSTEM`, `SYSMAN`, `DBSNMP`, `OUTLN`, `XDB`, `RDSADMIN`, `DBA_PORTAL`, `C##*` |
| SQL Server | `sa`, `##MS_*`, `NT AUTHORITY\*`, `NT SERVICE\*`, `dba_portal_svc` |
| Aurora PostgreSQL | `postgres`, `rdsadmin`, `rdsrepladmin`, `rds_*`, `pg_*`, `dba_portal` |
| Aurora MySQL | `rdsadmin`, `mysql.*`, `svc_*`, `dba_portal_owner` |
| Redshift | `rdsdb`, `awsuser`, `admin`, `dba_portal` |

Plus, on every platform, any account whose name starts with `svc_` — application service
accounts must never be lockable from a helpdesk portal.

## Items needing verification in phase 0

| Platform | Needs checking |
|---|---|
| SQL Server | Module signing requires filesystem access on the host to move the certificate into `master`. `TRUSTWORTHY ON` is the lazy alternative and is a documented escalation path — do not use it. |
| Aurora PostgreSQL | PostgreSQL 16 restricts what `CREATEROLE` can do compared with earlier versions. Confirm the procedure owner can still alter the demo accounts. |
| Redshift | `ALTER USER … PASSWORD DISABLE` and `CONNECTION LIMIT 0` both need confirming on your version, and RBAC `CREATE ROLE` requires a recent cluster version. |
| All | Whether IAM-federated users exist as local accounts at all. If they do not, lock is meaningless and the portal must refuse. |

## Passwords in these files

Every password is an obvious placeholder (`DevOnly!2345`) and these scripts are for
**dev and test only**. Production accounts are created by the existing provisioning
process, not by this file. Never commit a real credential here.
