# Phase 0 — verification spike

**Purpose:** prove the lock/unlock/grant mechanics on each platform *before* any application code is
written. Everything here is throwaway. None of it ships.

**Run against dev targets only.** Every account name is synthetic (`t_user_*`). If any script in this
folder is ever pointed at a production database, that is an incident.

Estimated effort: 3–4 days.

## Exit criteria

Phase 1 does not start until all five rows are filled in and the two open questions are answered.

| # | Platform | Lock verified | Unlock verified | Grant verified | Revoke verified | Proc rejects protected account |
|---|---|---|---|---|---|---|
| 1 | Aurora PostgreSQL | ☐ | ☐ | ☐ | ☐ | ☐ |
| 2 | SQL Server on EC2 | ☐ | ☐ | ☐ | ☐ | ☐ |
| 3 | Oracle on EC2 | ☐ | ☐ | ☐ | ☐ | ☐ |
| 4 | Aurora MySQL 8.0 | ☐ | ☐ | ☐ | ☐ | ☐ |
| 5 | Redshift Serverless | ☐ | ☐ | ☐ | ☐ | ☐ |

## Questions this spike must answer

**Q1 — Can IAM-federated users be locked at all?**
On Aurora and Redshift, users authenticating via IAM are not necessarily local database users. If
there is no local account, there may be nothing to lock. Determine per platform whether the portal
should (a) perform a database-level lock, (b) refuse with a clear message, or (c) route to an
identity-side workflow. **Silent no-ops are the worst outcome** — the helpdesk member believes the
account is locked when it is not.

**Q2 — Does the stored-procedure boundary hold?**
Confirm that the portal's service account, granted only `EXECUTE`, cannot lock a protected account
and cannot perform `ALTER USER` directly. This is the control that makes the whole design safe.

## Network prerequisite

Before running anything: confirm you can reach each dev target from wherever you are executing SQL.
If there is no route from the corporate network to the AWS VPC, these scripts must run from the
build agent instead of a desktop GUI tool.

```bash
# from the agent, per target
nc -vz <endpoint> 5432    # Aurora PostgreSQL
nc -vz <endpoint> 1433    # SQL Server
nc -vz <endpoint> 1521    # Oracle
nc -vz <endpoint> 3306    # Aurora MySQL
nc -vz <endpoint> 5439    # Redshift
```

## Scripts

| File | Platform |
|---|---|
| `01-postgres.sql` | Aurora PostgreSQL — phase 1 |
| `02-mssql.sql` | SQL Server on EC2 — phase 1 |
| `03-oracle.sql` | Oracle on EC2 — phase 3 |
| `04-mysql.sql` | Aurora MySQL 8.0 — phase 3 |
| `05-redshift.sql` | Redshift Serverless — phase 3 |

Each script follows the same shape: set up synthetic accounts, verify the native mechanics, create a
stored procedure with an embedded deny-list, verify the procedure works, verify it refuses a
protected account, then clean up.

## Record findings here

Append notes per platform as you go. Surprises matter more than successes — the differences between
platforms are what the adapter layer has to absorb.

### Aurora PostgreSQL
-

### SQL Server on EC2
-

### Oracle on EC2
-

### Aurora MySQL 8.0
-

### Redshift Serverless
-
