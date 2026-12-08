# Platform adapters

Five Lambda functions, one per database platform, written in Python 3.12. Each
calls **only** the stored procedures created by the matching file in `db/`.

| Function | Platform | Driver | Credentials | Procedures |
|---|---|---|---|---|
| `oracle/handler.py` | Oracle 19c on EC2 | `oracledb` (thin) | Secrets Manager | `DBA_PORTAL.ACCOUNT_ADMIN` |
| `mssql/handler.py` | SQL Server 2022 on EC2 | `pymssql` | Secrets Manager | `dba.*` |
| `aurora_postgresql/handler.py` | Aurora PostgreSQL 16 | `psycopg[binary]` | **IAM auth** | `dba.*` |
| `aurora_mysql/handler.py` | Aurora MySQL 8.0 | `PyMySQL` | **IAM auth** | `dba_portal.*` |
| `redshift/handler.py` | Redshift Serverless | `redshift-connector` | **GetCredentials** | `dba.*` |

Oracle and SQL Server use Secrets Manager because neither supports IAM database
authentication. The other three store no credential at all.

## Shared behaviour

`common/base.py` holds the flow so all five behave identically to the caller:

1. Validate the event with Pydantic. A malformed event is a caller bug, not a
   refusal.
2. Reuse the connection across warm invocations, with a liveness check. Oracle
   and SQL Server handshakes are slow enough that a cold connect dominates the
   latency of a lock.
3. Call the stored procedure with bound parameters. **No adapter builds a DDL
   statement.**
4. Report verified before/after state returned by the procedure.
5. Map the result to `success`, `refused` or `failed` — never conflated.

## Request

```json
{
  "operation": "lock",
  "account": "spatel",
  "target_id": "apg-prod-01",
  "environment": "prod",
  "catalogue_role": null,
  "password": null,
  "must_change": true,
  "idempotency_key": "01JEXAMPLE...",
  "correlation_id": "01JEXAMPLE...",
  "requested_by": "harish.kola@example.com"
}
```

`operation` is one of `lock`, `unlock`, `grant_role`, `revoke_role`,
`reset_password`, `status`. `extra="forbid"` is set, so an unrecognised field
fails loudly instead of being ignored.

## Response

```json
{
  "ok": true,
  "outcome": "success",
  "operation": "lock",
  "platform": "aurora-postgresql",
  "target_id": "apg-prod-01",
  "environment": "prod",
  "account": "spatel",
  "before": "unlocked",
  "after": "locked",
  "message": "spatel is now locked on apg-prod-01. 2 active session(s) terminated.",
  "detail": {"sessions_terminated": 2},
  "correlation_id": "01JEXAMPLE...",
  "idempotency_key": "01JEXAMPLE...",
  "duration_ms": 412,
  "retryable": false
}
```

`outcome` drives the audit entry and the Step Functions branch:

| Outcome | Meaning | Retry |
|---|---|---|
| `success` | Applied and verified | no |
| `refused` | A guardrail fired — protected account, role not catalogued, policy violation | **never** |
| `failed` | Unreachable, timeout, driver error. Nothing changed. | yes |

A refusal is never retried. Retrying a protected-account attempt would just
generate noise and look like an attack in the audit log.

## Password handling

Three measures, because this is the one input that must never leak:

- `password` is a Pydantic `SecretStr`, so it is absent from `repr()`, `str()`
  and any exception rendering.
- `common/logging.py` redacts any key matching `pass|pwd|secret|token|credential`
  at any depth, and logs exception type and message only, never a traceback with
  argument values.
- The password is always a bound parameter. No adapter concatenates it.

## Environment variables

Common: `TARGET_ID`, `AWS_REGION`, `LOG_LEVEL`, `DB_CONNECT_TIMEOUT`,
`DB_QUERY_TIMEOUT`.

| Function | Additional |
|---|---|
| oracle | `DB_SECRET_ARN`, `DB_HOST`, `DB_PORT`, `DB_SERVICE_NAME` |
| mssql | `DB_SECRET_ARN`, `DB_HOST`, `DB_PORT`, `DB_NAME` |
| aurora_postgresql | `DB_HOST`, `DB_PORT`, `DB_USER`, `DB_NAME`, `DB_SSLROOTCERT`, `TEMP_PASSWORD_VALID_HOURS` |
| aurora_mysql | `DB_HOST`, `DB_PORT`, `DB_USER`, `DB_NAME`, `DB_SSLROOTCERT` |
| redshift | `DB_HOST`, `DB_PORT`, `DB_NAME`, `REDSHIFT_WORKGROUP` |

## IAM, per function

Least privilege means a separate role per adapter, each able to reach exactly
one platform:

- `secretsmanager:GetSecretValue` on **its own secret ARN only** (Oracle, MSSQL)
- `rds-db:connect` on the specific `dbuser` resource (Aurora)
- `redshift-serverless:GetCredentials` on the specific workgroup (Redshift)
- `kms:Decrypt` on the secret's key
- `ec2:CreateNetworkInterface` etc. via the VPC-access managed policy
- CloudWatch Logs for its own log group

Nothing else. No `rds:*`, no `redshift:*`, no wildcard secret access.

## Packaging

Build on the RHEL agent, never on a developer desktop. `psycopg[binary]` and
`pymssql` are compiled wheels, so a Windows build produces a package that fails
at runtime on Lambda. The agent is Linux x86_64, which is exactly what Lambda
needs.

```bash
uv pip install -r services/adapters/<name>/requirements.txt --target build/<name>
cp -r services/adapters/common build/<name>/common
cp services/adapters/<name>/handler.py build/<name>/
```

TLS note: Aurora connections use `sslmode=verify-full` against the RDS CA
bundle, expected at `/opt/rds-ca-bundle.pem` via a Lambda layer. Do not weaken
this to `require` — that encrypts the connection without authenticating the
server.

## Known weak points

**Redshift is the weakest adapter**, by platform constraint. No account lock
exists, so "lock" is `CONNECTION LIMIT 0`, which blocks new connections but
neither terminates existing ones nor prevents authentication. The response text
says exactly which mechanism was used, so the audit trail does not overstate it.
There is also no password expiry, so a temporary password there stays valid
indefinitely. The real fix is to stop issuing Redshift passwords to people and
rely on federation.

**MySQL sessions survive a lock.** `ACCOUNT LOCK` blocks new connections only,
and terminating the existing ones needs `CONNECTION_ADMIN`, which the service
account deliberately lacks. The adapter reports the live session ids rather than
pretending they are gone.

**MySQL and Redshift error mapping relies on message text.** `SIGNAL` and
`RAISE` arrive with generic error numbers, so `common/errmap.py` falls back to
keyword matching. That is fragile. Phase 0 action: agree one numeric code
vocabulary across all five platforms, emit it as a prefix such as
`PORTAL-1001:`, and delete the keyword list.

**SQL Server signatures are lost on redeploy.** `ALTER PROCEDURE` silently drops
a certificate signature, after which every call fails with a permissions error
that looks like a misconfiguration. The pipeline must re-sign and verify after
any procedure change.

## Not yet written

No tests. Before these run against anything real, the negative suite matters
more than the happy path: protected accounts, roles outside the catalogue, weak
passwords, malformed names, replayed idempotency keys. Those assertions are what
the whole design rests on.
