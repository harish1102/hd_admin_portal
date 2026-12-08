# DB Account Admin Portal

Self-service portal letting the 3-person helpdesk team lock/unlock database
accounts, grant predefined read-only roles, and reset passwords across five
AWS-hosted database platforms — **without holding any database credential**.

Design: [`portal-plan.md`](portal-plan.md) · Access model:
[`access-model.md`](access-model.md) · Architecture:
[`architecture.md`](architecture.md) · Build order:
[`build-steps.md`](build-steps.md)

## Core invariant

Each layer holds strictly less privilege than the one below it.

| Actor | Holds | Can alter an account? |
|---|---|---|
| Helpdesk member | an Entra group membership | **no** |
| React app | the signed-in user's JWT | **no** |
| api-handler Lambda | DynamoDB + SQS write | **no** |
| Adapter Lambda | one secret/token, `EXECUTE` on 6 procedures | not directly |
| Stored procedure (DBA-owned) | `ALTER USER` / `ALTER ANY LOGIN` | yes — after `is_protected()` agrees |

Two independent enforcement points: the application deny-list and
`is_protected()` inside each database. A defect in the application alone cannot
touch `SYS` or `sa`. Every SQL file ends with the assertion that must fail:

```sql
-- connected as the portal's service account
ALTER USER spatel ACCOUNT LOCK;   -- must fail: insufficient privileges
```

## Repository structure

```
.
├── README.md                      this file
├── portal-plan.md                 design, decisions, risks R1-R3
├── access-model.md                estate-wide RBAC across the 7 IT teams
├── architecture.md                component + round-trip diagrams
├── build-steps.md                 end-to-end build order with gates
├── azure-pipelines.yml            CI/CD: validate → package → dev → diff → prod
├── pyproject.toml                 Python deps, ruff, mypy, pytest config
├── .gitleaks.toml                 secret scanning rules
├── .gitignore
│
├── infra/                         AWS CDK (Python) — the only deploy path
│   ├── app.py                     entry point; env chosen by -c env=dev|prod
│   ├── cdk.json                   per-environment context (accounts, targets)
│   └── stacks/
│       ├── network_stack.py       VPC refs, per-adapter SGs, VPC endpoints
│       ├── data_stack.py          DynamoDB tables, S3 Object Lock audit
│       ├── adapters_stack.py      5 adapter Lambdas + per-function IAM
│       ├── orchestration_stack.py SQS, Step Functions Map, TTL sweep
│       ├── api_stack.py           HTTP API + Entra JWT authorizer
│       ├── web_stack.py           S3 + CloudFront + WAF + CSP
│       └── observability_stack.py alarms + dashboard
│
├── services/                      Lambda source (Python 3.12)
│   ├── adapters/
│   │   ├── common/                shared flow: base, errors, errmap,
│   │   │                          credentials, logging, models
│   │   ├── oracle/                oracledb (thin)
│   │   ├── mssql/                 pymssql
│   │   ├── aurora_postgresql/     psycopg + IAM auth
│   │   ├── aurora_mysql/          PyMySQL + IAM auth
│   │   └── redshift/              redshift-connector + GetCredentials
│   ├── api_handler/               validate, authz, deny-list, idempotency
│   ├── queue_starter/             SQS → Step Functions
│   ├── catalogue_service/         serves the catalogue, read-only
│   ├── status_service/            request polling, accounts, audit reads
│   ├── audit_writer/              single writer; PutItem only
│   ├── audit_exporter/            DynamoDB stream → S3 Object Lock
│   └── ttl_expiry/                hourly grant expiry sweep
│
├── packages/
│   ├── contracts/                 shared Pydantic models + deny-list
│   └── catalogue_data/
│       ├── roles.yaml             THE control on what can be granted
│       ├── targets.yaml           15 managed targets + 1 unmanaged
│       └── validate.py            build gate; non-zero exit fails CI
│
├── db/                            database objects, one file per platform
│   ├── README.md
│   ├── 01-oracle.sql              DBA_PORTAL.ACCOUNT_ADMIN package
│   ├── 02-mssql.sql               dba.* + certificate signing
│   ├── 03-aurora-postgresql.sql   dba.* SECURITY DEFINER
│   ├── 04-aurora-mysql.sql        dba_portal.* DEFINER
│   ├── 05-redshift.sql            dba.* (weakest platform; see notes)
│   └── migrations/
│       ├── run.py                 one runner, five platforms, checksummed
│       └── versions/<platform>/   NNN__name.sql
│
├── web/                           React + TypeScript (Vite)
│   ├── src/
│   │   ├── api/
│   │   │   ├── auth.ts            MSAL, auth code + PKCE, no client secret
│   │   │   └── client.ts          real API client (replaces mockApi.ts)
│   │   ├── components/            AccountsTab, PasswordTab, BulkDialog,
│   │   │                          ActivityTab, CatalogueTab, dialogs
│   │   ├── mockApi.ts             demo mode — kept for offline presentation
│   │   ├── mockData.ts            demo data: spatel × 15 targets
│   │   ├── passwordPolicy.ts      8+ chars, 3 of 4 classes
│   │   └── types.ts
│   └── package.json
│
├── spike/                         phase 0 verification (throwaway)
│   ├── README.md                  exit criteria + the 2 open questions
│   ├── 01-postgres.sql
│   └── 02-mssql.sql
│
├── tests/
│   ├── negative/                  what the portal must REFUSE  ← the suite
│   │   └── test_guardrails.py        that matters most
│   ├── unit/
│   ├── e2e/
│   └── smoke/
│
└── ops/
    ├── agent/bootstrap-agent.sh   RHEL build agent, idempotent
    └── build/package-lambdas.sh   Linux x86_64 Lambda packaging
```

## How work flows

```
desktop (Git + Node only)  →  Azure Repos  →  PR + DBA review on catalogue
                                                      ↓
                                          RHEL agent on EC2 (instance profile)
                                                      ↓
                              validate → package → deploy_dev → diff → approve → prod
```

Nothing deploys from a developer machine. `cdk bootstrap` trusts only the
agent's deploy role, so `cdk deploy` from a desktop fails on permissions rather
than on discipline.

## Desktop prerequisites

Two installs. That is the whole list.

```powershell
winget install Git.Git
winget install OpenJS.NodeJS.LTS
```

Database work uses the GUI tools already present (SSMS, Toad, pgAdmin, MySQL
Workbench, DBeaver). Python, CDK, the AWS CLI and the database drivers live on
the build agent, not here.

```powershell
cd web
npm ci
npm run dev        # http://localhost:5173 against the deployed dev API
```

Set `VITE_DEMO_MODE=true` in `web/.env.development` to run against `mockApi.ts`
with no backend — the mode the approved demo uses.

## Validate locally before pushing

```powershell
cd web; npm run build
```

Everything else runs in the pipeline. The checks that gate a merge:

| Check | Fails the build when |
|---|---|
| `gitleaks` | a credential is committed |
| `ruff`, `mypy` | lint or type errors |
| `pytest tests/unit` | unit tests fail |
| **`packages.catalogue_data.validate`** | **a privileged or non-read-only prod role enters the catalogue** |
| `cdk synth` | infrastructure does not synthesise |
| `npm run build` | the frontend does not compile |
| `pytest tests/negative` | **a guardrail stops refusing** |

## Scope

**In:** Oracle on EC2, SQL Server on EC2, Aurora PostgreSQL 16, Aurora MySQL
8.0, Redshift Serverless — across dev, test and prod (15 targets).

**Out:** Azure SQL Managed Instance. Handled manually by the DBA team under
Entra PIM; shown in the UI as a known unmanaged target so a search returns an
explanation rather than an empty result.

## Platform limits the portal states rather than hides

| Platform | Limit |
|---|---|
| Aurora PostgreSQL | No account lock (`NOLOGIN` + session termination). No force-change-at-next-login; `VALID UNTIL` bounds a temporary password instead. |
| Redshift | No account lock at all (`CONNECTION LIMIT 0`). No password expiry — a temporary password stays valid indefinitely. |
| Aurora MySQL | `ACCOUNT LOCK` blocks new connections only; existing sessions survive. |
| SQL Server | Certificate signing required; `ALTER PROCEDURE` silently drops the signature, so the pipeline re-signs every deploy. |
| All | IAM-federated users may have no local account. The portal refuses with an explanation; it never silently no-ops. |

## Status

| Component | State |
|---|---|
| Design documents | approved |
| React prototype (dummy data) | **demo approved by management** |
| Database objects, 5 platforms | written, **not yet executed** |
| Adapter Lambdas, 5 platforms | written, compile, **no integration tests** |
| api_handler, audit, catalogue, TTL, status | written |
| CDK stacks | written, **not yet synthesised against a real account** |
| Pipeline | written |
| Negative test suite | **58 tests passing** |
| Agent bootstrap | written, not yet run |

Next: phase 0 (`spike/README.md`). Nothing downstream should start until the
privilege assertion above fails correctly on all five platforms.
