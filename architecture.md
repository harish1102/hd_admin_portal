# Architecture and round trips

Four views: components, the runtime round trip, the delivery round trip, and
where privilege actually lives.

---

## 1. Components

```
                        ┌──────────────────────────┐
                        │  Helpdesk member (×3)    │
                        │  browser, managed device │
                        └────────────┬─────────────┘
                                     │ 1. sign in (HTTPS)
┌────────────────────────────────────▼──────────────────────────────────────┐
│  MICROSOFT ENTRA ID            (Azure — the only non-AWS dependency)      │
│  app registration (SPA, auth code + PKCE, no client secret)               │
│  groups: ENT-APP-DBPORTAL-HLP / -DBA / -AUD                               │
│  Conditional Access: MFA, managed device                                  │
└────────────────────────────────────┬──────────────────────────────────────┘
                                     │ 2. JWT (groups claim, 1h)
═════════════════════════════════════╪══════ AWS account: portal-prod ══════
                                     │
┌────────────────────────────────────▼──────────────────────────────────────┐
│  EDGE                                                                     │
│  CloudFront ── AWS WAF ──► S3 (React bundle, Origin Access Control)       │
└────────────────────────────────────┬──────────────────────────────────────┘
                                     │ 3. POST /requests  + bearer token
┌────────────────────────────────────▼──────────────────────────────────────┐
│  API LAYER                                                                │
│  API Gateway HTTP API                                                     │
│     └─ JWT authorizer: issuer · audience · signature · expiry             │
│            │                                                              │
│            ▼                                                              │
│  api-handler Lambda (no VPC)                                              │
│     · Pydantic validation        · group → capability                     │
│     · environment/target scope   · deny-list (application copy)           │
│     · catalogue resolve          · idempotency key                        │
│     · per-user + per-target rate limit                                    │
└────────────────────────────────────┬──────────────────────────────────────┘
                                     │ 4. enqueue
                        ┌────────────▼────────────┐
                        │  SQS  ──► DLQ           │
                        └────────────┬────────────┘
                                     │ 5. start execution
┌────────────────────────────────────▼──────────────────────────────────────┐
│  ORCHESTRATION — Step Functions                                           │
│                                                                           │
│   validate ─► resolve ─► ┌─ MAP (one branch per target) ─┐ ─► audit ─►    │
│                          │  execute ─► verify ─► record  │     notify     │
│                          └───────────────────────────────┘                │
│   retry on `failed` with backoff · NEVER retry `refused`                  │
└────────────────────────────────────┬──────────────────────────────────────┘
                                     │ 6. invoke the matching adapter
╔═════════════════════════════════════▼═════════════════════════════════════╗
║  VPC — PRIVATE SUBNETS (no internet route; VPC endpoints only)            ║
║                                                                           ║
║  adapter-oracle    adapter-mssql    adapter-aurora-postgresql             ║
║  adapter-aurora-mysql               adapter-redshift                      ║
║        │                                                                  ║
║        │ 7. credentials                                                   ║
║        ├──► Secrets Manager (Oracle, SQL Server — no IAM auth exists)     ║
║        ├──► rds:generate_db_auth_token (Aurora PG, Aurora MySQL)          ║
║        └──► redshift-serverless:GetCredentials (Redshift)                 ║
║        │                                                                  ║
║        │ 8. CALL stored procedure  ◄── the ONLY thing an adapter may do   ║
║        ▼                                                                  ║
║  ┌──────────────────────────────────────────────────────────────────────┐ ║
║  │  15 TARGETS = 5 platforms × { dev | test | prod }                    │ ║
║  │                                                                      │ ║
║  │  ora-*-01      Oracle 19c on EC2 Linux    DBA_PORTAL.ACCOUNT_ADMIN   │ ║
║  │  mssql-*-01    SQL Server 2022 on EC2     dba.*  (cert-signed)       │ ║
║  │  apg-*-01      Aurora PostgreSQL 16       dba.*  (SECURITY DEFINER)  │ ║
║  │  amysql-*-01   Aurora MySQL 8.0           dba_portal.* (DEFINER)     │ ║
║  │  rs-*-01       Redshift Serverless        dba.*                      │ ║
║  │                                                                      │ ║
║  │  each target also holds:  is_protected()   ◄── 2nd enforcement point │ ║
║  │                           role_catalogue   ◄── grant allow-list      │ ║
║  └──────────────────────────────────────────────────────────────────────┘ ║
╚═══════════════════════════════════════════════════════════════════════════╝
                                     │ 9. verified before/after
┌────────────────────────────────────▼──────────────────────────────────────┐
│  DATA & AUDIT                                                             │
│  DynamoDB: requests · audit(90d) · targets · grants(TTL)                  │
│       └─ stream ─► exporter ─► S3 Object Lock (compliance mode, 7y)       │
│                                 portal role has NO s3:DeleteObject        │
│  SES/SNS ─► account owner + owning DBA  (every prod action)               │
│  EventBridge schedule ─► ttl-expiry Lambda ─► revoke expired grants       │
└───────────────────────────────────────────────────────────────────────────┘

OUT OF SCOPE, shown because people ask:
  Azure SQL Managed Instance ── handled manually by DBAs under Entra PIM.
  No portal component connects to it.
```

---

## 2. Runtime round trip

Worked example: **unlock `spatel` on all 5 production targets**, the case the
demo opens with.

```
 ┌── t=0ms ─────────────────────────────────────────────────────────────────┐
 │ 1  Browser → Entra           already signed in; silent token renew       │
 │                              returns JWT with ENT-APP-DBPORTAL-HLP       │
 ├── t≈30ms ────────────────────────────────────────────────────────────────┤
 │ 2  Browser → CloudFront → API Gateway                                    │
 │      POST /requests                                                      │
 │      { operation:"unlock", account:"spatel",                             │
 │        targets:[ora-prod-01, mssql-prod-01, apg-prod-01,                 │
 │                 amysql-prod-01, rs-prod-01] }                            │
 ├── t≈40ms ────────────────────────────────────────────────────────────────┤
 │ 3  JWT authorizer           issuer · audience · signature · expiry       │
 │                             ✗ any failure → 401, nothing else runs       │
 ├── t≈60ms ────────────────────────────────────────────────────────────────┤
 │ 4  api-handler Lambda                                                    │
 │      a  schema validation (Pydantic, extra="forbid")                     │
 │      b  groups claim → may this person unlock?            → else 403     │
 │      c  scope: is prod permitted for this member?         → else 403     │
 │      d  deny-list: is "spatel" protected?                 → else refused │
 │      e  mint idempotency key; write request row (conditional put)        │
 │      f  rate limit per user and per target                → else 429     │
 │      g  enqueue → SQS                                                    │
 │      h  202 Accepted + request id       ◄── UI starts polling here       │
 ├── t≈120ms ───────────────────────────────────────────────────────────────┤
 │ 5  Step Functions starts; MAP state fans out to 5 parallel branches      │
 └──────────────────────────────────────────────────────────────────────────┘

        ┌───────────── per-target branch, all five concurrently ───────────┐
        │                                                                 │
        │  6  invoke adapter for that platform                            │
        │  7  credentials: Secrets Manager / IAM token / GetCredentials   │
        │        (cached in the execution environment, warm start reuses   │
        │         the open connection)                                    │
        │  8  read current state   ──► "locked"                           │
        │  9  CALL dba.unlock_account('spatel')                           │
        │        inside the database:                                     │
        │          · name format check                                    │
        │          · is_protected('spatel') → false                       │
        │          · is_privileged('spatel') → false                      │
        │          · account exists → yes                                 │
        │          · ALTER … (Oracle ACCOUNT UNLOCK / MSSQL ENABLE /       │
        │            PG LOGIN / MySQL ACCOUNT UNLOCK / RS CONN LIMIT)     │
        │ 10  read state back     ──► "unlocked"       ◄── verify, not     │
        │                                                  assume          │
        │ 11  return { outcome, before, after, message, duration }        │
        │ 12  write audit row (one per target)                            │
        └─────────────────────────────────────────────────────────────────┘

 ┌── t≈1.5–4s ──────────────────────────────────────────────────────────────┐
 │ 13  MAP collects 5 results. Example real-world outcome:                  │
 │       ora-prod-01     success   locked → unlocked                        │
 │       mssql-prod-01   success   locked → unlocked                        │
 │       apg-prod-01     success   locked → unlocked  (2 sessions killed)   │
 │       amysql-prod-01  success   locked → unlocked                        │
 │       rs-prod-01      failed    timeout — NO CHANGE MADE                 │
 │                                                                          │
 │     Aggregate is "4 of 5", never a single boolean. One target failing    │
 │     must not hide the four that worked, nor claim the one that did not.  │
 ├──────────────────────────────────────────────────────────────────────────┤
 │ 14  audit: 5 rows in DynamoDB → stream → S3 Object Lock                  │
 │ 15  notify: account owner + owning DBA (prod action)                     │
 │ 16  UI poll returns per-target rows; the failed one offers a retry       │
 └──────────────────────────────────────────────────────────────────────────┘
```

### The three branches, and what each means

```
          ┌──────────────┬───────────────────────────┬─────────────────────┐
          │  success     │  refused                  │  failed             │
──────────┼──────────────┼───────────────────────────┼─────────────────────┤
 cause    │ applied and  │ a guardrail fired:        │ unreachable, timeout│
          │ verified     │ protected account, role   │ driver error        │
          │              │ not catalogued, policy    │                     │
 state    │ changed      │ UNCHANGED                 │ UNCHANGED           │
 retry    │ n/a          │ NEVER — a replay would    │ yes, backoff        │
          │              │ just be noise that looks  │                     │
          │              │ like an attack            │                     │
 audited  │ yes          │ yes — the signal most     │ yes                 │
          │              │ worth keeping             │                     │
──────────┴──────────────┴───────────────────────────┴─────────────────────┘
```

---

## 3. Delivery round trip

Commit to running code. Nothing reaches AWS from a desktop.

```
 DESKTOP (Git + Node only)
   │  edit · npm run dev for the UI · gitleaks pre-commit
   │
   ▼  git push
 AZURE REPOS  ── feature branch
   │
   ├─► pipeline: VALIDATE  (runs on every branch push)
   │     gitleaks ▸ ruff ▸ mypy ▸ pytest ▸ catalogue validator ▸
   │     cdk synth ▸ npm ci + build
   │
   ▼  pull request
 BRANCH POLICY on main
   │   reviewer required
   │   path rule: catalogue_data/** and db/** need a DBA reviewer
   │              ◄── this is the control on what helpdesk can ever grant
   ▼  merge
 AZURE PIPELINES ─── self-hosted pool
   │
   ▼
╔═══════════════════════════════════════════════════════════════════════════╗
║  RHEL AGENT — EC2, PRIVATE SUBNET, dev account                            ║
║  instance profile → CDK deploy role      (no stored keys, nothing to leak)║
║  inside the VPC   → can reach private Aurora  (hosted agents cannot)      ║
║                                                                           ║
║   1  uv sync --frozen                                                     ║
║   2  package each Lambda: uv pip install --target build/<n>               ║
║        Linux x86_64 wheels — psycopg[binary] and pymssql must be built    ║
║        here, not on Windows                                               ║
║   3  cdk deploy --all                                                     ║
║   4  python -m db.migrations.run --env dev                                ║
║        versioned · idempotent · schema_history per target                 ║
║        re-sign SQL Server certificates ◄── ALTER PROCEDURE drops them     ║
║   5  aws s3 sync web/dist  +  CloudFront invalidation                     ║
║   6  pytest tests/e2e                                                     ║
║   7  pytest tests/negative   ◄── asserts what the portal REFUSES          ║
╚═══════════════════════════════════════════════════════════════════════════╝
   │
   ▼  cdk diff published as an artifact
 APPROVAL GATE  (Azure Pipelines Environment, manual)
   │
   ▼
╔═══════════════════════════════════════════════════════════════════════════╗
║  SECOND RHEL AGENT — separate pool, prod account                          ║
║  A shared pool would let anyone who can edit pipeline YAML run code on a  ║
║  host holding prod deploy credentials.                                    ║
║   cdk deploy ▸ migrate ▸ smoke test                                       ║
╚═══════════════════════════════════════════════════════════════════════════╝
   │
   ▼
 PRODUCTION
   rollback = redeploy the previous commit.
   migrations are forward-only: a half-reverted privilege boundary is worse
   than an old one.
```

---

## 4. Where privilege actually lives

The point of the whole design, in one view. Each row holds strictly less than
the row below it.

```
 ACTOR                      HOLDS                              CAN IT ALTER
                                                               AN ACCOUNT?
────────────────────────────────────────────────────────────────────────────
 Helpdesk member            Entra group membership                 NO
                            (no DB credential at all)

 React app                  the signed-in user's JWT               NO

 api-handler Lambda         DynamoDB + SQS write                   NO

 Adapter Lambda             one secret or IAM token,               NO
                            EXECUTE on 6 procedures          (not directly)

 Stored procedure           ALTER USER / ALTER ANY LOGIN /         YES
  (DBA-owned)               CREATEROLE / CREATE USER         — but only after
                                                               is_protected()
                                                               says so

 DBA (Entra PIM)            native privileged access               YES
                            time-bound, approved, recorded
```

Two independent enforcement points:

```
   request ──► api-handler deny-list ──► stored procedure is_protected()
               (application)                (database)
                     │                            │
                     └── a defect here ...  ...is still stopped here
```

That is the assertion every SQL file ends with, and the one that must fail:

```sql
-- connected as the portal's service account
ALTER USER spatel ACCOUNT LOCK;   -- must fail: insufficient privileges
```

If it succeeds on any platform, the boundary is decorative and the rest of the
architecture is theatre.
