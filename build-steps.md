# End-to-end build steps

Two flows to complete. They are not independent: the delivery flow must exist
before most of the runtime flow can be deployed, because nothing deploys from a
desktop.

## Where we are

| Built | Status |
|---|---|
| Design: `portal-plan.md`, `access-model.md` | Approved |
| React prototype with dummy data | **Demo approved**, not wired to an API |
| Database objects, 5 platforms (`db/`) | Written, **never executed** |
| Adapter Lambdas, 5 platforms (`services/adapters/`) | Compile, **untested** |
| Agent bootstrap (`ops/agent/`) | Written, never run |
| Pipeline skeleton (`azure-pipelines.yml`) | Skeleton only |
| Phase 0 spike scripts (`spike/`) | Written, not run |

Everything else below is to do.

---

# Part A — Continuous delivery flow

Build this first. Until it exists, the runtime components have no way to reach
AWS.

## A1. Source control

1. Create the Azure Repos repository; push the current tree as the initial
   commit.
2. Branch policy on `main`: pull request required, minimum one reviewer, build
   validation against the `validate` stage, no direct push.
3. **Path-based reviewer policy**: changes under `packages/catalogue_data/**`
   and `db/**` require a DBA reviewer. This is the control that stops a
   privileged role definition reaching production, not a process nicety.
4. `.gitignore` for `node_modules`, `dist`, `__pycache__`, `.venv`, `cdk.out`.
5. Enable the secret-scanning push protection available in your Azure DevOps
   tier; `gitleaks` in the pipeline is the backstop, not the only line.

**Gate:** a test PR cannot be completed without a reviewer.

## A2. AWS account structure

1. Two accounts in the Organization: `portal-dev` and `portal-prod`. Separate
   accounts, not a prefix inside one.
2. Service control policies at the OU: deny CloudTrail/Config/GuardDuty
   tampering, deny root use, deny regions outside the approved list, deny IAM
   user creation so everything goes through Identity Center.
3. Identity Center permission sets: `PS-PortalDev` (read-only, for your desktop
   if you later want it) and the CDK deploy role used only by the agent.
4. Budget alarm on the dev account at a low threshold. Dev accounts leak money
   through forgotten resources more reliably than through anything else.

**Gate:** `aws sts get-caller-identity` from the agent returns the expected role.

## A3. Build agent

1. Launch the RHEL EC2 instance in a **private subnet** of the dev account,
   `t3.small`, no public IP.
2. Instance profile carrying the CDK deploy role. No access keys anywhere.
3. Security group: **no inbound rules at all**; outbound 443 to
   `dev.azure.com` and AWS APIs via NAT, plus the five database ports to the
   dev targets.
4. Run `ops/agent/bootstrap-agent.sh` with `AZP_URL`, `AZP_POOL`, `AZP_TOKEN`.
5. Revoke the registration PAT afterwards — the agent holds its own credential
   from that point.
6. Convert the bootstrap into an Ansible playbook or user-data in the repo, so
   the host is rebuildable. It is the single point of failure for every deploy.
7. Restrict the agent pool to the specific pipeline in pool security.

**Gate:** agent shows Online in Azure DevOps; a one-step pipeline printing
`get_caller_identity` succeeds.

## A4. CDK bootstrap and app skeleton

1. `cdk bootstrap` both accounts with `--trust` naming **only the agent's deploy
   role**, so `cdk deploy` from a desktop fails on permissions rather than on
   discipline.
2. CDK app in Python, one stack per concern:
   `NetworkStack`, `DataStack`, `IdentityStack`, `ApiStack`, `AdapterStack`,
   `WebStack`, `ObservabilityStack`.
3. Pass VPC and subnet ids as **context or SSM parameters**, never
   `Vpc.from_lookup`. Lookups need live credentials at synth time, which breaks
   synth under a read-only profile and makes the pipeline non-deterministic.
4. `cdk.json` with `app: uv run python app.py`.

**Gate:** `cdk synth --all` succeeds on the agent with no AWS calls.

## A5. Pipeline — validate stage

Runs on every branch push, so feedback does not require a PR.

1. `gitleaks detect --exit-code 1` first, before anything else.
2. `uv sync --frozen`, then `ruff check`, `ruff format --check`, `mypy`.
3. `pytest` with coverage; publish results.
4. **Catalogue validator** (`packages/catalogue_data/validate.py`): rejects any
   entry referencing `db_owner`, `sysadmin`, `SYSDBA`, `rds_superuser`,
   `GRANT OPTION`, `WITH ADMIN OPTION`, and rejects any prod-targeted entry that
   is not read-only. **This failing must fail the build.**
5. `cdk synth --all`.
6. `npm ci && npm run build` for the frontend.

**Gate:** a PR adding a write role to the prod catalogue fails the build.

## A6. Pipeline — package and deploy to dev

1. Build each Lambda artifact **on the agent**:
   `uv pip install -r requirements.txt --target build/<name>`, copy `common/`
   and `handler.py`. Linux x86_64 wheels, which is what Lambda needs —
   `psycopg[binary]` and `pymssql` built on Windows would fail at runtime.
2. RDS CA bundle Lambda layer, mounted at `/opt/rds-ca-bundle.pem`.
3. `cdk deploy --all --require-approval never`.
4. **Database migrations** via the Python runner, from the agent because it is
   inside the VPC — Microsoft-hosted agents cannot reach private Aurora at all.
   Versioned, idempotent, recorded in a `schema_history` table per target.
5. Frontend: upload `dist` to S3, then CloudFront invalidation.
6. `pytest tests/e2e`, then `pytest tests/negative`.

**Gate:** the negative suite passes. It asserts what the portal refuses, which
matters more than the happy path.

## A7. Pipeline — production

1. **A second agent host in the prod account, in its own pool.** A shared pool
   lets anyone who can edit pipeline YAML run code on a host holding prod deploy
   credentials.
2. `cdk diff` published as an artifact and visible in the approval.
3. Azure Pipelines Environment with a manual approval check.
4. Deploy, migrate, smoke test.
5. Rollback: re-deploy the previous commit. Database migrations must be
   forward-only and additive, because the procedures are the privilege boundary
   and a half-rolled-back boundary is worse than an old one.

**Gate:** a prod deploy cannot complete without a human reading the diff.

## A8. Observability

1. Alarms: DLQ depth > 0, Step Functions execution failures, adapter error
   rate, authorization-failure spike, Lambda throttles, p99 latency per adapter.
2. Dashboard: requests by operation, outcome split (success/refused/failed),
   per-adapter latency, audit write failures.
3. Alarm on **zero audit writes while operations are succeeding** — that
   combination means the audit path has silently broken, which is the one
   failure mode nobody notices.

---

# Part B — Runtime flow

Order matters: identity, then data, then the API, then the UI. Each step is
deployable and testable on its own.

## B1. Identity (Entra)

1. App registration for dev: SPA platform, redirect URIs
   `http://localhost:5173` and the dev CloudFront URL. Authorization code +
   PKCE, **no client secret** — a public SPA client must not have one.
2. Expose an API scope, e.g. `api://db-portal/access`, and add it to the SPA's
   permissions so tokens carry the right audience.
3. Groups: `ENT-APP-DBPORTAL-HLP`, `-DBA`, `-AUD`. Emit group claims in the
   token, or use app roles if you prefer role claims.
4. Conditional Access on the groups: MFA required, managed devices for the DBA
   group.
5. Separate app registration for prod. Never share one across environments.

**Gate:** a token from the dev app registration validates against the issuer,
audience and signature, and carries the expected group claim.

## B2. Networking and secrets

1. Private subnets for the adapters; VPC endpoints for Secrets Manager,
   DynamoDB, SQS, KMS, STS, CloudWatch Logs so nothing traverses the internet.
2. One security group per adapter, each allowed to reach exactly one platform's
   port on the specific target. Not one shared group.
3. Secrets: one per Oracle and SQL Server target, rotation enabled, resource
   policy granting read to that adapter's role **only**.
4. Aurora and Redshift: IAM database authentication and `GetCredentials`
   instead, so no secret exists to leak or rotate.

**Gate:** from the agent, `nc -vz` reaches all five dev targets; from a
developer machine, nothing does.

## B3. Database objects

1. Run `db/01` … `db/05` against dev, then test. **Skip the PROD-ONLY sections**
   on non-prod.
2. Run every negative test in each file, individually.
3. Run the key assertion on each platform as the service account:
   `ALTER USER spatel ...` must fail with insufficient privileges.
4. SQL Server only: complete the certificate signing in section 6. Do **not**
   use `TRUSTWORTHY ON`. Add a pipeline step that re-signs after any procedure
   change, because `ALTER PROCEDURE` silently drops the signature.
5. Agree the numeric error-code vocabulary across all five platforms
   (`PORTAL-1001:` style prefix) and update `common/errmap.py` to drop keyword
   matching.

**Gate:** 5 platforms × 6 operations verified by hand, and the privilege
assertion fails on all five.

## B4. Data layer

1. DynamoDB tables: `requests` (state, idempotency key as the key),
   `audit` (queryable window), `targets` (inventory), `grants` (TTL tracking).
   On-demand billing, point-in-time recovery on.
2. S3 audit bucket with **Object Lock in compliance mode**, versioning,
   lifecycle to Glacier. The portal's role must not hold `s3:DeleteObject`.
3. DynamoDB stream from `audit` to the exporter that appends to S3.

**Gate:** an audit row cannot be deleted using the portal's own role.

## B5. Adapters

1. One Lambda per platform, in the VPC, with its own execution role.
2. Per-role IAM: `secretsmanager:GetSecretValue` on its own secret ARN only,
   or `rds-db:connect` on the specific `dbuser` resource, or
   `redshift-serverless:GetCredentials` on the specific workgroup. Nothing else.
3. Reserved concurrency per adapter, so one platform's outage cannot exhaust
   account concurrency and take the others down.
4. Timeouts: function timeout above the query timeout, both well below the
   Step Functions task timeout.
5. Invoke each adapter directly with a test event for all six operations,
   including the refusal cases, before any orchestration exists.

**Gate:** each adapter returns `refused` for a protected account and `failed`
for an unreachable target, with before/after state in both cases.

## B6. Catalogue and target inventory

1. Role definitions as YAML in `packages/catalogue_data/`, DBA-authored,
   PR-reviewed, deployed by the pipeline. **Not editable in the portal.**
2. Target inventory: 15 entries (5 platforms × dev/test/prod) with endpoint,
   platform, environment and owning team.
3. `catalogue-service` Lambda serving both to the UI.
4. Deploy-time validation as in A5.4.

**Gate:** the UI's role dropdown offers only roles mapped to the selected
target.

## B7. Orchestration

1. Step Functions state machine per request:
   `validate → resolve catalogue → execute → verify → audit → notify`.
2. **Map state for bulk operations**, with per-item results. A request across
   15 targets will partially fail, so a single success flag is wrong — this is
   the behaviour the prototype already demonstrates.
3. Retries on `failed` only, with exponential backoff. **Never retry a
   `refused`** — retrying a protected-account attempt generates noise and looks
   like an attack in the audit log.
4. SQS between the API and the state machine, with a DLQ.
5. Idempotency: conditional write on the key in DynamoDB, so a replay returns
   the original result rather than re-applying.

**Gate:** a bulk request where one target is unreachable returns 14 successes
and 1 failure, with 15 audit entries.

## B8. API

1. API Gateway HTTP API with a JWT authorizer validating issuer, audience,
   signature and expiry against Entra.
2. `api-handler` Lambda: Pydantic validation, authorization from group claims,
   environment and target scope check, protected-account deny-list (the
   application-side copy), idempotency key assignment, enqueue.
3. Rate limits per user and per target, with an alarm. A helpdesk account
   suddenly locking forty accounts should be throttled, not executed.
4. CORS allowing `http://localhost:5173` **in the dev stack only**, behind a
   CDK context flag so it is structurally impossible in prod.

**Gate:** a token without the helpdesk group claim receives 403, and the attempt
is audited.

## B9. Frontend

1. Replace `src/mockApi.ts` with a real API client. Keep the same function
   signatures — the prototype's contract was written to match.
2. MSAL browser for OIDC with PKCE; tokens in memory, silent renew. **Not
   `localStorage`.**
3. TanStack Query for server state, polling or websocket for long-running bulk
   requests.
4. Keep every behaviour the demo established: disabled actions on protected
   accounts, the federated-account explanation, per-target bulk results, the
   live password policy checklist, the warning that PostgreSQL and Redshift
   cannot force a change at next login.
5. Host on S3 + CloudFront with Origin Access Control, WAF on the distribution.

**Gate:** the approved demo flows work against real dev databases.

## B10. The remaining runtime pieces

1. **TTL expiry**: EventBridge schedule → Lambda → revoke expired grants. With
   no approval gate on prod grants this is a primary control, not an optional
   extra.
2. **Notifications**: SES or SNS to the account owner and owning DBA on every
   prod action.
3. **Monthly review export**: prod grant and action activity, for the DBA
   review that compensates for the absent approval step.
4. **Break-glass runbook**: what DBAs do when the portal is down. Helpdesk gets
   no bypass.
5. **Manual runbook** for Azure SQL Managed Instance, the one platform with no
   self-service route.

---

# Ordering

```
A1 → A2 → A3 → A4 → A5        delivery skeleton, nothing deployed yet
          ↓
B1, B2 in parallel            identity and network
          ↓
B3                            database objects + phase 0 verification  ← hard gate
          ↓
B4 → B5 → B6                  data, adapters, catalogue
          ↓
A6                            dev deploy pipeline working end to end
          ↓
B7 → B8 → B9                  orchestration, API, UI
          ↓
A7 → B10 → A8                 prod pipeline, controls, observability
```

**B3 is the real gate.** If the stored-procedure boundary does not hold on a
live database, everything above it is built on a false assumption. Nothing in
B4 onwards should start until the privilege assertion fails correctly on all
five platforms.
