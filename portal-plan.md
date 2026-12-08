# DB Account Admin Portal — High-Level Plan

**Purpose:** let the 3-person helpdesk team lock/unlock database user accounts and grant predefined roles across the **five AWS-hosted platforms** in §5a of `access-model.md`, without holding database privileges themselves. Azure SQL Managed Instance is excluded (§2).

**Status:** plan approved to build. No code yet.

## 0. Decisions locked

| Question | Decision | Consequence |
|---|---|---|
| Build the portal? | **Go** | Volume justifies it over SSM Automation |
| Platforms | 5 AWS-hosted only | Managed Instance permanently out of scope, handled manually by DBAs (§2) |
| Pipeline agent | **EC2 in AWS**, RHEL, private subnet | Instance profile, no stored keys; agent reaches private Aurora for migrations |
| Git + CI | Azure Repos + Azure Pipelines, self-hosted pool | — |
| Password reset | **Out of phase 1** | See risk R1 below |
| DBA approval on prod grants | **Not required** | See risk R2 below — drives a hard constraint on the catalogue |
| Aurora MySQL | **8.0 (Aurora v3)** | `ACCOUNT LOCK / UNLOCK` available; no workaround needed |
| Application owner | **DBA team** | See risk R3 below |

### R1 — No password reset means the portal may not reduce ticket volume much

Password reset is typically the largest share of database account tickets. Phase 1 delivers lock/unlock and role grants only, so measure ticket volume before and after. If reset still dominates after phase 2, revisit it as phase 5 rather than assuming the portal has solved the problem.

### R2 — No approval gate makes the catalogue the only control on prod grants

With no approval step, any of the three helpdesk members can grant any catalogue role on prod unilaterally and immediately. That is acceptable **only** under a hard constraint:

> **Prod catalogue entries must be read-only roles. No write, DDL, or execute-privilege roles may target a prod database.**

This is enforced at deploy time by the catalogue validator, not by convention, and the validator failing the build is the control. The day someone adds a prod write role to the catalogue, the absence of an approval gate becomes a material risk and approvals must be reintroduced. Record that as a review trigger.

Compensating controls, all mandatory given no approval:
- TTL on every prod grant (§5) — now non-optional, not a recommendation
- Notification to account owner and owning DBA on every prod action
- Rate limiting per user and per target, alarmed
- Monthly review of prod grant activity by a DBA

### R3 — DBA team owning the application needs a skills answer

The DBA team now owns a TypeScript/React/Lambda application, authors the role catalogue, and holds the approval-equivalent authority. Three concentration points in one three-person team. Mitigations:

- Keep the codebase small and boring. Every dependency is something the DBA team must patch.
- Automate dependency updates (Dependabot equivalent in Azure Repos) and schedule Node runtime upgrades; Lambda runtimes reach end of support on a fixed timetable.
- Name a secondary owner outside the DBA team for the AWS infrastructure layer — the Unix or Windows admin team is a reasonable fit for the agent host and the CDK stacks.
- **[DECIDE]** Confirm the DBA team has, or will acquire, TypeScript capability. If not, this is the argument for revisiting the SSM Automation option, which they could maintain in SQL and YAML.

---

## 1. Core principle

Helpdesk holds **no database credentials and no database-level IAM**. The portal's backend service identity holds the privilege. Every helpdesk action is a brokered, whitelisted, audited operation.

```
Helpdesk member ──Entra SSO──> Portal ──> Lambda (holds DB credential) ──> Database
                                  │
                                  └──> Immutable audit log
```

Three properties follow from this, and they're the entire justification for building the portal instead of handing out DBA tooling:

1. **Bounded capability.** The portal can only do what it implements. A direct DB session can do anything the login allows.
2. **Attributable audit.** Every action ties to a named Entra identity, with before/after state, in a store the actor can't edit.
3. **Revocable in one place.** Removing someone from an Entra group ends their portal access to all five platforms at once.

If helpdesk is also granted direct DB access "as a fallback", all three properties are lost. Fallback should instead be a break-glass DBA path (§8).

---

## 2. Scope

### In scope
| Operation | Risk | Approval |
|---|---|---|
| Unlock a locked account | Low | None — self-service |
| Lock / disable an account | Low–medium | None, but notify owner |
| Grant a predefined role | **Medium–high** | None — prod catalogue restricted to read-only roles (R2) |
| Revoke a predefined role | Low | None |
| View account status & role membership | None | None |

### Explicitly out of scope
Password resets and rotation, creating or dropping accounts, ad-hoc SQL, schema changes, defining new roles, and anything touching the protected-account deny-list (§7).

**Azure SQL Managed Instance is out of scope entirely.** Not phased, not planned. The portal targets the five AWS-hosted platforms only, and no backend component connects to any Azure data service.

Two consequences to handle:

- **MI account requests go to the DBA team**, handled with native tooling under the existing PIM path. Write that runbook — it's the one platform with no self-service route.
- **Audit coverage is split.** MI account changes never appear in the portal's audit store, so an estate-wide access review has to stitch the two together manually.

The adapter boundary in §4 stays platform-agnostic as good design, not as preparation for adding MI later.

### Deliberately deferred
**[DECIDE]** Password reset is the single most common helpdesk request. It's excluded here because it needs separate thinking about credential delivery and because most of these platforms should move to Entra/IAM authentication where there's no DB password to reset. Confirm whether you want it in phase 1 anyway.

---

## 3. The hard part: five platforms, five different mechanics

"Lock an account" is not one operation. This is where the real effort sits, and it drives the whole design toward a per-platform adapter pattern.

| Platform | Lock mechanism | Role grant | Notes |
|---|---|---|---|
| Oracle on EC2 | `ALTER USER … ACCOUNT LOCK / UNLOCK` | `GRANT role TO user` | Clean semantics. Reach listener over VPC. |
| SQL Server on EC2 | `ALTER LOGIN … DISABLE / ENABLE` | `ALTER ROLE … ADD MEMBER` | Login vs. user distinction matters — disable at login, grant at DB-user level. Policy lockout unlock differs from disable. |
| Aurora MySQL 8.0 | `ALTER USER … ACCOUNT LOCK / UNLOCK` | `GRANT role` | Confirmed 8.0 / Aurora v3 — native lock available, no workaround needed. |
| Aurora PostgreSQL | **No lock primitive.** Use `ALTER ROLE … NOLOGIN` or `VALID UNTIL` | `GRANT role TO user` | "Locked" is a convention you define. `NOLOGIN` doesn't terminate existing sessions — decide whether to also terminate. |
| Redshift Serverless | `ALTER USER … PASSWORD DISABLE` and/or `CONNECTION LIMIT 0` — **verify against your version** | `GRANT role` (RBAC, newer versions) | IAM/Entra-federated users aren't local users, so there may be nothing to lock. Needs investigation. |

Three consequences:

1. **"Locked" must be defined as a portal-level concept**, mapped per platform, with the differences documented in the UI. Helpdesk should see one consistent verb; the adapter handles reality.
2. **Some accounts can't be locked at the database at all** — IAM-federated users on Redshift and Aurora aren't local database users, so there may be nothing to lock. For those the portal must refuse clearly or route to an identity-side workflow. Silent no-ops are the worst outcome. Resolve this in phase 0.
3. **Verification spike needed before build.** Items marked "verify" above should be tested by hand against your actual versions first. **[DECIDE]** I'd make this a one-week spike as phase 0.

---

## 4. Architecture

### Frontend
- **React + TypeScript**, Vite, React Router, TanStack Query for server state, React Hook Form + Zod for validation. Component library **[DECIDE]** — MUI or shadcn/ui.
- Hosted **S3 + CloudFront** (OAC, no public bucket), **AWS WAF** on the distribution.
- Auth: **OIDC authorization code + PKCE against Entra ID**. Tokens in memory, refresh via silent renew. No tokens in `localStorage`.
- **[DECIDE] Cognito or direct Entra?** Direct Entra OIDC is simpler and keeps one IdP. Cognito adds a layer but gives you Identity Pools if you later need AWS-signed requests from the browser. My recommendation: direct Entra, API Gateway JWT authorizer.

### API and compute
- **API Gateway HTTP API** with a JWT authorizer validating Entra tokens (issuer, audience, signature, expiry).
- **Lambda**, TypeScript on Node 20, one function per bounded concern rather than one monolith:
  - `api-handler` — request validation, authorization, enqueue
  - `adapter-oracle`, `adapter-mssql`, `adapter-mysql`, `adapter-postgres`, `adapter-redshift` — one per platform, each in VPC private subnets. The adapter interface stays platform-agnostic so a sixth platform is an adapter, not a redesign.
  - `catalogue-service` — serves the role catalogue and target inventory
  - `audit-writer` — single writer to the audit store
- **Step Functions** orchestrates each request: validate → authorize → (approve) → execute → verify → audit → notify. Gives you retries, timeouts, idempotency and a visual trail per request, which matters when an operation half-fails across platforms.
- **SQS** between API and execution, with DLQ. Keeps the UI responsive and absorbs DB unavailability.

### Data
- **DynamoDB** — request state, role catalogue, target inventory, cached account status. Streams feed the audit writer.
- **Audit store** — DynamoDB for query plus append-only export to **S3 with Object Lock (compliance mode)**. The portal's own role must not hold `s3:DeleteObject` on it. **[DECIDE]** retention period.
- **Secrets Manager** — one secret per target DB, rotation enabled. Only the matching adapter's role can read its secret. Prefer **IAM database authentication** for Aurora and Redshift so there's no stored password at all.

### Networking
- Lambdas in **private subnets**, security groups allowing only the specific DB ports to specific targets. VPC endpoints for Secrets Manager, DynamoDB, SQS, KMS so nothing traverses the internet.
- **No cross-cloud connectivity.** All five targets sit inside the AWS VPC. The only non-AWS endpoint in the whole system is the Entra sign-in, which happens browser-to-Entra over public HTTPS. No backend component makes an outbound call outside AWS, and nothing depends on the AWS↔Azure network link.

### Operations
- **IaC: AWS CDK in TypeScript** **[DECIDE]** (or Terraform if that's your existing standard — matching what you already use matters more than which).
- CI/CD via **GitHub Actions with OIDC to AWS** (no stored keys), or CodePipeline. Separate non-prod and prod accounts, manual approval gate to prod.
- CloudWatch logs/metrics/alarms, X-Ray tracing, dashboard for request volume, failure rate and adapter latency. Alarm on DLQ depth and on any authorization failure spike.

---

## 5. The role catalogue — the most important safety control

A "predefined role" is a business-level name that maps to concrete grants per platform:

```
HR_Reporting_ReadOnly
  ├── oracle-prod-01     → GRANT HR_RO_ROLE
  ├── aurora-pg-prod     → GRANT hr_readonly
  └── mssql-ec2-prod-01  → ALTER ROLE db_datareader ADD MEMBER
```

A business role may span several of the five platforms. If the same logical access also exists outside the portal's scope, note it in the entry's description so whoever handles the manual side knows it's part of the same grant.

Non-negotiable properties:

- **DBAs author the catalogue. Helpdesk cannot create or edit entries.** If helpdesk can define a role, they can define one that grants `db_owner`, and the portal becomes a privilege-escalation tool.
- **Catalogue lives in Git**, reviewed by PR, deployed through the pipeline. Not editable in the portal UI. Change history for free.
- **Validation at deploy time:** reject any catalogue entry that references a protected role (`SYSDBA`, `sysadmin`, `db_owner`, `rds_superuser`, `GRANT OPTION`, `WITH ADMIN OPTION`). This is a hard-coded deny-list, not a configuration.
- **Each entry names an owner** who is accountable for what it grants, plus a plain-language description that helpdesk can understand without reading SQL.
- **TTL on every prod grant — mandatory.** Auto-expiry, built in phase 1. With no approval gate (R2) this is a primary control, not an optional extra.
- **Prod entries must be read-only.** The validator rejects any prod-targeted entry granting write, DDL or execute privileges. This is the constraint that makes "no approval gate" acceptable.

---

## 6. Authorization inside the portal

Entra group membership drives it; the portal does not maintain its own user store.

| Entra group | Capability |
|---|---|
| `ENT-APP-DBPORTAL-HLP` | Lock/unlock, grant/revoke catalogue roles, within assigned scope |
| `ENT-APP-DBPORTAL-DBA` | All of the above + catalogue authorship + full audit + application ownership |
| `ENT-APP-DBPORTAL-AUD` | Read-only audit access (for review, no actions) |

**No approval workflow is built** (R2). Helpdesk acts directly on both environments. Scope restriction by environment and target is still implemented, because it's what lets you narrow prod later without a redesign — but in phase 2 prod opens to all helpdesk members for the read-only catalogue.

---

## 7. Guardrails

1. **Protected-account deny-list**, hard-coded: `SYS`, `SYSTEM`, `SYSMAN`, `sa`, `rdsadmin`, `rdsrepladmin`, `postgres`, `awsuser`, all application service accounts, all DBA personal accounts. The portal refuses, with a clear message.
2. **No privileged role grants, ever** — see §5.
3. **Parameterized statements only, from a fixed template set.** No string-concatenated SQL. The adapter's allowed statements are a closed set; account names are validated against a strict pattern and bound as parameters.
4. **Idempotency keys** on every request so a retry can't double-apply.
5. **Rate limits** per user and per target. A helpdesk account suddenly locking forty users should be throttled and alarmed, not executed.
6. **Verify-after-write.** The adapter reads back the account state and records before/after. Report actual state, not assumed success.
7. **Separate non-prod and prod deployments** with distinct credentials. No cross-environment reachability.
8. **Break-glass stays with DBAs.** When the portal is down, DBAs use native tooling under the existing PIM path. Helpdesk does not get a bypass.
9. **Notify the account owner and the owning DBA** on every prod action. Detection by the affected party is a cheap, effective control.

---

## 8. Phasing

| Phase | Content | Estimate |
|---|---|---|
| **0 — Spike** | Verify lock/grant semantics per platform against your real versions. Confirm VPC reachability to all five targets. Resolve the IAM-federated-user question on Redshift and Aurora. | ~3–4 days |
| **1 — MVP** | Two platforms (recommend **Aurora PostgreSQL + SQL Server on EC2** — one managed, one self-managed, covering both patterns). Lock/unlock + read-only role grants. Full auth, audit, IaC, CI/CD. Non-prod only. | 4–6 weeks |
| **2 — Prod** | Prod targets, notifications, scope restrictions, TTL expiry job, rate limiting. No approval workflow (R2). | 1.5–2 weeks |
| **3 — Remaining platforms** | Oracle, Aurora MySQL, Redshift Serverless. Redshift last — the federated-user question in §3 may reduce it to read-only status display. | 1–2 weeks each |
| **4 — Hardening** | Load/failure testing, DR, runbooks, access review reporting, helpdesk training. | 2 weeks |

Phase 1 deliberately builds the full enterprise scaffolding for only two platforms. Adding the fifth platform should then be an adapter, not a redesign.

Total: roughly 9–13 weeks to all five platforms in production.

---

## 9. Remaining open items

All six blocking questions are answered in §0. These remain, none of them blocking the start:

1. **Direct Entra OIDC or Cognito?** Recommendation: direct Entra, API Gateway JWT authorizer. One IdP, less to own.
2. **CDK or Terraform?** Recommendation: CDK in TypeScript, so the whole repo is one language the DBA team maintains.
3. **Audit retention period**, and whether anything external sets it. Default proposal: 7 years in S3 Object Lock, 90 days queryable in DynamoDB.
4. **Does the DBA team have TypeScript capability?** (R3) The one answer that could still change the approach.
5. **Secondary owner for the AWS infrastructure layer** — suggest Unix admin team for the agent host and CDK stacks.
6. **Component library** — MUI or shadcn/ui. Low stakes.
