# Access Model — AWS Workloads, Entra/AD Identity

**Status:** draft for review. Assumptions are flagged with `[ASSUMED]` — correct them and I'll revise.

## 1. Environment

| Item | Value |
|---|---|
| Workloads | AWS |
| Identity source of truth | Active Directory on Azure |
| AD flavour | `[ASSUMED]` Entra ID for app/console SSO + AD DS on Azure VMs for domain-joined hosts |
| AWS → identity path | `[ASSUMED]` Entra ID → SAML → AWS IAM Identity Center |
| AWS account layout | `[ASSUMED]` Organization with prod / non-prod separation |
| Compliance driver | `[ASSUMED]` none formal |

## 2. Teams and headcount

| Team | Members | Primary scope |
|---|---|---|
| Application users | `[ASSUMED]` n/a | Application UI only, no infrastructure |
| Developers | `[ASSUMED]` ? | App code, non-prod infrastructure |
| DBAs | 3 | 6 DB platforms across AWS + Azure, prod + non-prod (§5a) |
| Helpdesk | 3 | Account lifecycle, tier-1 triage |
| Windows admin | 3 | Windows EC2, AD DS, GPO |
| Network admin | 3 | VPC, TGW, firewalls, DNS, VPN |
| Unix admin | 3 | Linux EC2, patching, config mgmt |

**Three-member consequence:** no within-team maker/checker. Every team's privileged path needs an out-of-team control — see §6.

## 3. Entra ID group naming

```
ENT-<SCOPE>-<TEAM>-<LEVEL>

SCOPE  = AWSPRD | AWSNPD | AZR | APP
TEAM   = DEV | DBA | HLP | WIN | NET | UNX
LEVEL  = RO | OPS | ADM | BRK   (read-only / operate / administer / break-glass)
```

Examples: `ENT-AWSPRD-UNX-OPS`, `ENT-AWSPRD-DBA-BRK`, `ENT-AWSNPD-DEV-ADM`.

Rules:
- Groups are the only way access is granted. No direct user assignment anywhere.
- Group membership is managed in Entra, never in AWS.
- `*-BRK` groups are empty at rest. Membership is added only by JIT request (§6).

## 4. AWS Identity Center permission sets

| Permission set | Assigned groups | Prod accounts | Non-prod accounts |
|---|---|---|---|
| `PS-ReadOnly` | all admin teams, helpdesk | ✅ | ✅ |
| `PS-Developer` | `ENT-AWSNPD-DEV-ADM` | ❌ | ✅ (full, minus IAM/billing/network) |
| `PS-DevProdSupport` | `ENT-AWSPRD-DEV-RO` | ✅ read + logs/metrics only | — |
| `PS-DBA` | `ENT-AWS*-DBA-OPS` | ✅ RDS/Aurora + Redshift Serverless + EC2 on `Role=oracle,mssql` tags, Secrets Manager read; deny delete/deletion-protection actions | ✅ full |
| `PS-WindowsAdmin` | `ENT-AWS*-WIN-OPS` | ✅ EC2 (Windows tag scope), SSM, FSx | ✅ |
| `PS-UnixAdmin` | `ENT-AWS*-UNX-OPS` | ✅ EC2 (Linux tag scope), SSM, EFS | ✅ |
| `PS-NetworkAdmin` | `ENT-AWS*-NET-OPS` | ✅ VPC, TGW, R53, NFW, ELB | ✅ |
| `PS-Helpdesk` | `ENT-AWS*-HLP-RO` | ✅ read + WorkSpaces/SSM user actions | ✅ |
| `PS-BreakGlass` | `ENT-AWS*-*-BRK` | ✅ `AdministratorAccess`, 4h max session | ✅ |

Guardrails independent of permission sets:
- **SCPs** at the OU level: deny CloudTrail/Config/GuardDuty tampering, deny root use, deny region use outside approved list, deny IAM user creation (force Identity Center).
- **Tag-based scoping** (`Platform=windows|linux`, `Env=prod|nonprod`) is what keeps Windows and Unix admins out of each other's instances. This only works if tagging is enforced — add a Config rule and an SCP requiring tags on `RunInstances`.
- **No long-lived IAM users.** Workloads use roles; CI/CD uses OIDC.

## 5. OS, database and network layers

**Windows EC2** — domain-joined to AD DS. Local Administrators set by GPO to `ENT-AWSPRD-WIN-OPS` only. Unix admins and DBAs get no interactive login; DBAs reach SQL Server over the network with a SQL/Entra login, not as a host admin.

**Linux EC2** — `[ASSUMED]` SSSD joined to the same domain, or AWS Managed Microsoft AD with a one-way trust to the Azure AD DS. Sudo via `/etc/sudoers.d` fragments pushed by config mgmt:
- `ENT-AWSPRD-UNX-OPS` → full sudo, password required, `log_output` on
- `ENT-AWSPRD-DBA-OPS` → restricted command list (DB service start/stop, log reads) on DB hosts only
- developers → no prod shell; use SSM Session Manager into non-prod only

**Databases** — see §5a. Six platforms across three control planes, so this is the most complex part of the model.

## 5a. Database estate — six platforms, three control planes

| Platform | Hosting | Control plane | DBA needs OS access? | Admin identity |
|---|---|---|---|---|
| Oracle | EC2 Linux, self-managed | AWS IAM + OS + Oracle | **Yes** | `oracle` OS account + `dba` group; SYSDBA |
| SQL Server | EC2 Windows, self-managed | AWS IAM + OS + SQL | **Yes** | AD group as SQL `sysadmin` login |
| SQL Server | Azure SQL Managed Instance | **Azure RBAC** | No | Entra admin on the MI |
| MySQL | Aurora RDS | AWS IAM + engine | No | master user / IAM auth |
| PostgreSQL | Aurora RDS | AWS IAM + engine | No | `rds_superuser` / IAM auth |
| Redshift | Serverless | AWS IAM + engine | No | `sys:superuser`, IAM-federated |

### Self-managed tier — the shared-host problem

Oracle on EC2 Linux and SQL Server on EC2 Windows are the only places where DBA and OS-admin duties overlap. Draw the line at the host, not the account:

**Oracle on EC2 Linux**
- DBAs are members of OS groups `dba` and `oinstall`; sudo rule allows `su - oracle` on DB-tagged hosts only, nothing else. No general root.
- Unix admins own: kernel, patching, filesystems, kernel params (`/etc/sysctl.d` for Oracle requirements), agent installs. They do **not** get `dba` group membership — that would grant SYSDBA via OS authentication.
- DBAs own: `ORACLE_HOME`, binaries, patching via OPatch, listener, RMAN.
- Tag hosts `Role=oracle` and scope both the sudoers fragment and the AWS tag-based EC2 policy to it.
- **Licensing:** Oracle counts licensable cores by vCPU on EC2. Resizing an instance is a licensing event, so instance-type changes need an owner who tracks entitlement. Worth naming that person explicitly.
- Backups: RMAN to S3 with a dedicated instance-profile role, bucket with Object Lock and versioning, lifecycle to Glacier. DBAs must not hold `s3:DeleteObject` on the backup bucket.

**SQL Server on EC2 Windows**
- Grant an AD group (`ENT-AWSPRD-DBA-OPS`) the SQL Server `sysadmin` server role. Never individual logins.
- DBAs need two Windows user rights on these hosts — *Perform volume maintenance tasks* (instant file initialization) and *Lock pages in memory* — granted by a GPO scoped to the SQL host OU, not by making DBAs local administrators.
- Local Administrators on SQL hosts stays with the Windows admin team. If DBAs need service-account or cluster changes, that's a joint task, which is a reasonable control with three people on each side.
- Windows admins hold local admin but should **not** be in SQL `sysadmin`. Note the residual risk: a local admin can always escalate into SQL Server. Detective control, not preventive — enable SQL audit for `sysadmin` role changes and ship it off-host.
- Backups to S3 via dedicated role, same Object Lock treatment as Oracle.

### Managed AWS tier

**Aurora MySQL / Aurora PostgreSQL**
- No OS access exists, which removes the whole problem. DBA power comes from the master user and `rds_superuser` (Postgres) — note neither is a true superuser; some tasks (certain extensions, `pg_stat_statements` config) need parameter groups instead, which is an AWS IAM action.
- Prefer **IAM database authentication** for human access, mapped to the Identity Center role. That eliminates shared passwords and ties DB sessions to a named identity in CloudTrail.
- Master-user credentials in Secrets Manager with managed rotation, and the secret's resource policy should exclude developers.
- The destructive actions to deny in `PS-DBA` on prod: `rds:DeleteDBCluster`, `rds:DeleteDBInstance`, `rds:ModifyDBCluster` on deletion protection and backup retention. Route those through break-glass.
- Parameter-group changes on prod touch availability — treat as change-managed, not routine.

**Redshift Serverless**
- No instances, no master-user model in the usual sense. Access is namespace + workgroup, and admin credentials should be the Entra-federated route (`GetCredentials` via IAM) rather than a static admin password.
- DBAs own namespace/workgroup config, RA3 base capacity and **usage limits** — set these, because serverless spend is the main failure mode here.
- Redshift needs IAM roles attached to the namespace for `COPY`/`UNLOAD` to S3 and for Spectrum. Those roles are a privilege-escalation path out of the warehouse into S3, so the trust policy and the S3 scope need review by someone outside the DBA team.
- Developers/analysts get database-level grants and data shares, never namespace admin.

### Azure SQL Managed Instance — different control plane

This is the one platform not governed by AWS IAM at all, and it's easy to leave ungoverned.
- Azure RBAC role `SQL Managed Instance Contributor`, scoped to the MI's resource group only, assigned to `ENT-AZR-DBA-OPS` — not at subscription scope.
- Set the **Entra admin** on the MI to the DBA group, not an individual, and disable or vault the SQL authentication admin login.
- Put the Azure RBAC assignment behind the same PIM activation as the AWS break-glass, so privileged time is bounded on both clouds.
- Connectivity: MI lives in an Azure VNet with a private endpoint. Applications in AWS reach it over the existing AWS↔Azure link. That path is jointly owned by network admins (routing, DNS resolution for `*.database.windows.net` private zone) and DBAs (MI subnet, NSG for MI ports). Define who owns which half now, because this is the most likely source of a confusing outage.
- Backups, TDE and long-term retention are Azure-native. They need to appear in the same backup reporting as the AWS estate, otherwise nobody notices when the Azure side fails.

### Non-DBA access, all platforms

| Role | Prod | Non-prod |
|---|---|---|
| Developers | read-only via IAM/AD auth; no DML, no DDL | owner |
| Applications | one service account per app per DB, least privilege, Secrets Manager / Key Vault with rotation | same |
| Helpdesk | none | none |
| Windows/Unix/Network admins | none at DB level (OS-level only, per above) | none |

All prod DDL goes through the change process. A DBA running ad-hoc prod DDL from a session is the thing the model is designed to prevent.

### Coverage risk

Three DBAs covering Oracle, SQL Server (two hosting models), MySQL, PostgreSQL and Redshift is thin. Oracle and Redshift in particular tend to concentrate in one person. Worth documenting, per platform, who is primary and who is secondary, and funding the secondary's training. If any platform has a single capable person, that's your real availability risk, ahead of anything in the access model.

## 5b. Network and helpdesk

**Network** — network admins own VPC/TGW/route tables/firewall rules/DNS exclusively. Nobody else gets `ec2:AuthorizeSecurityGroupIngress` on prod; security group changes come from infrastructure-as-code review. This is where a 3-person team most often causes outages, so IaC plus peer approval matters more here than elsewhere.

**Helpdesk** — password reset, group membership for non-privileged groups, account enable/disable, MFA re-enrol. Explicitly denied: membership changes to any `*-ADM` or `*-BRK` group, and any Domain Admin-equivalent right. Use Entra administrative units or a delegated PIM role, not Account Operators.

## 6. Privileged access controls (the compensating controls for 3-person teams)

1. **Entra PIM for every `*-ADM` and `*-BRK` group.** Eligible, not active. Activation requires justification + approval + MFA, max 4–8 hours.
2. **Cross-team approval.** A Unix admin's break-glass is approved by the Windows or network lead, never by their own team. With three people per team, self-approval within a team is effectively no approval.
3. **MFA everywhere**, phishing-resistant for all admin groups. Conditional Access: admin sign-in only from managed devices and expected locations.
4. **Session recording** for prod: SSM Session Manager logging to S3+CloudWatch, Windows via recorded bastion or Azure Bastion. Logs go to an account the admins can't write to.
5. **Tier-0 isolation.** AD DS domain admin work happens from a dedicated privileged access workstation, and those accounts never touch email or the internet.
6. **Quarterly access review.** 15 admins is small enough to review by hand in an hour. Owner: whoever holds the security role `[ASSUMED]` — needs naming.

## 7. Escalation

```
Application user → Helpdesk (tier 1)
                      ├── app/data issue    → Developers → DBAs
                      │        └── DB on EC2 (Oracle/SQL Svr) → DBA + Unix/Windows admin jointly
                      │        └── Azure SQL MI connectivity  → DBA + Network admin jointly
                      ├── Windows/AD issue  → Windows admin
                      ├── Linux issue       → Unix admin
                      └── connectivity      → Network admin
                                 └── unresolved / multi-domain → infra lead → vendor (AWS/MS support)
```

With three per team, publish a single rotation calendar covering all four admin teams so helpdesk knows who to page without guessing. Define one severity scale, and for Sev-1 page two teams at once rather than escalating serially.

## 8. Open questions

1. Entra ID only, AD DS on Azure VMs, or both? Does AWS have a Managed Microsoft AD with a trust, or do Linux hosts bind directly across the Azure link?
2. How many developers and application users?
3. ~~Which database engines~~ — answered, see §5a. Follow-ups: Oracle licensing BYOL or license-included, and who owns entitlement tracking? Which platforms have only one capable DBA?
4. One AWS account or an Organization? Prod and non-prod separated?
5. Who owns security and access reviews? Is there an infra lead above the four admin teams?
6. Any compliance obligation now or expected?
7. Is infrastructure managed as code today, or by console/portal?
