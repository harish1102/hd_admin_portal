# IAM permissions

Every principal in the project, what it needs, and what it must never hold.

The design rests on each layer holding strictly less privilege than the one
below it. That only holds if these policies are written as narrowly as listed
here — a single wildcard in the wrong place collapses the whole model.

```
Helpdesk member      Entra group membership only. NO AWS IAM AT ALL.
Developer desktop    none (no AWS CLI installed)
RHEL build agent     assume CDK roles, publish web assets
Adapter Lambdas      one credential source + one database, each
Service Lambdas      one table or queue, each
Step Functions       invoke 5 adapters + 1 audit writer, nothing else
```

---

## 1. Humans

### 1.1 Helpdesk team (3 people)

**No AWS IAM permissions. None.**

Their only grant is membership of `ENT-APP-DBPORTAL-HLP` in Entra. If a helpdesk
member ever appears in an IAM policy or an Identity Center assignment, the
portal has been bypassed and its audit trail becomes advisory.

### 1.2 Developer desktop

**No AWS permissions.** The AWS CLI is not installed, the frontend runs against
the deployed dev API, and nothing deploys from a desktop.

If you later want read-only investigation from the desktop, add an Identity
Center permission set with the AWS managed `ReadOnlyAccess` policy plus:

| Action | Resource | Why |
|---|---|---|
| `ssm:StartSession` | the one tunnel instance | port-forward to private databases for Toad/SSMS/pgAdmin |
| `ssm:SendCommand` | — | **do not grant**; turns a tunnel into remote execution |

### 1.3 DBA team

Native database access under Entra PIM, not AWS IAM, plus an Identity Center
permission set for break-glass:

| Permission set | Policy | Session |
|---|---|---|
| `PS-PortalBreakGlass` | `AdministratorAccess` | 4 hours max, PIM-activated, cross-team approval |

### 1.4 One-time bootstrap (you, during setup)

Needed once per account to run `cdk bootstrap` and create the SCPs. Use a
PIM-activated admin session, then stop using it.

| Action | Resource | Note |
|---|---|---|
| `cloudformation:*` | `CDKToolkit` stack | creates the bootstrap roles |
| `iam:CreateRole`, `iam:PutRolePolicy`, `iam:AttachRolePolicy` | `cdk-*` roles | bootstrap roles |
| `s3:CreateBucket`, `s3:PutBucketPolicy` | `cdk-*-assets-*` | asset bucket |
| `kms:CreateKey`, `kms:PutKeyPolicy` | — | bootstrap key |
| `ecr:CreateRepository` | `cdk-*` | not used here, created anyway |
| `organizations:CreatePolicy`, `AttachPolicy` | the OU | service control policies |
| `sso:*` | — | Identity Center permission sets |

---

## 2. CI/CD — the RHEL build agent

Two instance profiles, one per account. **Separate agents, separate pools.** A
shared pool would let anyone who can edit pipeline YAML run code on a host
holding production deploy credentials.

### 2.1 Agent instance profile

This is deliberately tiny. The agent does not deploy resources itself; it
assumes the CDK roles, which do.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AssumeCdkRoles",
      "Effect": "Allow",
      "Action": "sts:AssumeRole",
      "Resource": [
        "arn:aws:iam::<account>:role/cdk-hnb659fds-deploy-role-<account>-<region>",
        "arn:aws:iam::<account>:role/cdk-hnb659fds-file-publishing-role-<account>-<region>",
        "arn:aws:iam::<account>:role/cdk-hnb659fds-lookup-role-<account>-<region>"
      ]
    },
    {
      "Sid": "ReadOwnIdentity",
      "Effect": "Allow",
      "Action": "sts:GetCallerIdentity",
      "Resource": "*"
    }
  ]
}
```

`sts:GetCallerIdentity` requires `"*"` — it has no resource to scope to. It is
the first thing the pipeline runs, to prove the credential chain before
anything else is attempted.

### 2.2 Web publishing

The pipeline uploads the frontend and invalidates CloudFront. Keep this separate
from the CDK roles so a frontend deploy cannot alter infrastructure.

| Action | Resource |
|---|---|
| `s3:PutObject`, `s3:PutObjectAcl`, `s3:DeleteObject`, `s3:ListBucket` | the web bucket only |
| `cloudfront:CreateInvalidation` | the one distribution ARN |
| `cloudformation:DescribeStacks` | the project's stacks, to read outputs |

`s3:DeleteObject` is required here — a stale asset must be removable. Note this
is the **web** bucket. The audit bucket never grants it, to anyone.

### 2.3 Database migration credentials

The migration runner currently takes DBA credentials from Azure Pipelines
variables. **Move these to Secrets Manager** and give the agent:

| Action | Resource |
|---|---|
| `secretsmanager:GetSecretValue` | `db-portal/<env>/migration/*` only |
| `kms:Decrypt` | the key encrypting those secrets |

Secrets Manager gives rotation and an access trail; a pipeline variable gives
neither, and anyone with Azure DevOps project admin can read it.

### 2.4 CDK CloudFormation execution role

Created by `cdk bootstrap`. This is the role that actually creates resources, so
it is the most powerful thing in the project.

**Do not bootstrap with `AdministratorAccess`.** Use a scoped policy plus a
permissions boundary:

```bash
cdk bootstrap aws://<account>/<region> \
  --trust <agent-role-arn> \
  --cloudformation-execution-policies \
      "arn:aws:iam::<account>:policy/DbPortalDeployPolicy" \
  --custom-permissions-boundary db-portal-boundary
```

`DbPortalDeployPolicy` needs create/update/delete on: Lambda, IAM roles with the
boundary attached, API Gateway, DynamoDB, SQS, SNS, S3, CloudFront, WAF,
Step Functions, EventBridge, CloudWatch, Logs, KMS, EC2 security groups and VPC
endpoints.

The permissions boundary is what stops the deploy role creating a role more
powerful than itself — without it, `iam:CreateRole` plus `iam:AttachRolePolicy`
is a privilege-escalation path to administrator.

---

## 3. Runtime — adapter Lambdas

Five roles, one per platform. The separation is the point: if the Redshift
adapter were compromised it still could not read the Oracle secret.

Every adapter role gets the VPC baseline:

| Action | Resource | Why `*` |
|---|---|---|
| `ec2:CreateNetworkInterface`, `DescribeNetworkInterfaces`, `DeleteNetworkInterface`, `AssignPrivateIpAddresses`, `UnassignPrivateIpAddresses` | `*` | AWS limitation: ENI actions cannot be scoped. Supplied by the managed policy `AWSLambdaVPCAccessExecutionRole`. |
| `logs:CreateLogStream`, `logs:PutLogEvents` | its own log group only | not `*` |
| `xray:PutTraceSegments`, `xray:PutTelemetryRecords` | `*` | AWS limitation |

### 3.1 Oracle adapter

| Action | Resource |
|---|---|
| `secretsmanager:GetSecretValue` | `arn:aws:secretsmanager:<region>:<account>:secret:db-portal/<env>/oracle-??????` |
| `kms:Decrypt` | the key for that secret, with `kms:ViaService` condition on `secretsmanager.<region>.amazonaws.com` |

### 3.2 SQL Server adapter

| Action | Resource |
|---|---|
| `secretsmanager:GetSecretValue` | `...:secret:db-portal/<env>/mssql-??????` |
| `kms:Decrypt` | same pattern |

Note the `-??????` suffix: Secrets Manager appends six random characters. A bare
name without it silently matches nothing; a trailing `*` matches more secrets
than intended.

### 3.3 Aurora PostgreSQL adapter

| Action | Resource |
|---|---|
| `rds-db:connect` | `arn:aws:rds-db:<region>:<account>:dbuser:<cluster-resource-id>/dba_portal_svc` |

One `dbuser`. This cannot be used to connect as the master user or as any other
account, and no password exists to leak or rotate.

### 3.4 Aurora MySQL adapter

| Action | Resource |
|---|---|
| `rds-db:connect` | `arn:aws:rds-db:<region>:<account>:dbuser:<cluster-resource-id>/dba_portal_svc` |

### 3.5 Redshift adapter

| Action | Resource |
|---|---|
| `redshift-serverless:GetCredentials` | `arn:aws:redshift-serverless:<region>:<account>:workgroup/<workgroup-id>` |

Separate concern, same stack: the IAM roles attached to the Redshift **namespace**
for `COPY` and `UNLOAD` are an escalation path out of the warehouse into S3.
Those trust policies and S3 scopes need review by someone outside the DBA team.

---

## 4. Runtime — service Lambdas

### 4.1 api_handler

| Action | Resource |
|---|---|
| `dynamodb:PutItem`, `Query` | requests table + its `idempotency-index` |
| `dynamodb:UpdateItem` | rate-limit table |
| `sqs:SendMessage` | the requests queue |
| `kms:GenerateDataKey`, `kms:Decrypt` | the queue's KMS key |
| `logs:*` (own group) | — |

Not in a VPC and holds no database permission of any kind. It never touches a
database; everything that does runs in an adapter.

### 4.2 queue_starter

| Action | Resource |
|---|---|
| `sqs:ReceiveMessage`, `DeleteMessage`, `GetQueueAttributes` | the requests queue |
| `kms:Decrypt` | the queue's key |
| `states:StartExecution` | the one state machine |

### 4.3 status_service

| Action | Resource |
|---|---|
| `dynamodb:GetItem` | requests table |
| `dynamodb:Query` | audit table + `account-index` |

Read-only. No `PutItem`, no `UpdateItem`.

### 4.4 catalogue_service

Logs only. The catalogue is bundled into the deployment package, so there is
nothing to fetch and nothing to grant.

### 4.5 audit_writer

| Action | Resource |
|---|---|
| `dynamodb:PutItem` | audit table |

**`PutItem` and nothing else.** Not `grant_read_write_data`. The writer must not
be able to amend or delete what it has written, or the audit trail is editable
by the component most likely to be compromised.

### 4.6 audit_exporter

| Action | Resource |
|---|---|
| `dynamodb:GetRecords`, `GetShardIterator`, `DescribeStream`, `ListStreams` | the audit table stream |
| `s3:PutObject` | `<audit-bucket>/*` |

`PutObject` only. Explicitly **not** `s3:DeleteObject`,
`s3:PutObjectRetention`, `s3:PutObjectLegalHold` or
`s3:BypassGovernanceRetention`. Combined with Object Lock in compliance mode,
an audit object cannot be removed or shortened by anyone — including the account
root — until retention expires.

### 4.7 ttl_expiry

| Action | Resource |
|---|---|
| `dynamodb:Query` | grants table + `status-expiry-index` |
| `dynamodb:UpdateItem` | grants table |
| `lambda:InvokeFunction` | the 5 adapters + audit_writer, by ARN |

---

## 5. Step Functions

### 5.1 Execution role

| Action | Resource |
|---|---|
| `lambda:InvokeFunction` | the 5 adapter ARNs + audit_writer ARN. Nothing else. |
| `dynamodb:UpdateItem` | requests table |
| `sns:Publish` | the notifications topic |
| `xray:PutTraceSegments`, `PutTelemetryRecords`, `GetSamplingRules`, `GetSamplingTargets` | `*` (AWS limitation) |

### 5.2 Logging

`ALL`-level logging needs these at `"*"`. It is an AWS limitation, not a
shortcut:

```
logs:CreateLogDelivery, logs:GetLogDelivery, logs:UpdateLogDelivery,
logs:DeleteLogDelivery, logs:ListLogDeliveries,
logs:PutResourcePolicy, logs:DescribeResourcePolicies, logs:DescribeLogGroups
```

`include_execution_data` is set to **false**, because a password-reset payload
transits the state machine and execution data would otherwise land in
CloudWatch.

---

## 6. Resource-based policies

Not IAM roles, but required for the project to work.

| Resource | Principal | Condition |
|---|---|---|
| Lambda `api_handler` | `apigateway.amazonaws.com` | `AWS:SourceArn` = the API's execute ARN |
| Lambda `ttl_expiry` | `events.amazonaws.com` | `AWS:SourceArn` = the EventBridge rule |
| Web S3 bucket | `cloudfront.amazonaws.com` | `AWS:SourceArn` = the distribution ARN |
| Oracle / MSSQL secrets | the matching adapter role only | explicit deny for everyone else |
| Queue KMS key | api_handler + queue_starter | `kms:ViaService` = `sqs.<region>.amazonaws.com` |

The `AWS:SourceArn` conditions matter. Without them, any API Gateway or
EventBridge rule in the account can invoke these functions.

---

## 7. Service control policies

Applied at the OU. These are the guardrails nothing in the account can escape.

| Deny | Why |
|---|---|
| `cloudtrail:StopLogging`, `DeleteTrail`, `UpdateTrail` | the audit trail must survive a compromise |
| `config:Delete*`, `guardduty:Delete*`, `Disassociate*` | same |
| `s3:BypassGovernanceRetention` | would defeat Object Lock |
| `s3:PutBucketObjectLockConfiguration` on the audit bucket | retention must not be shortenable |
| `dynamodb:DeleteTable` on the audit table | — |
| `iam:CreateUser`, `CreateAccessKey` | forces Identity Center; no long-lived keys |
| all actions outside the approved region list | limits blast radius |
| `organizations:LeaveOrganization` | — |
| root user actions | — |

---

## 8. Never grant — to anything in this project

The list that keeps the design honest. If any of these appears on any portal
principal, stop and fix it.

| Never granted | Why it breaks the model |
|---|---|
| `rds:*`, `redshift:*` on the adapters | `rds-db:connect` is the only database permission needed; `rds:*` allows deleting a cluster |
| `secretsmanager:GetSecretValue` on `*` | each adapter must reach exactly one secret |
| `secretsmanager:PutSecretValue` anywhere | the portal reads credentials, it never writes them |
| `s3:DeleteObject` on the audit bucket | the audit trail must be immutable |
| `dynamodb:DeleteItem` / `UpdateItem` on the audit table | the writer must not be able to amend history |
| `iam:*` to any runtime role | a Lambda that can edit IAM can grant itself anything |
| `iam:PassRole` with `"*"` | classic escalation path |
| `lambda:UpdateFunctionCode` to any runtime role | lets a compromised function rewrite another's code |
| `kms:*` or `kms:ScheduleKeyDeletion` | key deletion is a data-destruction path |
| `ec2:*` beyond the ENI actions | the adapters need networking, not compute control |
| `sts:AssumeRole` with `"*"` on the agent | the agent assumes three named CDK roles, nothing more |
| Any IAM permission to a helpdesk member | the portal exists precisely so they need none |

---

## 9. Verification

Run these after deployment. Each should return empty or fail.

```bash
# No runtime role may hold an IAM permission.
for role in $(aws iam list-roles \
      --query "Roles[?starts_with(RoleName,'DbPortal')].RoleName" --output text); do
  aws iam list-role-policies --role-name "$role" --output text | while read -r p; do
    aws iam get-role-policy --role-name "$role" --policy-name "$p" \
      --query 'PolicyDocument.Statement[?contains(to_string(Action),`iam:`)]'
  done
done

# The audit exporter must not be able to delete.
aws iam simulate-principal-policy \
  --policy-source-arn arn:aws:iam::<acct>:role/DbPortal-AuditExporterRole \
  --action-names s3:DeleteObject \
  --resource-arns 'arn:aws:s3:::<audit-bucket>/*' \
  --query 'EvaluationResults[0].EvalDecision'
# expected: implicitDeny

# The Redshift adapter must not reach the Oracle secret.
aws iam simulate-principal-policy \
  --policy-source-arn arn:aws:iam::<acct>:role/DbPortal-AdapterRedshiftRole \
  --action-names secretsmanager:GetSecretValue \
  --resource-arns 'arn:aws:secretsmanager:<region>:<acct>:secret:db-portal/prod/oracle-??????' \
  --query 'EvaluationResults[0].EvalDecision'
# expected: implicitDeny
```

`iam simulate-principal-policy` is worth building into the negative test suite.
It asserts a permission is absent, which is exactly the kind of claim that
otherwise goes unverified until an incident.

---

## 10. Database-side privileges

IAM gets the adapter to the database. These decide what it can do once there,
and they are the real control. Full detail in `db/README.md`.

| Platform | The portal's service account holds |
|---|---|
| Oracle | `CREATE SESSION` + `EXECUTE ON dba_portal.account_admin` |
| SQL Server | `CONNECT` + `EXECUTE` on 6 procedures in `dba` |
| Aurora PostgreSQL | `CONNECT`, `USAGE ON SCHEMA dba`, `EXECUTE` on 6 functions |
| Aurora MySQL | `EXECUTE` on 6 procedures in `dba_portal` |
| Redshift | `USAGE ON SCHEMA dba` + `EXECUTE` on 6 procedures |

None of them holds `ALTER USER`, `ALTER ANY LOGIN`, `CREATE USER`, `CREATEROLE`
or `GRANT ANY ROLE`. That privilege sits with the DBA-owned procedure, behind
`is_protected()`.

The assertion that must fail, on all five platforms:

```sql
-- connected as the portal's service account
ALTER USER spatel ACCOUNT LOCK;   -- must fail: insufficient privileges
```
