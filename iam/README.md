# IAM policy documents

Every policy in the project as applied JSON. Narrative version:
[`../iam-permissions.md`](../iam-permissions.md).

## What these files are for

Most runtime roles are **created by CDK**, which generates the policy from the
`grant_*` calls in `infra/stacks/`. These files serve three purposes:

1. **Authoritative reference.** When a CDK grant and a file here disagree, the
   file is the intent and the stack is the bug.
2. **Hand-applied policies.** The agent instance profile, the CDK bootstrap
   policies and the SCPs are not created by CDK and must be applied directly.
3. **Verification input.** `tests/negative/` uses them with
   `iam simulate-principal-policy` to assert that a permission is *absent*.

## Placeholders

| Token | Example |
|---|---|
| `<ACCOUNT_ID>` | `111111111111` |
| `<REGION>` | `us-east-1` |
| `<ENV>` | `dev` or `prod` |
| `<APP>` | `db-portal` |
| `<VPC_ID>`, `<CLUSTER_RESOURCE_ID>`, `<WORKGROUP_ID>`, `<DISTRIBUTION_ID>` | from `cdk-outputs-<env>.json` |

Render with:

```powershell
python iam/render.py --env dev --account 111111111111 --region us-east-1
# writes iam/rendered/<env>/*.json
```

## Files

| File | Principal | Applied by |
|---|---|---|
| `agent-instance-profile.json` | RHEL build agent | **hand** |
| `agent-web-publish.json` | RHEL build agent | **hand** |
| `cdk-deploy-policy.json` | CloudFormation execution role | **hand**, at bootstrap |
| `cdk-permissions-boundary.json` | boundary on every CDK-created role | **hand**, at bootstrap |
| `lambda-vpc-baseline.json` | all 5 adapters | CDK (managed policy) |
| `adapter-oracle.json` | adapter-oracle | CDK |
| `adapter-mssql.json` | adapter-mssql | CDK |
| `adapter-aurora-postgresql.json` | adapter-aurora-postgresql | CDK |
| `adapter-aurora-mysql.json` | adapter-aurora-mysql | CDK |
| `adapter-redshift.json` | adapter-redshift | CDK |
| `api-handler.json` | api_handler | CDK |
| `queue-starter.json` | queue_starter | CDK |
| `status-service.json` | status_service | CDK |
| `catalogue-service.json` | catalogue_service | CDK |
| `audit-writer.json` | audit_writer | CDK |
| `audit-exporter.json` | audit_exporter | CDK |
| `ttl-expiry.json` | ttl_expiry | CDK |
| `step-functions.json` | state machine | CDK |
| `resource-policies.json` | secrets, buckets, functions, KMS | CDK + hand |
| `scp-guardrails.json` | the OU | **hand**, Organizations |
| `desktop-readonly.json` | optional desktop profile | Identity Center |

## A pattern used throughout: explicit Deny

Several policies carry a `Deny` block alongside their `Allow`. The `Allow`
already omits those actions, so the `Deny` is redundant today â€” and that is the
point. An IAM `Deny` cannot be overridden by a later `Allow`, so if someone
attaches an extra policy to widen the role, the deny still holds.

`audit-writer.json` is the clearest case: it allows `PutItem` and explicitly
denies `UpdateItem` and `DeleteItem`, so the audit trail stays append-only even
if a future change is careless.
