# IAM setup â€” step by step

Order matters. The permissions boundary must exist before any role that
references it, and the CDK execution policy must exist before `cdk bootstrap`.

---

## Decision first: do you actually need an IAM user?

| Need | Use | Why |
|---|---|---|
| Humans signing in (you, DBAs, helpdesk) | **Identity Center** | sessions expire, MFA enforced centrally, revoke in one place |
| The build agent reaching AWS | **EC2 instance profile** | no credential exists to steal |
| Lambdas reaching AWS | **execution roles** | same |
| Azure Pipelines reaching AWS | **the agent's instance profile** | already covered |
| Bootstrapping before Identity Center exists | **IAM user, temporarily** | genuine chicken-and-egg |
| Emergency when Identity Center is down | **IAM break-glass user** | last resort, audited heavily |

Only the last two justify an IAM user, and the first of those should be deleted
once Identity Center works. An IAM access key is a credential with no expiry
that ends up in `~/.aws/credentials`, in a CI variable, or in a screenshot.

`scp-guardrails.json` denies `iam:CreateUser` and `iam:CreateAccessKey`, so
**apply the SCP after stage 1**, not before.

---

## Stage 0 â€” prerequisites

Run from a machine with the AWS CLI and administrator access to the account
(initially the root user; stop using root immediately after stage 1).

```bash
export ACCOUNT_ID=111111111111
export REGION=us-east-1
export APP=db-portal
export ENV=dev
```

**Render the policy templates**, because the files in `iam/` carry placeholders:

```bash
python iam/render.py --env $ENV --account $ACCOUNT_ID --region $REGION
```

Unresolved placeholders are reported and the exit code is non-zero. Do not
proceed past that: an ARN containing a literal `<ACCOUNT_ID>` does not error on
apply, it silently matches nothing.

**Extract the apply-ready documents.** The files wrap the policy in metadata, so
`aws iam create-policy` needs the inner `PolicyDocument`:

```bash
mkdir -p iam/rendered/$ENV/apply
for f in iam/rendered/$ENV/*.json; do
  jq -e '.PolicyDocument' "$f" > "iam/rendered/$ENV/apply/$(basename "$f")" 2>/dev/null \
    || echo "skip (multi-policy or resource-policy file): $(basename "$f")"
done
```

`service-lambdas.json`, `resource-policies.json` and `trust-policies.json` hold
several documents each; extract individually, for example
`jq '.DbPortalAuditWriter.PolicyDocument'`.

---

## Stage 1 â€” human identity

### Path A (recommended): Identity Center

```bash
# 1. Enable Identity Center in the management account (console, one-time).
aws sso-admin list-instances --query 'Instances[0].InstanceArn' --output text
export SSO_INSTANCE=<arn-from-above>
export IDENTITY_STORE=<identity-store-id>

# 2. Create a user for yourself.
aws identitystore create-user \
  --identity-store-id $IDENTITY_STORE \
  --user-name harish.kola \
  --display-name "Harish Kola" \
  --name 'FamilyName=Kola,GivenName=Harish' \
  --emails 'Value=harish.kola@example.com,Type=work,Primary=true'

# 3. Permission set for infrastructure work.
aws sso-admin create-permission-set \
  --instance-arn $SSO_INSTANCE \
  --name PS-PortalAdmin \
  --description "Portal infrastructure setup" \
  --session-duration PT4H

aws sso-admin attach-managed-policy-to-permission-set \
  --instance-arn $SSO_INSTANCE \
  --permission-set-arn <permission-set-arn> \
  --managed-policy-arn arn:aws:iam::aws:policy/AdministratorAccess

# 4. Assign it to the account.
aws sso-admin create-account-assignment \
  --instance-arn $SSO_INSTANCE \
  --target-id $ACCOUNT_ID --target-type AWS_ACCOUNT \
  --permission-set-arn <permission-set-arn> \
  --principal-type USER --principal-id <user-id>
```

Then `aws configure sso` on your machine. **MFA comes from Entra Conditional
Access** if you federate Identity Center to Entra, which you should â€” it reuses
the identity you already have.

Also create `PS-PortalBreakGlass` (AdministratorAccess, 4h) and
`PS-PortalDev` (`iam/desktop-readonly.json`) at this point.

### Path B: IAM user, only for bootstrap or break-glass

```bash
# 1. Create the user. No access key yet.
aws iam create-user --user-name breakglass-dba-01 \
  --tags Key=Purpose,Value=break-glass Key=Owner,Value="DBA team"

# 2. Console password, must change at first sign-in.
aws iam create-login-profile --user-name breakglass-dba-01 \
  --password '<generate-32-chars>' --password-reset-required

# 3. MFA. Do this before granting anything.
aws iam create-virtual-mfa-device \
  --virtual-mfa-device-name breakglass-dba-01 \
  --outfile /tmp/mfa-qr.png --bootstrap-method QRCodePNG

aws iam enable-mfa-device --user-name breakglass-dba-01 \
  --serial-number arn:aws:iam::$ACCOUNT_ID:mfa/breakglass-dba-01 \
  --authentication-code1 <code1> --authentication-code2 <code2>

# 4. The user's ONLY permission: assume the break-glass role, with MFA.
cat > /tmp/assume-only.json <<JSON
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AssumeBreakGlassWithMfa",
      "Effect": "Allow",
      "Action": "sts:AssumeRole",
      "Resource": "arn:aws:iam::$ACCOUNT_ID:role/DbPortalBreakGlass",
      "Condition": { "Bool": { "aws:MultiFactorAuthPresent": "true" } }
    },
    {
      "Sid": "ManageOwnMfaAndPassword",
      "Effect": "Allow",
      "Action": [
        "iam:ChangePassword", "iam:GetUser",
        "iam:CreateVirtualMFADevice", "iam:EnableMFADevice",
        "iam:ResyncMFADevice", "iam:ListMFADevices"
      ],
      "Resource": [
        "arn:aws:iam::$ACCOUNT_ID:user/\${aws:username}",
        "arn:aws:iam::$ACCOUNT_ID:mfa/\${aws:username}"
      ]
    },
    {
      "Sid": "NoAccessKeysEver",
      "Effect": "Deny",
      "Action": ["iam:CreateAccessKey", "iam:UpdateAccessKey"],
      "Resource": "*"
    }
  ]
}
JSON

aws iam put-user-policy --user-name breakglass-dba-01 \
  --policy-name AssumeBreakGlassOnly \
  --policy-document file:///tmp/assume-only.json
```

The user holds **no permissions of its own** beyond assuming one role under MFA.
It cannot create an access key, so there is no long-lived credential to leak.

**Do not create an access key.** If a tool genuinely needs one, that tool should
use a role instead.

---

## Stage 2 â€” the permissions boundary (before any role)

```bash
aws iam create-policy \
  --policy-name db-portal-boundary \
  --policy-document file://iam/rendered/$ENV/apply/cdk-permissions-boundary.json \
  --description "Maximum scope for any role CDK creates"
```

This must exist first. Without it, `cdk-deploy-policy.json`'s condition on
`iam:PermissionsBoundary` can never be satisfied and every role creation fails.

---

## Stage 3 â€” customer-managed policies

```bash
for p in cdk-deploy-policy agent-instance-profile agent-web-publish \
         lambda-vpc-baseline adapter-oracle adapter-mssql \
         adapter-aurora-postgresql adapter-aurora-mysql adapter-redshift \
         step-functions desktop-readonly; do
  aws iam create-policy \
    --policy-name "DbPortal-$(echo "$p" | sed 's/-//g')" \
    --policy-document "file://iam/rendered/$ENV/apply/$p.json" \
    --description "db-portal $ENV: $p"
done
```

Record each returned ARN; later stages reference them.

---

## Stage 4 â€” the build agent role

```bash
# Trust policy: EC2 only, scoped to this account.
jq '.DbPortalAgentRole.Document' iam/rendered/$ENV/trust-policies.json \
  > /tmp/agent-trust.json

aws iam create-role \
  --role-name DbPortalAgentRole \
  --assume-role-policy-document file:///tmp/agent-trust.json \
  --description "RHEL build agent for the DB account portal" \
  --max-session-duration 3600

aws iam attach-role-policy --role-name DbPortalAgentRole \
  --policy-arn arn:aws:iam::$ACCOUNT_ID:policy/DbPortalagentinstanceprofile
aws iam attach-role-policy --role-name DbPortalAgentRole \
  --policy-arn arn:aws:iam::$ACCOUNT_ID:policy/DbPortalagentwebpublish

# SSM Session Manager, so the host needs no SSH and no inbound rules.
aws iam attach-role-policy --role-name DbPortalAgentRole \
  --policy-arn arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore

# Instance profile, which is what EC2 actually attaches.
aws iam create-instance-profile --instance-profile-name DbPortalAgentProfile
aws iam add-role-to-instance-profile \
  --instance-profile-name DbPortalAgentProfile \
  --role-name DbPortalAgentRole
```

Attach `DbPortalAgentProfile` to the agent instance, then run
`ops/agent/bootstrap-agent.sh`.

---

## Stage 5 â€” CDK bootstrap

```bash
cdk bootstrap aws://$ACCOUNT_ID/$REGION \
  --trust arn:aws:iam::$ACCOUNT_ID:role/DbPortalAgentRole \
  --cloudformation-execution-policies \
      arn:aws:iam::$ACCOUNT_ID:policy/DbPortalcdkdeploypolicy \
  --custom-permissions-boundary db-portal-boundary
```

Three flags, three reasons:

- `--trust` names **only** the agent role, so `cdk deploy` from a desktop fails
  on permissions rather than on discipline
- `--cloudformation-execution-policies` replaces the default
  `AdministratorAccess`
- `--custom-permissions-boundary` stops the deploy role creating a role more
  powerful than itself

Verify:

```bash
aws iam get-role --role-name cdk-hnb659fds-deploy-role-$ACCOUNT_ID-$REGION \
  --query 'Role.AssumeRolePolicyDocument.Statement[0].Principal'
# expect only DbPortalAgentRole
```

---

## Stage 6 â€” runtime roles

**CDK creates all 13.** Do not create them by hand; `infra/stacks/` is the
source of truth and a hand-made role will drift.

| Role | Trust | Permission policy |
|---|---|---|
| `DbPortal-<env>-AdapterOracleRole` | `LambdaRoleTrust` | `adapter-oracle` + `lambda-vpc-baseline` |
| `DbPortal-<env>-AdapterMssqlRole` | `LambdaRoleTrust` | `adapter-mssql` + baseline |
| `DbPortal-<env>-AdapterAuroraPostgresqlRole` | `LambdaRoleTrust` | `adapter-aurora-postgresql` + baseline |
| `DbPortal-<env>-AdapterAuroraMysqlRole` | `LambdaRoleTrust` | `adapter-aurora-mysql` + baseline |
| `DbPortal-<env>-AdapterRedshiftRole` | `LambdaRoleTrust` | `adapter-redshift` + baseline |
| `DbPortal-<env>-ApiHandlerRole` | `LambdaRoleTrust` | `service-lambdas.DbPortalApiHandler` |
| `DbPortal-<env>-QueueStarterRole` | `LambdaRoleTrust` | `service-lambdas.DbPortalQueueStarter` |
| `DbPortal-<env>-StatusServiceRole` | `LambdaRoleTrust` | `service-lambdas.DbPortalStatusService` |
| `DbPortal-<env>-CatalogueServiceRole` | `LambdaRoleTrust` | `service-lambdas.DbPortalCatalogueService` |
| `DbPortal-<env>-AuditWriterRole` | `LambdaRoleTrust` | `service-lambdas.DbPortalAuditWriter` |
| `DbPortal-<env>-AuditExporterRole` | `LambdaRoleTrust` | `service-lambdas.DbPortalAuditExporter` |
| `DbPortal-<env>-TtlExpiryRole` | `LambdaRoleTrust` | `service-lambdas.DbPortalTtlExpiry` |
| `DbPortal-<env>-StateMachineRole` | `StateMachineRoleTrust` | `step-functions` |

```bash
cd infra && uv run cdk deploy --all -c env=$ENV
```

Then reconcile what CDK produced against `iam/`:

```bash
aws iam get-role-policy \
  --role-name DbPortal-$ENV-AuditWriterRole \
  --policy-name <inline-policy-name> \
  --query 'PolicyDocument.Statement[].Action'
# expect dynamodb:PutItem only
```

Where CDK and a file in `iam/` disagree, the file is the intent and the stack is
the bug.

---

## Stage 7 â€” break-glass role

```bash
jq '.BreakGlassRoleTrust.Document' iam/rendered/$ENV/trust-policies.json \
  > /tmp/bg-trust.json

aws iam create-role \
  --role-name DbPortalBreakGlass \
  --assume-role-policy-document file:///tmp/bg-trust.json \
  --max-session-duration 14400 \
  --description "DBA emergency access. Every use is an incident to review."

aws iam attach-role-policy --role-name DbPortalBreakGlass \
  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
```

Then alarm on its use â€” an unreviewed break-glass assumption is the same as not
having the control:

```bash
aws logs put-metric-filter \
  --log-group-name /aws/cloudtrail/organization \
  --filter-name BreakGlassAssumed \
  --filter-pattern '{ $.requestParameters.roleArn = "*DbPortalBreakGlass*" }' \
  --metric-transformations \
      metricName=BreakGlassAssumed,metricNamespace=DbPortal,metricValue=1
```

---

## Stage 8 â€” apply the SCP

**Last**, because it denies `iam:CreateUser` and would block stage 1.

```bash
aws organizations create-policy \
  --name DbPortalGuardrails --type SERVICE_CONTROL_POLICY \
  --content file://iam/rendered/$ENV/apply/scp-guardrails.json \
  --description "Limits nothing in the account can escape"

aws organizations attach-policy \
  --policy-id <policy-id> --target-id <ou-id>
```

---

## Stage 9 â€” verification

Each of these must return the stated result.

```bash
# 1. No IAM users with access keys.
aws iam list-users --query 'Users[].UserName' --output text | while read -r u; do
  keys=$(aws iam list-access-keys --user-name "$u" --query 'AccessKeyMetadata[].AccessKeyId' --output text)
  [ -n "$keys" ] && echo "FAIL: $u has an access key: $keys"
done
# expect: no output

# 2. Every IAM user has MFA.
aws iam list-users --query 'Users[].UserName' --output text | while read -r u; do
  mfa=$(aws iam list-mfa-devices --user-name "$u" --query 'MFADevices[].SerialNumber' --output text)
  [ -z "$mfa" ] && echo "FAIL: $u has no MFA"
done
# expect: no output

# 3. The audit exporter cannot delete.
aws iam simulate-principal-policy \
  --policy-source-arn arn:aws:iam::$ACCOUNT_ID:role/DbPortal-$ENV-AuditExporterRole \
  --action-names s3:DeleteObject \
  --resource-arns "arn:aws:s3:::$APP-$ENV-audit-archive/*" \
  --query 'EvaluationResults[0].EvalDecision'
# expect: explicitDeny

# 4. The Redshift adapter cannot reach the Oracle secret.
aws iam simulate-principal-policy \
  --policy-source-arn arn:aws:iam::$ACCOUNT_ID:role/DbPortal-$ENV-AdapterRedshiftRole \
  --action-names secretsmanager:GetSecretValue \
  --resource-arns "arn:aws:secretsmanager:$REGION:$ACCOUNT_ID:secret:$APP/$ENV/oracle-??????" \
  --query 'EvaluationResults[0].EvalDecision'
# expect: explicitDeny

# 5. The audit writer cannot amend history.
aws iam simulate-principal-policy \
  --policy-source-arn arn:aws:iam::$ACCOUNT_ID:role/DbPortal-$ENV-AuditWriterRole \
  --action-names dynamodb:DeleteItem dynamodb:UpdateItem \
  --resource-arns "arn:aws:dynamodb:$REGION:$ACCOUNT_ID:table/DbPortal-$ENV-Audit" \
  --query 'EvaluationResults[].EvalDecision'
# expect: explicitDeny, explicitDeny

# 6. Every CDK-created role carries the boundary.
aws iam list-roles \
  --query "Roles[?starts_with(RoleName,'DbPortal-')].[RoleName,PermissionsBoundary.PermissionsBoundaryArn]" \
  --output table
# expect: db-portal-boundary on every row

# 7. No runtime role holds an IAM permission.
aws iam list-roles --query "Roles[?starts_with(RoleName,'DbPortal-')].RoleName" --output text \
| tr '\t' '\n' | while read -r role; do
  aws iam list-role-policies --role-name "$role" --query 'PolicyNames[]' --output text \
  | tr '\t' '\n' | while read -r pol; do
    [ -z "$pol" ] && continue
    hit=$(aws iam get-role-policy --role-name "$role" --policy-name "$pol" \
      --query 'PolicyDocument.Statement[?Effect==`Allow`].Action' --output text | grep -c 'iam:' || true)
    [ "$hit" != "0" ] && echo "FAIL: $role/$pol allows an iam: action"
  done
done
# expect: no output
```

Checks 3, 4 and 5 belong in `tests/negative/`. They assert a permission is
**absent**, which is exactly the kind of claim that otherwise goes unverified
until an incident.

---

## Stage 10 â€” offboarding and rotation

| Trigger | Action |
|---|---|
| Identity Center works | delete the bootstrap IAM user |
| Someone leaves | remove the Identity Center user; roles need no change |
| Break-glass used | review the CloudTrail entry, rotate the password, record why |
| Quarterly | review all 15 admin accounts by hand â€” it takes an hour at this size |
| Agent rebuilt | nothing to rotate; the instance profile has no credential |

The absence of rotation work is the point. Only the break-glass password and the
two database secrets need rotating, and Secrets Manager handles the latter.
