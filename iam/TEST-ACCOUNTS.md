# IAM users and roles for testing

Chosen path: IAM users rather than Identity Center, for the dev account.

**The rule that keeps this safe:** users carry *identity*, roles carry
*permission*. Every user below has an inline policy allowing nothing except
`sts:AssumeRole` on one role, under MFA, plus management of its own MFA device.
A leaked access key on its own gets an attacker nothing.

---

## 1. IAM users â€” 3 (dev account only)

| # | User | Purpose | Access key? | Assumes |
|---|---|---|---|---|
| 1 | `portal-admin-harish` | your setup, bootstrap and deploy work | yes, temporary | `DbPortalAdmin` |
| 2 | `breakglass-dba-01` | emergency only | **no** | `DbPortalBreakGlass` |
| 3 | `portal-auditor-01` | verify the audit trail is readable and immutable | **no** | `DbPortalAuditor` |

### Not created, deliberately

| Not created | Why |
|---|---|
| Users for the 3 helpdesk members | portal sign-in is Entra OIDC. They need no AWS identity at all. |
| A user for the 3 DBAs | they use native database access under Entra PIM, plus break-glass |
| A user for Azure Pipelines | the agent uses an EC2 instance profile; a user would mean a stored key |
| A user per Lambda | Lambdas use execution roles |

Three users, not twenty. If a fourth appears, ask what role it should have assumed instead.

---

## 2. IAM roles â€” 22 total

### 2a. Created by hand â€” 4

| # | Role | Trust | Policies | Session |
|---|---|---|---|---|
| 1 | `DbPortalAdmin` | `portal-admin-harish`, MFA < 1h | `AdministratorAccess` (dev only) | 4h |
| 2 | `DbPortalAgentRole` | `ec2.amazonaws.com` | `DbPortalAgentInstanceProfile`, `DbPortalAgentWebPublish`, `AmazonSSMManagedInstanceCore` | 1h |
| 3 | `DbPortalBreakGlass` | `breakglass-dba-01`, MFA < 1h | `AdministratorAccess` | 4h |
| 4 | `DbPortalAuditor` | `portal-auditor-01`, MFA | read-only on audit table + bucket | 2h |

Plus one instance profile: `DbPortalAgentProfile`, containing role 2.

### 2b. Created by `cdk bootstrap` â€” 5

| # | Role | Purpose |
|---|---|---|
| 5 | `cdk-hnb659fds-cfn-exec-role-<acct>-<region>` | CloudFormation executes as this. Gets `DbPortalDeployPolicy` + boundary. |
| 6 | `cdk-hnb659fds-deploy-role-<acct>-<region>` | assumed by the agent to drive CloudFormation |
| 7 | `cdk-hnb659fds-file-publishing-role-<acct>-<region>` | uploads assets to the CDK bucket |
| 8 | `cdk-hnb659fds-image-publishing-role-<acct>-<region>` | unused here (no container images), created anyway |
| 9 | `cdk-hnb659fds-lookup-role-<acct>-<region>` | context lookups |

### 2c. Created by `cdk deploy` â€” 13

| # | Role | Policy |
|---|---|---|
| 10 | `DbPortal-dev-AdapterOracleRole` | `DbPortalAdapterOracle` + VPC baseline |
| 11 | `DbPortal-dev-AdapterMssqlRole` | `DbPortalAdapterMssql` + VPC baseline |
| 12 | `DbPortal-dev-AdapterAuroraPostgresqlRole` | `DbPortalAdapterAuroraPostgresql` + VPC baseline |
| 13 | `DbPortal-dev-AdapterAuroraMysqlRole` | `DbPortalAdapterAuroraMysql` + VPC baseline |
| 14 | `DbPortal-dev-AdapterRedshiftRole` | `DbPortalAdapterRedshift` + VPC baseline |
| 15 | `DbPortal-dev-ApiHandlerRole` | `DbPortalApiHandler` |
| 16 | `DbPortal-dev-QueueStarterRole` | `DbPortalQueueStarter` |
| 17 | `DbPortal-dev-StatusServiceRole` | `DbPortalStatusService` |
| 18 | `DbPortal-dev-CatalogueServiceRole` | `DbPortalCatalogueService` |
| 19 | `DbPortal-dev-AuditWriterRole` | `DbPortalAuditWriter` (PutItem only) |
| 20 | `DbPortal-dev-AuditExporterRole` | `DbPortalAuditExporter` (PutObject only) |
| 21 | `DbPortal-dev-TtlExpiryRole` | `DbPortalTtlExpiry` |
| 22 | `DbPortal-dev-StateMachineRole` | `DbPortalStateMachineRole` |

All thirteen carry the `db-portal-boundary` permissions boundary. **Do not create
these by hand** â€” `infra/stacks/` is the source of truth and a hand-made role
drifts from it silently.

A fourteenth appears if you enable secret rotation:
`DbPortal-dev-SecretRotationRole`.

---

## 3. Creation order

Order is not negotiable: the boundary must exist before any role references it,
and the SCP would block user creation.

```bash
export ACCOUNT_ID=111111111111 REGION=us-east-1 APP=db-portal ENV=dev
```

### Step 1 â€” your admin user and role

```bash
# 1a. Role first, with a placeholder trust you tighten in 1d.
cat > /tmp/admin-trust.json <<JSON
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": { "AWS": "arn:aws:iam::${ACCOUNT_ID}:root" },
    "Action": "sts:AssumeRole",
    "Condition": {
      "Bool": { "aws:MultiFactorAuthPresent": "true" },
      "NumericLessThan": { "aws:MultiFactorAuthAge": "3600" },
      "ArnLike": { "aws:PrincipalArn": "arn:aws:iam::${ACCOUNT_ID}:user/portal-admin-*" }
    }
  }]
}
JSON

aws iam create-role --role-name DbPortalAdmin \
  --assume-role-policy-document file:///tmp/admin-trust.json \
  --max-session-duration 14400
aws iam attach-role-policy --role-name DbPortalAdmin \
  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess

# 1b. User with no permissions of its own.
aws iam create-user --user-name portal-admin-harish \
  --tags Key=Purpose,Value=setup Key=Temporary,Value=true

# 1c. MFA BEFORE any permission.
aws iam create-virtual-mfa-device \
  --virtual-mfa-device-name portal-admin-harish \
  --outfile /tmp/mfa.png --bootstrap-method QRCodePNG
aws iam enable-mfa-device --user-name portal-admin-harish \
  --serial-number arn:aws:iam::${ACCOUNT_ID}:mfa/portal-admin-harish \
  --authentication-code1 <code1> --authentication-code2 <code2>

# 1d. The user's ONLY permission.
cat > /tmp/admin-user.json <<JSON
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AssumeAdminRoleWithMfa",
      "Effect": "Allow",
      "Action": "sts:AssumeRole",
      "Resource": "arn:aws:iam::${ACCOUNT_ID}:role/DbPortalAdmin",
      "Condition": { "Bool": { "aws:MultiFactorAuthPresent": "true" } }
    },
    {
      "Sid": "ManageOwnMfa",
      "Effect": "Allow",
      "Action": ["iam:ChangePassword","iam:GetUser","iam:CreateVirtualMFADevice",
                 "iam:EnableMFADevice","iam:ResyncMFADevice","iam:ListMFADevices"],
      "Resource": ["arn:aws:iam::${ACCOUNT_ID}:user/\${aws:username}",
                   "arn:aws:iam::${ACCOUNT_ID}:mfa/\${aws:username}"]
    }
  ]
}
JSON
aws iam put-user-policy --user-name portal-admin-harish \
  --policy-name AssumeAdminOnly --policy-document file:///tmp/admin-user.json

# 1e. Access key. This is the one credential that exists on your desktop.
aws iam create-access-key --user-name portal-admin-harish
```

Configure the profile with MFA so the key alone is useless:

```ini
# ~/.aws/config
[profile portal-admin]
region = us-east-1
output = json

[profile portal-dev]
role_arn = arn:aws:iam::111111111111:role/DbPortalAdmin
source_profile = portal-admin
mfa_serial = arn:aws:iam::111111111111:mfa/portal-admin-harish
duration_seconds = 14400
```

Then `aws sts get-caller-identity --profile portal-dev` prompts for the MFA code
and returns the assumed-role ARN.

### Step 2 â€” boundary and policies

```bash
python iam/render.py --env dev --account $ACCOUNT_ID --region $REGION

aws iam create-policy --policy-name db-portal-boundary \
  --policy-document file://iam/rendered/dev/apply/cdk-permissions-boundary.json

for p in cdk-deploy-policy agent-instance-profile agent-web-publish \
         lambda-vpc-baseline adapter-oracle adapter-mssql \
         adapter-aurora-postgresql adapter-aurora-mysql adapter-redshift \
         step-functions; do
  aws iam create-policy --policy-name "DbPortal-$(echo $p | tr -d '-')" \
    --policy-document "file://iam/rendered/dev/apply/$p.json"
done
```

### Step 3 â€” agent role and instance profile

```bash
jq '.DbPortalAgentRole.Document' iam/rendered/dev/trust-policies.json > /tmp/agent-trust.json

aws iam create-role --role-name DbPortalAgentRole \
  --assume-role-policy-document file:///tmp/agent-trust.json \
  --max-session-duration 3600
aws iam attach-role-policy --role-name DbPortalAgentRole \
  --policy-arn arn:aws:iam::$ACCOUNT_ID:policy/DbPortalagentinstanceprofile
aws iam attach-role-policy --role-name DbPortalAgentRole \
  --policy-arn arn:aws:iam::$ACCOUNT_ID:policy/DbPortalagentwebpublish
aws iam attach-role-policy --role-name DbPortalAgentRole \
  --policy-arn arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore

aws iam create-instance-profile --instance-profile-name DbPortalAgentProfile
aws iam add-role-to-instance-profile \
  --instance-profile-name DbPortalAgentProfile --role-name DbPortalAgentRole
```

### Step 4 â€” break-glass and auditor

```bash
# Break-glass: no access key, ever.
aws iam create-user --user-name breakglass-dba-01 --tags Key=Purpose,Value=break-glass
aws iam create-login-profile --user-name breakglass-dba-01 \
  --password '<32 random chars>' --password-reset-required
# ... MFA as in 1c, then the AssumeBreakGlassOnly inline policy from SETUP.md

jq '.BreakGlassRoleTrust.Document' iam/rendered/dev/trust-policies.json > /tmp/bg.json
aws iam create-role --role-name DbPortalBreakGlass \
  --assume-role-policy-document file:///tmp/bg.json --max-session-duration 14400
aws iam attach-role-policy --role-name DbPortalBreakGlass \
  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess

# Auditor: proves the audit trail is readable but immutable.
aws iam create-role --role-name DbPortalAuditor \
  --assume-role-policy-document file:///tmp/auditor-trust.json \
  --max-session-duration 7200
cat > /tmp/auditor.json <<JSON
{
  "Version": "2012-10-17",
  "Statement": [
    { "Effect": "Allow",
      "Action": ["dynamodb:Query","dynamodb:GetItem","dynamodb:DescribeTable"],
      "Resource": ["arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/DbPortal-dev-Audit",
                   "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/DbPortal-dev-Audit/index/*"] },
    { "Effect": "Allow",
      "Action": ["s3:GetObject","s3:ListBucket"],
      "Resource": ["arn:aws:s3:::${APP}-dev-audit-archive",
                   "arn:aws:s3:::${APP}-dev-audit-archive/*"] },
    { "Sid": "ReadOnlyMeansReadOnly", "Effect": "Deny",
      "Action": ["dynamodb:PutItem","dynamodb:UpdateItem","dynamodb:DeleteItem",
                 "s3:PutObject","s3:DeleteObject"],
      "Resource": "*" }
  ]
}
JSON
aws iam put-role-policy --role-name DbPortalAuditor \
  --policy-name AuditReadOnly --policy-document file:///tmp/auditor.json
```

### Step 5 â€” bootstrap, then deploy

```bash
cdk bootstrap aws://$ACCOUNT_ID/$REGION \
  --trust arn:aws:iam::$ACCOUNT_ID:role/DbPortalAgentRole \
  --cloudformation-execution-policies arn:aws:iam::$ACCOUNT_ID:policy/DbPortalcdkdeploypolicy \
  --custom-permissions-boundary db-portal-boundary
# creates roles 5-9

cd infra && uv run cdk deploy --all -c env=dev
# creates roles 10-22
```

---

## 4. Testing with IAM users â€” the risks you are accepting

| Risk | Mitigation in the steps above |
|---|---|
| Access key leaks | the key alone is useless: the role requires MFA < 1h old |
| Key never rotated | rotate every 90 days; set a calendar reminder now |
| Key committed to Git | `gitleaks` runs pre-commit and in the pipeline |
| User accumulates permissions | the user's inline policy allows only `sts:AssumeRole` |
| `AdministratorAccess` on `DbPortalAdmin` | acceptable in dev; **prod must use a scoped policy** |

The pattern is what makes this tolerable: three users, none of which can do
anything directly.

---

## 5. Cleanup when moving to production

| Action | Trigger |
|---|---|
| Delete `portal-admin-harish` and its key | Identity Center enabled |
| Replace `DbPortalAdmin` AdministratorAccess with a scoped policy | before prod |
| Keep `breakglass-dba-01` | permanent, reviewed quarterly |
| Keep `portal-auditor-01` or move to Identity Center | your choice |
| Attach the SCP | **after** all users exist â€” it denies `iam:CreateUser` |

---

## 6. Verify

```bash
# 3 users, and only one holds a key.
aws iam list-users --query 'Users[].UserName'
aws iam list-access-keys --user-name breakglass-dba-01   # expect empty
aws iam list-access-keys --user-name portal-auditor-01   # expect empty

# All 3 have MFA.
for u in portal-admin-harish breakglass-dba-01 portal-auditor-01; do
  echo -n "$u: "; aws iam list-mfa-devices --user-name $u --query 'MFADevices[].SerialNumber' --output text
done

# No user holds a permission beyond assuming a role.
for u in portal-admin-harish breakglass-dba-01 portal-auditor-01; do
  aws iam list-attached-user-policies --user-name $u --query 'AttachedPolicies[].PolicyName'
done
# expect empty for all three - permissions live in inline AssumeRole-only policies

# 22 roles once bootstrap and deploy are done.
aws iam list-roles --query "length(Roles[?starts_with(RoleName,'DbPortal') || starts_with(RoleName,'cdk-hnb659fds')])"

# Every CDK role carries the boundary.
aws iam list-roles \
  --query "Roles[?starts_with(RoleName,'DbPortal-dev')].[RoleName,PermissionsBoundary.PermissionsBoundaryArn]" \
  --output table
```
