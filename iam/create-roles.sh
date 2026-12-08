#!/usr/bin/env bash
#
# Creates the four hand-made IAM roles for the DB Account Admin Portal.
#
#   DbPortalAdmin        setup, bootstrap and deploy work        (dev only)
#   DbPortalAgentRole    RHEL build agent, via instance profile
#   DbPortalBreakGlass   DBA emergency access
#   DbPortalAuditor      read-only proof that the audit trail is immutable
#
# Idempotent: existing roles get their trust policy updated, existing managed
# policies get a new default version.
#
# IMPORTANT - these four roles do NOT get the db-portal-boundary permissions
# boundary. That boundary denies iam:* and exists for the 13 roles CDK creates.
# Attaching it to DbPortalAdmin would break cdk bootstrap.
#
# Usage:
#   ./create-roles.sh --account-id 111111111111 --profile portal-admin \
#                     --allowed-cidr 203.0.113.0/24,198.51.100.7/32
#
#   ./create-roles.sh --account-id 111111111111 --require-mfa
#
# Requires: awscli v2, jq

set -euo pipefail

# ---------------------------------------------------------------- defaults
ACCOUNT_ID=""
REGION="us-east-1"
PROFILE="default"
APP_NAME="db-portal"
ENV_NAME="dev"
ADMIN_USER_PATTERN="portal-admin-*"
BREAKGLASS_USER_PATTERN="breakglass-*"
AUDITOR_USER_PATTERN="portal-auditor-*"
REQUIRE_MFA="false"
ALLOWED_CIDR=""

usage() { sed -n '2,30p' "$0" | sed 's/^#\s\{0,1\}//'; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --account-id)              ACCOUNT_ID="$2"; shift 2 ;;
    --region)                  REGION="$2"; shift 2 ;;
    --profile)                 PROFILE="$2"; shift 2 ;;
    --app)                     APP_NAME="$2"; shift 2 ;;
    --env)                     ENV_NAME="$2"; shift 2 ;;
    --admin-user-pattern)      ADMIN_USER_PATTERN="$2"; shift 2 ;;
    --breakglass-user-pattern) BREAKGLASS_USER_PATTERN="$2"; shift 2 ;;
    --auditor-user-pattern)    AUDITOR_USER_PATTERN="$2"; shift 2 ;;
    --require-mfa)             REQUIRE_MFA="true"; shift ;;
    --allowed-cidr)            ALLOWED_CIDR="$2"; shift 2 ;;
    -h|--help)                 usage ;;
    *) echo "unknown option: $1" >&2; usage ;;
  esac
done

[[ -n "$ACCOUNT_ID" ]] || { echo "--account-id is required" >&2; exit 1; }
command -v aws >/dev/null || { echo "awscli not found" >&2; exit 1; }
command -v jq  >/dev/null || { echo "jq not found" >&2; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

GREEN=$'\033[0;32m'; YELLOW=$'\033[1;33m'; CYAN=$'\033[0;36m'
RED=$'\033[0;31m';   GREY=$'\033[0;90m';   WHITE=$'\033[1;37m'; NC=$'\033[0m'

aws_() { aws "$@" --profile "$PROFILE" --no-cli-pager; }

# ------------------------------------------------- human trust condition
# Each clause is independent, so an IP restriction works with or without MFA.
build_condition() {
  local user_pattern="$1"
  local clauses=()

  if [[ "$REQUIRE_MFA" == "true" ]]; then
    clauses+=('"Bool": { "aws:MultiFactorAuthPresent": "true" }')
    clauses+=('"NumericLessThan": { "aws:MultiFactorAuthAge": "3600" }')
  fi

  if [[ -n "$ALLOWED_CIDR" ]]; then
    local list=""
    IFS=',' read -ra cidrs <<< "$ALLOWED_CIDR"
    for c in "${cidrs[@]}"; do
      [[ -n "$list" ]] && list+=", "
      list+="\"${c// /}\""
    done
    clauses+=("\"IpAddress\": { \"aws:SourceIp\": [ $list ] }")
  fi

  # Always present. The trust policy's Principal is the account root ARN, which
  # means "any principal in this account" - this clause is what restricts it.
  clauses+=("\"ArnLike\": { \"aws:PrincipalArn\": \"arn:aws:iam::${ACCOUNT_ID}:user/${user_pattern}\" }")

  local joined=""
  for c in "${clauses[@]}"; do
    [[ -n "$joined" ]] && joined+=", "
    joined+="$c"
  done
  printf '"Condition": { %s }' "$joined"
}

# Writes a policy document, substituting placeholders, and echoes a file:// URI.
write_policy() {
  local name="$1" json="$2" path="$WORK/$name.json"
  printf '%s' "$json" \
    | sed -e "s|<ACCOUNT_ID>|${ACCOUNT_ID}|g" \
          -e "s|<REGION>|${REGION}|g" \
          -e "s|<APP>|${APP_NAME}|g" \
          -e "s|<ENV>|${ENV_NAME}|g" \
    > "$path"

  if grep -qE '<[A-Z_]+>' "$path"; then
    echo "${RED}unresolved placeholder in $name${NC}" >&2
    grep -oE '<[A-Z_]+>' "$path" | sort -u >&2
    echo "An ARN with a literal placeholder matches nothing, which is worse than failing." >&2
    exit 1
  fi
  jq empty "$path" || { echo "${RED}$name is not valid JSON${NC}" >&2; exit 1; }
  printf 'file://%s' "$path"
}

role_exists()   { aws iam get-role --role-name "$1" --profile "$PROFILE" >/dev/null 2>&1; }
policy_exists() { aws iam get-policy --policy-arn "$1" --profile "$PROFILE" >/dev/null 2>&1; }

upsert_role() {
  local name="$1" trust_uri="$2" session="$3" description="$4"
  if role_exists "$name"; then
    echo "  ${GREY}update trust policy: $name${NC}"
    aws_ iam update-assume-role-policy --role-name "$name" --policy-document "$trust_uri" >/dev/null
    aws_ iam update-role --role-name "$name" --max-session-duration "$session" \
        --description "$description" >/dev/null
  else
    echo "  ${GREEN}create role: $name${NC}"
    aws_ iam create-role --role-name "$name" \
        --assume-role-policy-document "$trust_uri" \
        --max-session-duration "$session" \
        --description "$description" >/dev/null
  fi
}

upsert_managed_policy() {
  local name="$1" doc_uri="$2" description="$3"
  local arn="arn:aws:iam::${ACCOUNT_ID}:policy/${name}"
  if policy_exists "$arn"; then
    echo "  ${GREY}new policy version: $name${NC}" >&2
    # IAM permits 5 versions. Prune the oldest non-default before adding.
    local count
    count=$(aws_ iam list-policy-versions --policy-arn "$arn" \
            | jq '[.Versions[] | select(.IsDefaultVersion == false)] | length')
    if (( count >= 4 )); then
      local oldest
      oldest=$(aws_ iam list-policy-versions --policy-arn "$arn" \
               | jq -r '[.Versions[] | select(.IsDefaultVersion == false)] | last | .VersionId')
      aws_ iam delete-policy-version --policy-arn "$arn" --version-id "$oldest" >/dev/null
    fi
    aws_ iam create-policy-version --policy-arn "$arn" \
        --policy-document "$doc_uri" --set-as-default >/dev/null
  else
    echo "  ${GREEN}create policy: $name${NC}" >&2
    aws_ iam create-policy --policy-name "$name" \
        --policy-document "$doc_uri" --description "$description" >/dev/null
  fi
  printf '%s' "$arn"
}

echo
echo "${CYAN}Target: account ${ACCOUNT_ID}, region ${REGION}, profile ${PROFILE}${NC}"

if [[ "$REQUIRE_MFA" != "true" ]]; then
  cat >&2 <<WARN

${YELLOW}WARNING: MFA is DISABLED for the human-assumed roles.${NC}

Consequence: the access key for ${ADMIN_USER_PATTERN} is, on its own, sufficient
to assume AdministratorAccess. There is no second factor between a leaked key
and full control of the account.

Reduce the exposure:
  * pass --allowed-cidr with your office/VPN ranges (strongest substitute)
  * rotate the key every 30 days rather than 90
  * keep breakglass-* and portal-auditor-* with NO access key at all
  * alarm on CloudTrail AssumeRole for DbPortalAdmin and DbPortalBreakGlass
  * re-run with --require-mfa before this account holds anything real

WARN
fi

[[ -n "$ALLOWED_CIDR" ]] && echo "${GREY}IP restriction: ${ALLOWED_CIDR}${NC}"
echo

# =====================================================================
# 1. DbPortalAdmin
# =====================================================================
echo "${YELLOW}[1/4] DbPortalAdmin${NC}"

ADMIN_TRUST=$(write_policy 'trust-admin' "$(cat <<JSON
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "NamedAdminUserOnly",
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::<ACCOUNT_ID>:root" },
      "Action": "sts:AssumeRole",
      $(build_condition "$ADMIN_USER_PATTERN")
    }
  ]
}
JSON
)")

upsert_role 'DbPortalAdmin' "$ADMIN_TRUST" 14400 \
  'Portal setup and deploy. DEV ONLY - prod must use a scoped policy.'

# AdministratorAccess is acceptable in a dev account you are testing in.
# Replace it before prod.
aws_ iam attach-role-policy --role-name DbPortalAdmin \
  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
echo "  ${GREY}attached: AdministratorAccess (dev only)${NC}"

# =====================================================================
# 2. DbPortalAgentRole + instance profile
# =====================================================================
echo
echo "${YELLOW}[2/4] DbPortalAgentRole${NC}"

AGENT_TRUST=$(write_policy 'trust-agent' "$(cat <<'JSON'
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "Ec2InstanceOnly",
      "Effect": "Allow",
      "Principal": { "Service": "ec2.amazonaws.com" },
      "Action": "sts:AssumeRole",
      "Condition": {
        "StringEquals": { "aws:SourceAccount": "<ACCOUNT_ID>" }
      }
    }
  ]
}
JSON
)")

upsert_role 'DbPortalAgentRole' "$AGENT_TRUST" 3600 \
  'RHEL build agent for the DB account portal'

AGENT_CORE=$(write_policy 'policy-agent-core' "$(cat <<'JSON'
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AssumeCdkRolesOnly",
      "Effect": "Allow",
      "Action": "sts:AssumeRole",
      "Resource": [
        "arn:aws:iam::<ACCOUNT_ID>:role/cdk-hnb659fds-deploy-role-<ACCOUNT_ID>-<REGION>",
        "arn:aws:iam::<ACCOUNT_ID>:role/cdk-hnb659fds-file-publishing-role-<ACCOUNT_ID>-<REGION>",
        "arn:aws:iam::<ACCOUNT_ID>:role/cdk-hnb659fds-lookup-role-<ACCOUNT_ID>-<REGION>"
      ]
    },
    { "Sid": "ProveCredentialChain", "Effect": "Allow", "Action": "sts:GetCallerIdentity", "Resource": "*" },
    {
      "Sid": "ReadStackOutputs",
      "Effect": "Allow",
      "Action": "cloudformation:DescribeStacks",
      "Resource": "arn:aws:cloudformation:<REGION>:<ACCOUNT_ID>:stack/DbPortal-*/*"
    },
    {
      "Sid": "MigrationCredentials",
      "Effect": "Allow",
      "Action": "secretsmanager:GetSecretValue",
      "Resource": "arn:aws:secretsmanager:<REGION>:<ACCOUNT_ID>:secret:<APP>/<ENV>/migration/*"
    },
    {
      "Sid": "DenyPrivilegeEscalation",
      "Effect": "Deny",
      "Action": [
        "iam:CreateUser", "iam:CreateAccessKey", "iam:AttachUserPolicy",
        "iam:PutUserPolicy", "iam:UpdateAssumeRolePolicy",
        "iam:DeleteRolePermissionsBoundary"
      ],
      "Resource": "*"
    },
    {
      "Sid": "DenyAuditTampering",
      "Effect": "Deny",
      "Action": [
        "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:PutObjectRetention",
        "s3:PutObjectLegalHold", "s3:BypassGovernanceRetention",
        "s3:PutBucketObjectLockConfiguration"
      ],
      "Resource": [
        "arn:aws:s3:::<APP>-<ENV>-audit-archive",
        "arn:aws:s3:::<APP>-<ENV>-audit-archive/*"
      ]
    }
  ]
}
JSON
)")

AGENT_WEB=$(write_policy 'policy-agent-web' "$(cat <<'JSON'
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ListWebBucket",
      "Effect": "Allow",
      "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
      "Resource": "arn:aws:s3:::<APP>-<ENV>-web"
    },
    {
      "Sid": "PublishWebAssets",
      "Effect": "Allow",
      "Action": ["s3:PutObject", "s3:PutObjectAcl", "s3:GetObject", "s3:DeleteObject"],
      "Resource": "arn:aws:s3:::<APP>-<ENV>-web/*"
    },
    {
      "Sid": "InvalidateCache",
      "Effect": "Allow",
      "Action": ["cloudfront:CreateInvalidation", "cloudfront:GetInvalidation"],
      "Resource": "*"
    }
  ]
}
JSON
)")

CORE_ARN=$(upsert_managed_policy 'DbPortalAgentCore' "$AGENT_CORE" \
  'Agent: assume CDK roles, read migration secrets')
WEB_ARN=$(upsert_managed_policy 'DbPortalAgentWebPublish' "$AGENT_WEB" \
  'Agent: publish the web bundle and invalidate CloudFront')

aws_ iam attach-role-policy --role-name DbPortalAgentRole --policy-arn "$CORE_ARN"
aws_ iam attach-role-policy --role-name DbPortalAgentRole --policy-arn "$WEB_ARN"
# SSM Session Manager, so the host needs no SSH and no inbound rules at all.
aws_ iam attach-role-policy --role-name DbPortalAgentRole \
  --policy-arn arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore
echo "  ${GREY}attached: DbPortalAgentCore, DbPortalAgentWebPublish, AmazonSSMManagedInstanceCore${NC}"

# The instance profile is what EC2 attaches; the role alone is not enough.
if aws iam get-instance-profile --instance-profile-name DbPortalAgentProfile \
     --profile "$PROFILE" >/dev/null 2>&1; then
  echo "  ${GREY}instance profile already exists${NC}"
else
  aws_ iam create-instance-profile --instance-profile-name DbPortalAgentProfile >/dev/null
  aws_ iam add-role-to-instance-profile \
    --instance-profile-name DbPortalAgentProfile --role-name DbPortalAgentRole
  echo "  ${GREEN}created instance profile: DbPortalAgentProfile${NC}"
fi

# =====================================================================
# 3. DbPortalBreakGlass
# =====================================================================
echo
echo "${YELLOW}[3/4] DbPortalBreakGlass${NC}"

BG_TRUST=$(write_policy 'trust-breakglass' "$(cat <<JSON
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "NamedBreakGlassPrincipalsOnly",
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::<ACCOUNT_ID>:root" },
      "Action": "sts:AssumeRole",
      $(build_condition "$BREAKGLASS_USER_PATTERN")
    }
  ]
}
JSON
)")

upsert_role 'DbPortalBreakGlass' "$BG_TRUST" 14400 \
  'DBA emergency access. Every use is an incident to review.'

aws_ iam attach-role-policy --role-name DbPortalBreakGlass \
  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess
echo "  ${GREY}attached: AdministratorAccess${NC}"

# =====================================================================
# 4. DbPortalAuditor
#    The explicit Deny is the interesting half: it makes "read-only" testable.
# =====================================================================
echo
echo "${YELLOW}[4/4] DbPortalAuditor${NC}"

AUDITOR_TRUST=$(write_policy 'trust-auditor' "$(cat <<JSON
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "NamedAuditorOnly",
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::<ACCOUNT_ID>:root" },
      "Action": "sts:AssumeRole",
      $(build_condition "$AUDITOR_USER_PATTERN")
    }
  ]
}
JSON
)")

upsert_role 'DbPortalAuditor' "$AUDITOR_TRUST" 7200 \
  'Read-only access to the audit trail'

AUDITOR_POLICY=$(write_policy 'policy-auditor' "$(cat <<'JSON'
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadAuditTable",
      "Effect": "Allow",
      "Action": ["dynamodb:Query", "dynamodb:GetItem", "dynamodb:DescribeTable", "dynamodb:Scan"],
      "Resource": [
        "arn:aws:dynamodb:<REGION>:<ACCOUNT_ID>:table/DbPortal-<ENV>-Audit",
        "arn:aws:dynamodb:<REGION>:<ACCOUNT_ID>:table/DbPortal-<ENV>-Audit/index/*"
      ]
    },
    {
      "Sid": "ReadAuditArchive",
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:ListBucket", "s3:ListBucketVersions"],
      "Resource": [
        "arn:aws:s3:::<APP>-<ENV>-audit-archive",
        "arn:aws:s3:::<APP>-<ENV>-audit-archive/*"
      ]
    },
    {
      "Sid": "ReadOnlyMeansReadOnly",
      "Effect": "Deny",
      "Action": [
        "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem",
        "dynamodb:BatchWriteItem", "dynamodb:DeleteTable",
        "s3:PutObject", "s3:DeleteObject", "s3:DeleteObjectVersion",
        "s3:PutObjectRetention", "s3:BypassGovernanceRetention"
      ],
      "Resource": "*"
    }
  ]
}
JSON
)")

aws_ iam put-role-policy --role-name DbPortalAuditor \
  --policy-name AuditReadOnly --policy-document "$AUDITOR_POLICY"
echo "  ${GREY}attached inline: AuditReadOnly${NC}"

# =====================================================================
# Verification
# =====================================================================
echo
echo "${CYAN}--- Verification ---${NC}"
echo

for role in DbPortalAdmin DbPortalAgentRole DbPortalBreakGlass DbPortalAuditor; do
  detail=$(aws_ iam get-role --role-name "$role")
  attached=$(aws_ iam list-attached-role-policies --role-name "$role" \
             | jq -r '[.AttachedPolicies[].PolicyName] | if length == 0 then "(none)" else join(", ") end')
  inline=$(aws_ iam list-role-policies --role-name "$role" \
           | jq -r '.PolicyNames | if length == 0 then "(none)" else join(", ") end')
  boundary=$(echo "$detail" | jq -r '.Role.PermissionsBoundary.PermissionsBoundaryArn // "(none - correct for hand-made roles)"')

  echo "${WHITE}${role}${NC}"
  echo "  arn      : $(echo "$detail" | jq -r '.Role.Arn')"
  echo "  session  : $(echo "$detail" | jq -r '.Role.MaxSessionDuration')s"
  echo "  managed  : ${attached}"
  echo "  inline   : ${inline}"
  echo "  boundary : ${boundary}"
  echo
done

echo "${CYAN}Auditor must NOT be able to write. Expect explicitDeny:${NC}"
aws_ iam simulate-principal-policy \
  --policy-source-arn "arn:aws:iam::${ACCOUNT_ID}:role/DbPortalAuditor" \
  --action-names dynamodb:PutItem s3:DeleteObject \
  --resource-arns "arn:aws:dynamodb:${REGION}:${ACCOUNT_ID}:table/DbPortal-${ENV_NAME}-Audit" \
| jq -r '.EvaluationResults[] | "  \(.EvalActionName): \(.EvalDecision)"' \
| while read -r line; do
    if [[ "$line" == *explicitDeny* ]]; then echo "${GREEN}${line}${NC}"; else echo "${RED}${line}${NC}"; fi
  done

echo
echo "${GREEN}Done. 4 roles, 1 instance profile.${NC}"
cat <<NEXT

${YELLOW}Next:${NC}
  1. ./create-users.sh --account-id ${ACCOUNT_ID} --create-admin-access-key
  2. aws iam create-policy --policy-name db-portal-boundary \\
       --policy-document file://iam/rendered/${ENV_NAME}/apply/cdk-permissions-boundary.json
  3. cdk bootstrap aws://${ACCOUNT_ID}/${REGION} \\
       --trust arn:aws:iam::${ACCOUNT_ID}:role/DbPortalAgentRole \\
       --cloudformation-execution-policies arn:aws:iam::${ACCOUNT_ID}:policy/DbPortalcdkdeploypolicy \\
       --custom-permissions-boundary db-portal-boundary
  4. Attach DbPortalAgentProfile to the agent EC2 instance
  5. Attach the SCP LAST - it denies iam:CreateUser

NEXT
