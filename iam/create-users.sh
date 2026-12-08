#!/usr/bin/env bash
#
# Creates the three IAM users for the DB Account Admin Portal.
#
#   portal-admin-harish   setup, bootstrap and deploy      -> DbPortalAdmin
#   breakglass-dba-01     emergency only, NO access key    -> DbPortalBreakGlass
#   portal-auditor-01     audit verification, NO key       -> DbPortalAuditor
#
# The design rule: users carry IDENTITY, roles carry PERMISSION. Each user's
# inline policy allows nothing except sts:AssumeRole on one role. No managed
# policies are attached to any user.
#
# Run create-roles.sh FIRST - the user policies reference role ARNs.
#
# Usage:
#   ./create-users.sh --account-id 111111111111 --create-admin-access-key
#   ./create-users.sh --account-id 111111111111 --require-mfa --create-admin-access-key
#
# Requires: awscli v2, jq

set -euo pipefail

ACCOUNT_ID=""
REGION="us-east-1"
PROFILE="default"
ADMIN_USER="portal-admin-harish"
BREAKGLASS_USER="breakglass-dba-01"
AUDITOR_USER="portal-auditor-01"
REQUIRE_MFA="false"
CREATE_ADMIN_KEY="false"

usage() { sed -n '2,22p' "$0" | sed 's/^#\s\{0,1\}//'; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --account-id)              ACCOUNT_ID="$2"; shift 2 ;;
    --region)                  REGION="$2"; shift 2 ;;
    --profile)                 PROFILE="$2"; shift 2 ;;
    --admin-user)              ADMIN_USER="$2"; shift 2 ;;
    --breakglass-user)         BREAKGLASS_USER="$2"; shift 2 ;;
    --auditor-user)            AUDITOR_USER="$2"; shift 2 ;;
    --require-mfa)             REQUIRE_MFA="true"; shift ;;
    --create-admin-access-key) CREATE_ADMIN_KEY="true"; shift ;;
    -h|--help)                 usage ;;
    *) echo "unknown option: $1" >&2; usage ;;
  esac
done

[[ -n "$ACCOUNT_ID" ]] || { echo "--account-id is required" >&2; exit 1; }
command -v aws >/dev/null || { echo "awscli not found" >&2; exit 1; }
command -v jq  >/dev/null || { echo "jq not found" >&2; exit 1; }

WORK="$(mktemp -d)"
chmod 700 "$WORK"
trap 'rm -rf "$WORK"' EXIT

GREEN=$'\033[0;32m'; YELLOW=$'\033[1;33m'; CYAN=$'\033[0;36m'
RED=$'\033[0;31m';   GREY=$'\033[0;90m';   WHITE=$'\033[1;37m'; NC=$'\033[0m'

aws_() { aws "$@" --profile "$PROFILE" --no-cli-pager; }
user_exists() { aws iam get-user --user-name "$1" --profile "$PROFILE" >/dev/null 2>&1; }

# ---------------------------------------------------------------- password
# 28 characters, all four classes, no ambiguous glyphs - this gets read aloud or
# typed by hand at least once. Uses /dev/urandom, not $RANDOM.
rand_index() {
  local n="$1"
  echo $(( $(od -An -N2 -tu2 < /dev/urandom | tr -d ' ') % n ))
}

gen_password() {
  local upper='ABCDEFGHJKLMNPQRSTUVWXYZ'
  local lower='abcdefghijkmnopqrstuvwxyz'
  local digit='23456789'
  local special='!@#$%^&*()_+-='
  local all="${upper}${lower}${digit}${special}"
  local out=""

  # Guarantee one of each class, then fill.
  out+="${upper:$(rand_index ${#upper}):1}"
  out+="${lower:$(rand_index ${#lower}):1}"
  out+="${digit:$(rand_index ${#digit}):1}"
  out+="${special:$(rand_index ${#special}):1}"
  for _ in $(seq 1 24); do
    out+="${all:$(rand_index ${#all}):1}"
  done

  # Shuffle so the guaranteed characters are not always first.
  echo "$out" | fold -w1 | shuf | tr -d '\n'
}

# ---------------------------------------------------------------- policy
write_user_policy() {
  local user="$1" role="$2" path="$WORK/${user}.json"

  local mfa_condition=""
  if [[ "$REQUIRE_MFA" == "true" ]]; then
    mfa_condition=',
      "Condition": { "Bool": { "aws:MultiFactorAuthPresent": "true" } }'
  fi

  # Quoted heredoc keeps ${aws:username} literal; ACCOUNT_ID is substituted by
  # sed afterwards. Expanding the heredoc would mangle the IAM policy variable.
  cat > "$path" <<JSON
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AssumeOneRoleOnly",
      "Effect": "Allow",
      "Action": "sts:AssumeRole",
      "Resource": "arn:aws:iam::${ACCOUNT_ID}:role/${role}"${mfa_condition}
    },
    {
      "Sid": "ManageOwnCredentials",
      "Effect": "Allow",
      "Action": [
        "iam:ChangePassword",
        "iam:GetUser",
        "iam:GetAccountPasswordPolicy",
        "iam:CreateVirtualMFADevice",
        "iam:EnableMFADevice",
        "iam:ResyncMFADevice",
        "iam:ListMFADevices",
        "iam:DeleteVirtualMFADevice"
      ],
      "Resource": [
        "arn:aws:iam::${ACCOUNT_ID}:user/AWSUSERVAR",
        "arn:aws:iam::${ACCOUNT_ID}:mfa/AWSUSERVAR"
      ]
    },
    {
      "Sid": "NoSelfServicePrivilegeEscalation",
      "Effect": "Deny",
      "Action": [
        "iam:AttachUserPolicy",
        "iam:PutUserPolicy",
        "iam:DeleteUserPolicy",
        "iam:DetachUserPolicy",
        "iam:CreateAccessKey",
        "iam:UpdateAccessKey",
        "iam:AddUserToGroup"
      ],
      "Resource": "*"
    }
  ]
}
JSON

  # Insert the IAM policy variable after expansion, so bash never sees it.
  sed -i 's|AWSUSERVAR|${aws:username}|g' "$path"
  jq empty "$path" || { echo "${RED}invalid JSON for $user${NC}" >&2; exit 1; }
  printf 'file://%s' "$path"
}

create_user() {
  local user="$1" role="$2" purpose="$3"

  if user_exists "$user"; then
    echo "  ${GREY}exists, updating policy: ${user}${NC}"
  else
    echo "  ${GREEN}create user: ${user}${NC}"
    aws_ iam create-user --user-name "$user" \
      --tags "Key=Purpose,Value=${purpose}" "Key=Application,Value=db-portal" >/dev/null
  fi

  local policy_uri
  policy_uri=$(write_user_policy "$user" "$role")
  aws_ iam put-user-policy --user-name "$user" \
    --policy-name "Assume${role}Only" --policy-document "$policy_uri"
  echo "    ${GREY}inline policy: Assume${role}Only${NC}"

  # Console password, so there is a way in that does not involve a key.
  if aws iam get-login-profile --user-name "$user" --profile "$PROFILE" >/dev/null 2>&1; then
    echo "    ${GREY}console password already set${NC}"
  else
    local pw
    pw=$(gen_password)
    aws_ iam create-login-profile --user-name "$user" \
      --password "$pw" --password-reset-required >/dev/null
    echo "    console password (shown once): ${YELLOW}${pw}${NC}"
    echo "    ${GREY}sign-in: https://${ACCOUNT_ID}.signin.aws.amazon.com/console${NC}"
  fi
}

echo
echo "${CYAN}Account ${ACCOUNT_ID}, region ${REGION}, profile ${PROFILE}${NC}"
if [[ "$REQUIRE_MFA" != "true" ]]; then
  echo "${YELLOW}WARNING: MFA not required. The admin access key alone is sufficient to assume AdministratorAccess.${NC}" >&2
fi
echo

# =====================================================================
echo "${YELLOW}[1/3] ${ADMIN_USER}${NC}"
create_user "$ADMIN_USER" 'DbPortalAdmin' 'setup-and-deploy'

if [[ "$CREATE_ADMIN_KEY" == "true" ]]; then
  existing=$(aws_ iam list-access-keys --user-name "$ADMIN_USER" | jq -r '.AccessKeyMetadata | length')
  if (( existing > 0 )); then
    aws_ iam list-access-keys --user-name "$ADMIN_USER" \
      | jq -r '.AccessKeyMetadata[] | "    \(.AccessKeyId) created \(.CreateDate) status \(.Status)"'
    echo "    ${GREY}key already exists - rotate it rather than adding a second${NC}"
  else
    key_json=$(aws_ iam create-access-key --user-name "$ADMIN_USER")
    echo
    echo "    ${RED}ACCESS KEY - SHOWN ONCE, NOT RECOVERABLE${NC}"
    echo "    AccessKeyId     : ${YELLOW}$(echo "$key_json" | jq -r '.AccessKey.AccessKeyId')${NC}"
    echo "    SecretAccessKey : ${YELLOW}$(echo "$key_json" | jq -r '.AccessKey.SecretAccessKey')${NC}"
    echo
    echo "    Put it in ~/.aws/credentials under [portal-admin]."
    echo "    Do NOT paste it into the repository - gitleaks will block the commit,"
    echo "    and a key in Git history is a key you must rotate."
    echo
  fi
fi

# =====================================================================
echo
echo "${YELLOW}[2/3] ${BREAKGLASS_USER}${NC}"
create_user "$BREAKGLASS_USER" 'DbPortalBreakGlass' 'break-glass'
echo "    ${GREY}no access key, by design - console only${NC}"

# =====================================================================
echo
echo "${YELLOW}[3/3] ${AUDITOR_USER}${NC}"
create_user "$AUDITOR_USER" 'DbPortalAuditor' 'audit-verification'
echo "    ${GREY}no access key, by design - console only${NC}"

# =====================================================================
echo
echo "${CYAN}--- Verification ---${NC}"
echo

for u in "$ADMIN_USER" "$BREAKGLASS_USER" "$AUDITOR_USER"; do
  managed=$(aws_ iam list-attached-user-policies --user-name "$u" \
            | jq -r 'if (.AttachedPolicies | length) == 0 then "none (correct)"
                     else ([.AttachedPolicies[].PolicyName] | join(", ")) + "  <-- UNEXPECTED" end')
  inline=$(aws_ iam list-user-policies --user-name "$u" | jq -r '.PolicyNames | join(", ")')
  keys=$(aws_ iam list-access-keys --user-name "$u" \
         | jq -r 'if (.AccessKeyMetadata | length) == 0 then "none"
                  else ([.AccessKeyMetadata[].AccessKeyId] | join(", ")) end')
  mfa=$(aws_ iam list-mfa-devices --user-name "$u" \
        | jq -r 'if (.MFADevices | length) == 0 then "none" else ([.MFADevices[].SerialNumber] | join(", ")) end')

  echo "${WHITE}${u}${NC}"
  echo "  managed policies : ${managed}"
  echo "  inline policies  : ${inline}"
  echo "  access keys      : ${keys}"
  echo "  mfa devices      : ${mfa}"
  echo
done

echo "${CYAN}Admin user must NOT be able to act directly. Expect implicitDeny:${NC}"
aws_ iam simulate-principal-policy \
  --policy-source-arn "arn:aws:iam::${ACCOUNT_ID}:user/${ADMIN_USER}" \
  --action-names s3:ListAllMyBuckets dynamodb:ListTables iam:CreateUser \
| jq -r '.EvaluationResults[] | "  \(.EvalActionName): \(.EvalDecision)"' \
| while read -r line; do
    if [[ "$line" == *allowed* ]]; then echo "${RED}${line}${NC}"; else echo "${GREEN}${line}${NC}"; fi
  done

echo
echo "${GREEN}Done. 3 users, 0 managed policies, $([[ "$CREATE_ADMIN_KEY" == "true" ]] && echo 1 || echo 0) access key.${NC}"

cat <<NEXT

${YELLOW}Configure the profile:${NC}

  # ~/.aws/credentials
  [portal-admin]
  aws_access_key_id     = <AccessKeyId>
  aws_secret_access_key = <SecretAccessKey>

  # ~/.aws/config
  [profile portal-admin]
  region = ${REGION}

  [profile portal-dev]
  role_arn       = arn:aws:iam::${ACCOUNT_ID}:role/DbPortalAdmin
  source_profile = portal-admin
  region         = ${REGION}

  # then, for everything:
  aws sts get-caller-identity --profile portal-dev

NEXT
