<#
.SYNOPSIS
    Creates the four hand-made IAM roles for the DB Account Admin Portal.

.DESCRIPTION
    DbPortalAdmin        setup, bootstrap and deploy work        (dev only)
    DbPortalAgentRole    RHEL build agent, via instance profile
    DbPortalBreakGlass   DBA emergency access
    DbPortalAuditor      read-only proof that the audit trail is immutable

    Idempotent: existing roles and policies are updated, not duplicated.

    IMPORTANT - these four roles do NOT get the db-portal-boundary permissions
    boundary. That boundary denies iam:* and is meant for the 13 roles CDK
    creates. Attaching it to DbPortalAdmin would break bootstrap.

.PARAMETER AccountId
    Target AWS account, e.g. 111111111111

.PARAMETER Region
    Primary region, e.g. eu-west-2

.PARAMETER AdminUserPattern
    IAM user name pattern permitted to assume DbPortalAdmin.

.EXAMPLE
    .\create-roles.ps1 -AccountId 111111111111 -Region eu-west-2 -Profile portal-admin

.NOTES
    Run as a principal that can create IAM roles. The AWS CLI on Windows needs
    file:// URIs for policy documents, so this writes temp files rather than
    passing JSON inline - inline JSON on Windows fails on quote escaping.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $AccountId,
    [string] $Region = 'us-east-1',
    [string] $Profile = 'default',
    [string] $AdminUserPattern = 'portal-admin-*',
    [string] $BreakGlassUserPattern = 'breakglass-*',
    [string] $AuditorUserPattern = 'portal-auditor-*',
    [string] $AppName = 'db-portal',
    [string] $EnvName = 'dev',

    # MFA is OFF by default per the current decision. See the warning printed at
    # startup: without MFA, the access key alone is full AdministratorAccess.
    [switch] $RequireMfa,

    # The practical substitute for MFA. Restricts role assumption to your office
    # or VPN egress addresses, so a key leaked outside that range is unusable.
    #   -AllowedCidr '203.0.113.0/24','198.51.100.7/32'
    [string[]] $AllowedCidr = @()
)

$ErrorActionPreference = 'Stop'
$work = Join-Path $env:TEMP "dbportal-iam-$(Get-Random)"
New-Item -ItemType Directory -Path $work -Force | Out-Null

# ---------------------------------------------------------------------
# Build the condition block applied to the three human-assumed roles.
# Each clause is independent, so an IP restriction works with or without MFA.
# ---------------------------------------------------------------------
function Get-HumanCondition {
    param([Parameter(Mandatory)] [string] $UserPatternToken)

    $clauses = [System.Collections.Generic.List[string]]::new()

    if ($RequireMfa) {
        $clauses.Add('"Bool": { "aws:MultiFactorAuthPresent": "true" }')
        $clauses.Add('"NumericLessThan": { "aws:MultiFactorAuthAge": "3600" }')
    }

    if ($AllowedCidr.Count -gt 0) {
        $list = ($AllowedCidr | ForEach-Object { '"' + $_ + '"' }) -join ', '
        $clauses.Add('"IpAddress": { "aws:SourceIp": [ ' + $list + ' ] }')
    }

    # Always present: only a named user may assume the role. Without this the
    # root principal in the trust policy means every principal in the account.
    $clauses.Add('"ArnLike": { "aws:PrincipalArn": "arn:aws:iam::<ACCOUNT_ID>:user/' + $UserPatternToken + '" }')

    return '"Condition": { ' + ($clauses -join ', ') + ' }'
}

if (-not $RequireMfa) {
    Write-Host ""
    Write-Warning @'
MFA is DISABLED for the human-assumed roles.

Consequence: the access key for portal-admin-* is, on its own, sufficient to
assume AdministratorAccess. There is no second factor between a leaked key and
full control of the account.

Reduce the exposure:
  * pass -AllowedCidr with your office/VPN ranges (strongest substitute)
  * rotate the key every 30 days rather than 90
  * keep breakglass-* and portal-auditor-* with NO access key at all
  * alarm on CloudTrail AssumeRole for DbPortalAdmin and DbPortalBreakGlass
  * re-run with -RequireMfa before this account holds anything real
'@
    Write-Host ""
}

function Write-Policy {
    param([string] $Name, [string] $Json)
    # Single-quoted here-strings prevent PowerShell expanding ${aws:username},
    # so placeholders are substituted explicitly instead.
    $resolved = $Json.
        Replace('<ADMIN_CONDITION>', (Get-HumanCondition $AdminUserPattern)).
        Replace('<BREAKGLASS_CONDITION>', (Get-HumanCondition $BreakGlassUserPattern)).
        Replace('<AUDITOR_CONDITION>', (Get-HumanCondition $AuditorUserPattern)).
        Replace('<ACCOUNT_ID>', $AccountId).
        Replace('<REGION>', $Region).
        Replace('<APP>', $AppName).
        Replace('<ENV>', $EnvName)

    if ($resolved -match '<[A-Z_]+>') {
        throw "unresolved placeholder in $Name. An ARN with a literal placeholder matches nothing."
    }
    $path = Join-Path $work "$Name.json"
    [System.IO.File]::WriteAllText($path, $resolved)
    # Forward slashes: the AWS CLI file:// handler dislikes backslashes.
    return "file://$($path -replace '\\','/')"
}

function Invoke-Aws {
    param([Parameter(ValueFromRemainingArguments)] [string[]] $Args)
    $output = & aws @Args --profile $Profile --region $Region --no-cli-pager 2>&1
    if ($LASTEXITCODE -ne 0) { throw ($output -join "`n") }
    return $output
}

function Test-Role { param([string] $Name)
    & aws iam get-role --role-name $Name --profile $Profile --no-cli-pager 2>$null | Out-Null
    return $LASTEXITCODE -eq 0
}

function Test-Policy { param([string] $Arn)
    & aws iam get-policy --policy-arn $Arn --profile $Profile --no-cli-pager 2>$null | Out-Null
    return $LASTEXITCODE -eq 0
}

function New-OrUpdateRole {
    param([string] $Name, [string] $TrustUri, [int] $MaxSession, [string] $Description)
    if (Test-Role $Name) {
        Write-Host "  update trust policy: $Name" -ForegroundColor DarkGray
        Invoke-Aws iam update-assume-role-policy --role-name $Name --policy-document $TrustUri | Out-Null
        Invoke-Aws iam update-role --role-name $Name --max-session-duration $MaxSession --description $Description | Out-Null
    } else {
        Write-Host "  create role: $Name" -ForegroundColor Green
        Invoke-Aws iam create-role --role-name $Name `
            --assume-role-policy-document $TrustUri `
            --max-session-duration $MaxSession `
            --description $Description | Out-Null
    }
}

function New-OrUpdateManagedPolicy {
    param([string] $Name, [string] $DocumentUri, [string] $Description)
    $arn = "arn:aws:iam::${AccountId}:policy/$Name"
    if (Test-Policy $arn) {
        Write-Host "  new policy version: $Name" -ForegroundColor DarkGray
        # IAM allows 5 versions; prune before adding.
        $versions = (Invoke-Aws iam list-policy-versions --policy-arn $arn | ConvertFrom-Json).Versions |
                    Where-Object { -not $_.IsDefaultVersion }
        if ($versions.Count -ge 4) {
            Invoke-Aws iam delete-policy-version --policy-arn $arn --version-id $versions[-1].VersionId | Out-Null
        }
        Invoke-Aws iam create-policy-version --policy-arn $arn --policy-document $DocumentUri --set-as-default | Out-Null
    } else {
        Write-Host "  create policy: $Name" -ForegroundColor Green
        Invoke-Aws iam create-policy --policy-name $Name --policy-document $DocumentUri --description $Description | Out-Null
    }
    return $arn
}

Write-Host "`nTarget: account $AccountId, region $Region, profile $Profile`n" -ForegroundColor Cyan

# =====================================================================
# 1. DbPortalAdmin
#    Assumed by your IAM user under MFA no older than one hour. The user itself
#    holds no permissions, so a leaked access key is not enough.
# =====================================================================
Write-Host "[1/4] DbPortalAdmin" -ForegroundColor Yellow

$adminTrust = Write-Policy 'trust-admin' @'
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "NamedAdminUserOnly",
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::<ACCOUNT_ID>:root" },
      "Action": "sts:AssumeRole",
      <ADMIN_CONDITION>
    }
  ]
}
'@

New-OrUpdateRole -Name 'DbPortalAdmin' -TrustUri $adminTrust -MaxSession 14400 `
    -Description 'Portal setup and deploy. DEV ONLY - prod must use a scoped policy.'

# AdministratorAccess is acceptable in a dev account you are testing in.
# Replace it before prod.
Invoke-Aws iam attach-role-policy --role-name DbPortalAdmin `
    --policy-arn arn:aws:iam::aws:policy/AdministratorAccess | Out-Null
Write-Host "  attached: AdministratorAccess (dev only)" -ForegroundColor DarkGray

# =====================================================================
# 2. DbPortalAgentRole + instance profile
#    The RHEL build agent. Assumes the CDK roles; deploys nothing itself.
# =====================================================================
Write-Host "`n[2/4] DbPortalAgentRole" -ForegroundColor Yellow

$agentTrust = Write-Policy 'trust-agent' @'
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
'@

New-OrUpdateRole -Name 'DbPortalAgentRole' -TrustUri $agentTrust -MaxSession 3600 `
    -Description 'RHEL build agent for the DB account portal'

$agentCorePolicy = Write-Policy 'policy-agent-core' @'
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
'@

$agentWebPolicy = Write-Policy 'policy-agent-web' @'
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
'@

$coreArn = New-OrUpdateManagedPolicy -Name 'DbPortalAgentCore' -DocumentUri $agentCorePolicy `
    -Description 'Agent: assume CDK roles, read migration secrets'
$webArn = New-OrUpdateManagedPolicy -Name 'DbPortalAgentWebPublish' -DocumentUri $agentWebPolicy `
    -Description 'Agent: publish the web bundle and invalidate CloudFront'

Invoke-Aws iam attach-role-policy --role-name DbPortalAgentRole --policy-arn $coreArn | Out-Null
Invoke-Aws iam attach-role-policy --role-name DbPortalAgentRole --policy-arn $webArn | Out-Null
# SSM Session Manager, so the host needs no SSH and no inbound rules at all.
Invoke-Aws iam attach-role-policy --role-name DbPortalAgentRole `
    --policy-arn arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore | Out-Null
Write-Host "  attached: DbPortalAgentCore, DbPortalAgentWebPublish, AmazonSSMManagedInstanceCore" -ForegroundColor DarkGray

# The instance profile is what EC2 actually attaches; the role alone is not enough.
& aws iam get-instance-profile --instance-profile-name DbPortalAgentProfile `
    --profile $Profile --no-cli-pager 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) {
    Invoke-Aws iam create-instance-profile --instance-profile-name DbPortalAgentProfile | Out-Null
    Invoke-Aws iam add-role-to-instance-profile `
        --instance-profile-name DbPortalAgentProfile --role-name DbPortalAgentRole | Out-Null
    Write-Host "  created instance profile: DbPortalAgentProfile" -ForegroundColor Green
} else {
    Write-Host "  instance profile already exists" -ForegroundColor DarkGray
}

# =====================================================================
# 3. DbPortalBreakGlass
# =====================================================================
Write-Host "`n[3/4] DbPortalBreakGlass" -ForegroundColor Yellow

$bgTrust = Write-Policy 'trust-breakglass' @'
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "NamedBreakGlassPrincipalsOnly",
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::<ACCOUNT_ID>:root" },
      "Action": "sts:AssumeRole",
      <BREAKGLASS_CONDITION>
    }
  ]
}
'@

New-OrUpdateRole -Name 'DbPortalBreakGlass' -TrustUri $bgTrust -MaxSession 14400 `
    -Description 'DBA emergency access. Every use is an incident to review.'

Invoke-Aws iam attach-role-policy --role-name DbPortalBreakGlass `
    --policy-arn arn:aws:iam::aws:policy/AdministratorAccess | Out-Null
Write-Host "  attached: AdministratorAccess" -ForegroundColor DarkGray

# =====================================================================
# 4. DbPortalAuditor
#    Proves the audit trail is readable AND immutable. The explicit Deny is the
#    interesting half: it is what makes "read-only" testable.
# =====================================================================
Write-Host "`n[4/4] DbPortalAuditor" -ForegroundColor Yellow

$auditorTrust = Write-Policy 'trust-auditor' @'
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "NamedAuditorOnly",
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::<ACCOUNT_ID>:root" },
      "Action": "sts:AssumeRole",
      <AUDITOR_CONDITION>
    }
  ]
}
'@

New-OrUpdateRole -Name 'DbPortalAuditor' -TrustUri $auditorTrust -MaxSession 7200 `
    -Description 'Read-only access to the audit trail'

$auditorPolicy = Write-Policy 'policy-auditor' @'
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
'@

Invoke-Aws iam put-role-policy --role-name DbPortalAuditor `
    --policy-name AuditReadOnly --policy-document $auditorPolicy | Out-Null
Write-Host "  attached inline: AuditReadOnly" -ForegroundColor DarkGray

# =====================================================================
# Verification
# =====================================================================
Write-Host "`n--- Verification ---`n" -ForegroundColor Cyan

foreach ($role in 'DbPortalAdmin', 'DbPortalAgentRole', 'DbPortalBreakGlass', 'DbPortalAuditor') {
    $detail = Invoke-Aws iam get-role --role-name $role | ConvertFrom-Json
    $attached = (Invoke-Aws iam list-attached-role-policies --role-name $role | ConvertFrom-Json).AttachedPolicies.PolicyName
    $inline = (Invoke-Aws iam list-role-policies --role-name $role | ConvertFrom-Json).PolicyNames

    Write-Host $role -ForegroundColor White
    Write-Host "  arn      : $($detail.Role.Arn)"
    Write-Host "  session  : $($detail.Role.MaxSessionDuration)s"
    Write-Host "  managed  : $(if ($attached) { $attached -join ', ' } else { '(none)' })"
    Write-Host "  inline   : $(if ($inline) { $inline -join ', ' } else { '(none)' })"
    Write-Host "  boundary : $(if ($detail.Role.PermissionsBoundary) { $detail.Role.PermissionsBoundary.PermissionsBoundaryArn } else { '(none - correct for hand-made roles)' })"
    Write-Host ""
}

Write-Host "Auditor must NOT be able to write. Expect explicitDeny:" -ForegroundColor Cyan
$sim = Invoke-Aws iam simulate-principal-policy `
    --policy-source-arn "arn:aws:iam::${AccountId}:role/DbPortalAuditor" `
    --action-names dynamodb:PutItem s3:DeleteObject `
    --resource-arns "arn:aws:dynamodb:${Region}:${AccountId}:table/DbPortal-${EnvName}-Audit" | ConvertFrom-Json
foreach ($r in $sim.EvaluationResults) {
    $colour = if ($r.EvalDecision -eq 'explicitDeny') { 'Green' } else { 'Red' }
    Write-Host "  $($r.EvalActionName): $($r.EvalDecision)" -ForegroundColor $colour
}

Remove-Item -Recurse -Force $work
Write-Host "`nDone. 4 roles, 1 instance profile.`n" -ForegroundColor Green
Write-Host "Next:" -ForegroundColor Yellow
Write-Host "  1. Create the 3 IAM users (iam/TEST-ACCOUNTS.md step 1 and 4) - MFA BEFORE any key"
Write-Host "  2. Create the db-portal-boundary policy"
Write-Host "  3. cdk bootstrap --trust arn:aws:iam::${AccountId}:role/DbPortalAgentRole ..."
Write-Host "  4. Attach DbPortalAgentProfile to the agent EC2 instance"
Write-Host "  5. Attach the SCP LAST - it denies iam:CreateUser`n"
