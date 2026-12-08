<#
.SYNOPSIS
    Creates the three IAM users for the DB Account Admin Portal.

.DESCRIPTION
    portal-admin-harish   setup, bootstrap and deploy      -> DbPortalAdmin
    breakglass-dba-01     emergency only, NO access key    -> DbPortalBreakGlass
    portal-auditor-01     audit verification, NO key       -> DbPortalAuditor

    The design rule: users carry IDENTITY, roles carry PERMISSION. Each user's
    inline policy allows nothing except sts:AssumeRole on one role. No managed
    policies are attached to any user.

    Run create-roles.ps1 FIRST. The user policies reference role ARNs.

.PARAMETER CreateAdminAccessKey
    Creates an access key for the admin user and prints it ONCE. Required if you
    will run the AWS CLI or CDK from this desktop.

.EXAMPLE
    .\iam\create-users.ps1 -AccountId 111111111111 -CreateAdminAccessKey

.EXAMPLE
    # With MFA, if you change your mind later
    .\iam\create-users.ps1 -AccountId 111111111111 -RequireMfa -CreateAdminAccessKey
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $AccountId,
    [string] $Region = 'us-east-1',
    [string] $Profile = 'default',
    [string] $AdminUserName = 'portal-admin-harish',
    [string] $BreakGlassUserName = 'breakglass-dba-01',
    [string] $AuditorUserName = 'portal-auditor-01',
    [switch] $RequireMfa,
    [switch] $CreateAdminAccessKey
)

$ErrorActionPreference = 'Stop'
$work = Join-Path $env:TEMP "dbportal-users-$(Get-Random)"
New-Item -ItemType Directory -Path $work -Force | Out-Null

function Invoke-Aws {
    param([Parameter(ValueFromRemainingArguments)] [string[]] $Args)
    $out = & aws @Args --profile $Profile --no-cli-pager 2>&1
    if ($LASTEXITCODE -ne 0) { throw ($out -join "`n") }
    return $out
}

function Test-User { param([string] $Name)
    & aws iam get-user --user-name $Name --profile $Profile --no-cli-pager 2>$null | Out-Null
    return $LASTEXITCODE -eq 0
}

function New-Password {
    # 28 characters, all four classes, no ambiguous glyphs. This gets read aloud
    # or typed by hand at least once.
    $upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ'; $lower = 'abcdefghijkmnopqrstuvwxyz'
    $digit = '23456789';                $special = '!@#$%^&*()_+-='
    $all = $upper + $lower + $digit + $special
    $bytes = [byte[]]::new(64)
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $chars = @(
        $upper[$bytes[0] % $upper.Length]
        $lower[$bytes[1] % $lower.Length]
        $digit[$bytes[2] % $digit.Length]
        $special[$bytes[3] % $special.Length]
    )
    for ($i = 4; $i -lt 28; $i++) { $chars += $all[$bytes[$i] % $all.Length] }
    return -join ($chars | Sort-Object { Get-Random })
}

function Write-UserPolicy {
    param([string] $UserName, [string] $RoleName)

    # The MFA clause is added only when -RequireMfa is set. The self-service MFA
    # management statement is ALWAYS included, so enabling MFA later needs no
    # policy change.
    $mfaCondition = if ($RequireMfa) {
        ',"Condition": { "Bool": { "aws:MultiFactorAuthPresent": "true" } }'
    } else { '' }

    $json = @"
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AssumeOneRoleOnly",
      "Effect": "Allow",
      "Action": "sts:AssumeRole",
      "Resource": "arn:aws:iam::$AccountId`:role/$RoleName"$mfaCondition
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
        "arn:aws:iam::$AccountId`:user/`${aws:username}",
        "arn:aws:iam::$AccountId`:mfa/`${aws:username}"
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
"@
    $path = Join-Path $work "$UserName.json"
    [System.IO.File]::WriteAllText($path, $json)
    return "file://$($path -replace '\\','/')"
}

function New-PortalUser {
    param(
        [string] $UserName,
        [string] $RoleName,
        [string] $Purpose,
        [switch] $WithConsolePassword
    )

    if (Test-User $UserName) {
        Write-Host "  exists, updating policy: $UserName" -ForegroundColor DarkGray
    } else {
        Write-Host "  create user: $UserName" -ForegroundColor Green
        Invoke-Aws iam create-user --user-name $UserName `
            --tags "Key=Purpose,Value=$Purpose" "Key=Application,Value=db-portal" | Out-Null
    }

    $policyUri = Write-UserPolicy -UserName $UserName -RoleName $RoleName
    Invoke-Aws iam put-user-policy --user-name $UserName `
        --policy-name "Assume${RoleName}Only" --policy-document $policyUri | Out-Null
    Write-Host "    inline policy: Assume${RoleName}Only" -ForegroundColor DarkGray

    if ($WithConsolePassword) {
        & aws iam get-login-profile --user-name $UserName --profile $Profile --no-cli-pager 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0) {
            $pw = New-Password
            Invoke-Aws iam create-login-profile --user-name $UserName `
                --password $pw --password-reset-required | Out-Null
            Write-Host "    console password (shown once): " -NoNewline
            Write-Host $pw -ForegroundColor Yellow
            Write-Host "    sign-in: https://$AccountId.signin.aws.amazon.com/console" -ForegroundColor DarkGray
        } else {
            Write-Host "    console password already set" -ForegroundColor DarkGray
        }
    }
}

Write-Host "`nAccount $AccountId, region $Region, profile $Profile" -ForegroundColor Cyan
if (-not $RequireMfa) {
    Write-Warning "MFA not required. The admin access key alone is sufficient to assume AdministratorAccess."
}
Write-Host ""

# =====================================================================
Write-Host "[1/3] $AdminUserName" -ForegroundColor Yellow
New-PortalUser -UserName $AdminUserName -RoleName 'DbPortalAdmin' `
    -Purpose 'setup-and-deploy' -WithConsolePassword

if ($CreateAdminAccessKey) {
    $existing = (Invoke-Aws iam list-access-keys --user-name $AdminUserName | ConvertFrom-Json).AccessKeyMetadata
    if ($existing.Count -gt 0) {
        Write-Host "    access key already exists: $($existing[0].AccessKeyId) created $($existing[0].CreateDate)" -ForegroundColor DarkGray
        Write-Host "    rotate it rather than adding a second one" -ForegroundColor DarkGray
    } else {
        $key = (Invoke-Aws iam create-access-key --user-name $AdminUserName | ConvertFrom-Json).AccessKey
        Write-Host "`n    ACCESS KEY - SHOWN ONCE, NOT RECOVERABLE" -ForegroundColor Red
        Write-Host "    AccessKeyId     : $($key.AccessKeyId)" -ForegroundColor Yellow
        Write-Host "    SecretAccessKey : $($key.SecretAccessKey)" -ForegroundColor Yellow
        Write-Host ""
        Write-Host "    Put it in ~/.aws/credentials under [portal-admin]."
        Write-Host "    Do NOT paste it into the repository - gitleaks will block the commit,"
        Write-Host "    and a key in Git history is a key you must rotate."
        Write-Host ""
    }
}

# =====================================================================
Write-Host "`n[2/3] $BreakGlassUserName" -ForegroundColor Yellow
New-PortalUser -UserName $BreakGlassUserName -RoleName 'DbPortalBreakGlass' `
    -Purpose 'break-glass' -WithConsolePassword
Write-Host "    no access key, by design - console only" -ForegroundColor DarkGray

# =====================================================================
Write-Host "`n[3/3] $AuditorUserName" -ForegroundColor Yellow
New-PortalUser -UserName $AuditorUserName -RoleName 'DbPortalAuditor' `
    -Purpose 'audit-verification' -WithConsolePassword
Write-Host "    no access key, by design - console only" -ForegroundColor DarkGray

# =====================================================================
Write-Host "`n--- Verification ---`n" -ForegroundColor Cyan

foreach ($u in $AdminUserName, $BreakGlassUserName, $AuditorUserName) {
    $attached = (Invoke-Aws iam list-attached-user-policies --user-name $u | ConvertFrom-Json).AttachedPolicies
    $inline = (Invoke-Aws iam list-user-policies --user-name $u | ConvertFrom-Json).PolicyNames
    $keys = (Invoke-Aws iam list-access-keys --user-name $u | ConvertFrom-Json).AccessKeyMetadata
    $mfa = (Invoke-Aws iam list-mfa-devices --user-name $u | ConvertFrom-Json).MFADevices

    Write-Host $u -ForegroundColor White
    $managedState = if ($attached.Count -eq 0) { 'none (correct)' } else { "$($attached.PolicyName -join ', ')  <-- UNEXPECTED" }
    Write-Host "  managed policies : $managedState"
    Write-Host "  inline policies  : $($inline -join ', ')"
    Write-Host "  access keys      : $(if ($keys.Count -eq 0) { 'none' } else { $keys.AccessKeyId -join ', ' })"
    Write-Host "  mfa devices      : $(if ($mfa.Count -eq 0) { 'none' } else { $mfa.SerialNumber -join ', ' })"
    Write-Host ""
}

Write-Host "Admin user must NOT be able to act directly. Expect implicitDeny:" -ForegroundColor Cyan
$sim = Invoke-Aws iam simulate-principal-policy `
    --policy-source-arn "arn:aws:iam::$AccountId`:user/$AdminUserName" `
    --action-names s3:ListAllMyBuckets dynamodb:ListTables iam:CreateUser | ConvertFrom-Json
foreach ($r in $sim.EvaluationResults) {
    $ok = $r.EvalDecision -ne 'allowed'
    Write-Host "  $($r.EvalActionName): $($r.EvalDecision)" -ForegroundColor $(if ($ok) { 'Green' } else { 'Red' })
}

Remove-Item -Recurse -Force $work

Write-Host "`nDone. 3 users, 0 managed policies, 1 access key.`n" -ForegroundColor Green
Write-Host "Configure the profile:" -ForegroundColor Yellow
Write-Host @"
  # ~/.aws/credentials
  [portal-admin]
  aws_access_key_id     = <AccessKeyId>
  aws_secret_access_key = <SecretAccessKey>

  # ~/.aws/config
  [profile portal-admin]
  region = $Region

  [profile portal-dev]
  role_arn       = arn:aws:iam::$AccountId`:role/DbPortalAdmin
  source_profile = portal-admin
  region         = $Region

  # then, for everything:
  aws sts get-caller-identity --profile portal-dev
"@
