#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    Bulk-creates the corp.local user population from users.csv, places each user in the
    correct department OU, and maps them into their AGDLP Global role group.

.DESCRIPTION
    Reads users.csv (FirstName,LastName,SamAccountName,Department,Title,OU,RoleGroup,Manager),
    creates each enabled user with a UPN of sam@<domain>, a forced password change at next
    logon, and a strong random initial password. Sets department/title/manager and adds the
    user to its GG-* role group. Idempotent: existing users are updated (group membership,
    attributes) rather than recreated.

    Optional -SeedWeaknesses creates the deliberately-vulnerable objects used by the attack
    simulations (documented in Architecture/03-active-directory-design.md):
        W1  svc-sql      standard service account + SPN + weak password (Kerberoasting)
        W2  jlegacy      "Do not require Kerberos pre-authentication" (AS-REP roasting)
        W5  jsmith       weak, sprayable password (Password spraying)
    These are INTENTIONAL and isolated to the lab. Do not seed in any real environment.

.PARAMETER CsvPath
    Path to users.csv. Defaults to the file beside this script.

.PARAMETER SeedWeaknesses
    Also create/flag the intentionally-vulnerable objects for the attack labs.

.EXAMPLE
    .\CreateUsers.ps1
.EXAMPLE
    .\CreateUsers.ps1 -SeedWeaknesses
.NOTES
    Run AFTER CreateOUs.ps1 and CreateGroups.ps1. Run as Tier 0 / Domain Admin.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
param(
    [string]$CsvPath = (Join-Path $PSScriptRoot 'users.csv'),
    [switch]$SeedWeaknesses
)
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

$domain   = Get-ADDomain
$DomainDN = $domain.DistinguishedName
$dnsRoot  = $domain.DNSRoot

function New-StrongPassword {
    # 20 chars from 4 character classes -> meets/exceeds complexity policy.
    $sets = @('ABCDEFGHJKLMNPQRSTUVWXYZ','abcdefghijkmnpqrstuvwxyz','23456789','!@#$%^&*-_=+')
    $pw = ($sets | ForEach-Object { $_[(Get-Random -Max $_.Length)] }) -join ''
    $all = -join $sets
    $pw += -join (1..16 | ForEach-Object { $all[(Get-Random -Max $all.Length)] })
    ($pw.ToCharArray() | Sort-Object { Get-Random }) -join ''
}

$users = Import-Csv -Path $CsvPath
Write-Host "`n=== Creating $($users.Count) users from $CsvPath ===`n" -ForegroundColor Cyan

foreach ($u in $users) {
    $ouDN = "OU=$($u.OU),OU=Users,OU=CORP,$DomainDN"
    $upn  = "$($u.SamAccountName)@$dnsRoot"
    $existing = Get-ADUser -Filter "SamAccountName -eq '$($u.SamAccountName)'" -ErrorAction SilentlyContinue

    if (-not $existing) {
        if ($PSCmdlet.ShouldProcess($u.SamAccountName, 'Create user')) {
            $pw = ConvertTo-SecureString (New-StrongPassword) -AsPlainText -Force
            New-ADUser -Name "$($u.FirstName) $($u.LastName)" `
                -GivenName $u.FirstName -Surname $u.LastName `
                -SamAccountName $u.SamAccountName -UserPrincipalName $upn `
                -DisplayName "$($u.FirstName) $($u.LastName)" `
                -Department $u.Department -Title $u.Title -Company 'Meridian Group' `
                -Path $ouDN -AccountPassword $pw -Enabled $true `
                -ChangePasswordAtLogon $true
            Write-Host "  [+] Created: $($u.SamAccountName)  ($($u.OU))" -ForegroundColor Green
        }
    } else {
        # Idempotent update of placement-independent attributes
        Set-ADUser -Identity $u.SamAccountName -Department $u.Department -Title $u.Title -Company 'Meridian Group'
        Write-Host "  [=] Exists : $($u.SamAccountName) (attributes synced)" -ForegroundColor DarkGray
    }

    # Role-group membership (AGDLP: account -> Global role group)
    if ($u.RoleGroup) {
        $inGroup = Get-ADGroupMember -Identity $u.RoleGroup -ErrorAction SilentlyContinue |
                   Where-Object SamAccountName -eq $u.SamAccountName
        if (-not $inGroup) {
            Add-ADGroupMember -Identity $u.RoleGroup -Members $u.SamAccountName
            Write-Host "      -> added to $($u.RoleGroup)" -ForegroundColor Gray
        }
    }
}

# Managers (second pass so all users exist first)
foreach ($u in $users | Where-Object Manager) {
    if (Get-ADUser -Filter "SamAccountName -eq '$($u.Manager)'" -ErrorAction SilentlyContinue) {
        Set-ADUser -Identity $u.SamAccountName -Manager $u.Manager
    }
}

# ---------------------------------------------------------------------------------------
#  Service accounts (created always; placed in OU=ServiceAccounts, no interactive logon)
# ---------------------------------------------------------------------------------------
$svcOU = "OU=ServiceAccounts,OU=CORP,$DomainDN"
function New-ServiceAccount {
    param($Sam, $Desc, [string]$Password)
    if (Get-ADUser -Filter "SamAccountName -eq '$Sam'" -ErrorAction SilentlyContinue) {
        Write-Host "  [=] Exists : $Sam" -ForegroundColor DarkGray; return
    }
    $pw = ConvertTo-SecureString $Password -AsPlainText -Force
    New-ADUser -Name $Sam -SamAccountName $Sam -UserPrincipalName "$Sam@$dnsRoot" `
        -Description $Desc -Path $svcOU -AccountPassword $pw -Enabled $true `
        -PasswordNeverExpires $true -CannotChangePassword $true
    Write-Host "  [+] Created service account: $Sam" -ForegroundColor Green
}

Write-Host "`n=== Service accounts ===`n" -ForegroundColor Cyan
New-ServiceAccount -Sam 'svc-iis'    -Desc 'IIS app pool (strong pw)'    -Password (New-StrongPassword)
New-ServiceAccount -Sam 'svc-backup' -Desc 'Backup service (strong pw)'  -Password (New-StrongPassword)

# ---------------------------------------------------------------------------------------
#  Intentional weaknesses for the attack labs (opt-in)
# ---------------------------------------------------------------------------------------
if ($SeedWeaknesses) {
    Write-Warning 'Seeding INTENTIONAL weaknesses for attack simulations (lab only).'

    # W1: Kerberoastable service account -> SPN + weak password
    New-ServiceAccount -Sam 'svc-sql' -Desc 'W1: SQL svc (SPN, weak pw) - Kerberoast target' -Password 'Summer2024!'
    if (-not (Get-ADUser svc-sql -Properties servicePrincipalName).servicePrincipalName) {
        Set-ADUser -Identity 'svc-sql' -ServicePrincipalNames @{Add='MSSQLSvc/sql01.corp.local:1433'}
        Write-Host "  [W1] svc-sql SPN registered (Kerberoastable)" -ForegroundColor Yellow
    }

    # W2: AS-REP roastable user -> disable Kerberos pre-authentication
    if (Get-ADUser -Filter "SamAccountName -eq 'jlegacy'" -ErrorAction SilentlyContinue) {
        Set-ADAccountControl -Identity 'jlegacy' -DoesNotRequirePreAuth $true
        Write-Host "  [W2] jlegacy pre-auth disabled (AS-REP roastable)" -ForegroundColor Yellow
    }

    # W5: sprayable weak password on a standard user
    if (Get-ADUser -Filter "SamAccountName -eq 'jsmith'" -ErrorAction SilentlyContinue) {
        Set-ADAccountPassword -Identity 'jsmith' -Reset `
            -NewPassword (ConvertTo-SecureString 'Password123!' -AsPlainText -Force)
        Set-ADUser -Identity 'jsmith' -ChangePasswordAtLogon $false
        Write-Host "  [W5] jsmith set to a weak, sprayable password" -ForegroundColor Yellow
    }
}

Write-Host "`n=== User build complete ===`n" -ForegroundColor Cyan
Write-Host "Validate: Get-ADUser -Filter * -SearchBase 'OU=Users,OU=CORP,$DomainDN' | measure" -ForegroundColor Yellow
