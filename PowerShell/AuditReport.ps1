#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    Active Directory security audit report. Surfaces the findings a blue-teamer / IAM
    analyst reviews: privileged group membership, Kerberoastable & AS-REP-roastable
    accounts, stale & risky accounts, password policy, and KRBTGT age.

.DESCRIPTION
    Read-only. Each section maps to a real attack/hygiene concern and (where relevant)
    to a detection in Detection-Rules/. Output is a colour-coded console summary plus an
    HTML report. Intended to be scheduled weekly and diffed over time.

.PARAMETER StaleDays
    Days of inactivity before an enabled account is flagged stale. Default 90.

.PARAMETER ReportPath
    HTML report path. Default .\Reports\SecurityAudit-<date>.html

.EXAMPLE
    .\AuditReport.ps1
.NOTES
    Read-only. Run as a user able to read AD (a Tier 1 admin is sufficient).
#>
[CmdletBinding()]
param(
    [int]$StaleDays = 90,
    [string]$ReportPath = (Join-Path $PSScriptRoot "..\Reports\SecurityAudit-$(Get-Date -f yyyyMMdd-HHmm).html")
)
$ErrorActionPreference = 'Continue'
Import-Module ActiveDirectory

$findings = [System.Collections.Generic.List[object]]::new()
function Add-Finding { param($Category,$Severity,$Object,$Detail)
    $findings.Add([pscustomobject]@{ Category=$Category; Severity=$Severity; Object=$Object; Detail=$Detail })
}
function Show-Section { param($Title) Write-Host "`n=== $Title ===" -ForegroundColor Cyan }

$domain = Get-ADDomain
Write-Host "`n##### AD SECURITY AUDIT : $($domain.DNSRoot) : $(Get-Date) #####" -ForegroundColor White

# --- 1. Privileged group membership ---
Show-Section 'Privileged group membership'
$privGroups = 'Domain Admins','Enterprise Admins','Schema Admins','Administrators',
              'Account Operators','Backup Operators','Server Operators','Print Operators'
foreach ($g in $privGroups) {
    $grp = Get-ADGroup -Filter "Name -eq '$g'" -ErrorAction SilentlyContinue
    if (-not $grp) { continue }
    $members = Get-ADGroupMember -Identity $grp -Recursive -ErrorAction SilentlyContinue
    $sev = if ($g -in 'Domain Admins','Enterprise Admins','Schema Admins' -and $members.Count -gt 2) {'HIGH'}
           elseif ($members.Count -gt 0 -and $g -in 'Account Operators','Server Operators') {'MEDIUM'} else {'INFO'}
    Add-Finding 'PrivilegedGroups' $sev $g "$($members.Count) member(s): $(($members.SamAccountName) -join ', ')"
    Write-Host ("  {0,-20} {1} member(s)" -f $g, $members.Count) -ForegroundColor Gray
}

# --- 2. Kerberoastable accounts (user objects with SPN) ---
Show-Section 'Kerberoastable accounts (SPN on user objects)  [DET-0005]'
$spnUsers = Get-ADUser -Filter "ServicePrincipalName -like '*'" -Properties ServicePrincipalName,PasswordLastSet,msDS-SupportedEncryptionTypes
foreach ($u in $spnUsers) {
    $enc = $u.'msDS-SupportedEncryptionTypes'
    $aesOnly = $enc -band 0x18   # 0x8 AES128 + 0x10 AES256
    $sev = if (-not $aesOnly) {'HIGH'} else {'MEDIUM'}
    $detail = "SPN=$($u.ServicePrincipalName -join ';'); PwLastSet=$($u.PasswordLastSet); AES-only=$([bool]$aesOnly)"
    Add-Finding 'Kerberoastable' $sev $u.SamAccountName $detail
    Write-Host ("  {0,-16} {1}" -f $u.SamAccountName, $detail) -ForegroundColor Yellow
}
if (-not $spnUsers) { Write-Host '  none' -ForegroundColor Green }

# --- 3. AS-REP roastable accounts (pre-auth not required) ---
Show-Section 'AS-REP roastable accounts (DoesNotRequirePreAuth)  [DET-0006]'
$asrep = Get-ADUser -Filter "DoesNotRequirePreAuth -eq \$true" -Properties DoesNotRequirePreAuth
foreach ($u in $asrep) {
    Add-Finding 'ASREPRoastable' 'HIGH' $u.SamAccountName 'Kerberos pre-authentication disabled'
    Write-Host "  $($u.SamAccountName)  pre-auth disabled" -ForegroundColor Yellow
}
if (-not $asrep) { Write-Host '  none' -ForegroundColor Green }

# --- 4. Stale enabled accounts ---
Show-Section "Stale enabled accounts (no logon > $StaleDays days)"
$cutoff = (Get-Date).AddDays(-$StaleDays)
$stale = Get-ADUser -Filter {Enabled -eq $true} -Properties LastLogonTimestamp |
         Where-Object { $_.LastLogonTimestamp -and ([DateTime]::FromFileTime($_.LastLogonTimestamp) -lt $cutoff) }
foreach ($u in $stale) {
    $last = [DateTime]::FromFileTime($u.LastLogonTimestamp)
    Add-Finding 'StaleAccounts' 'MEDIUM' $u.SamAccountName "Last logon $($last.ToString('yyyy-MM-dd'))"
}
Write-Host "  $($stale.Count) stale account(s)" -ForegroundColor $(if($stale){'Yellow'}else{'Green'})

# --- 5. Risky account flags ---
Show-Section 'Risky account flags'
$pwNeverExp = Get-ADUser -Filter "PasswordNeverExpires -eq \$true -and Enabled -eq \$true" -Properties PasswordNeverExpires
foreach ($u in $pwNeverExp) { Add-Finding 'PwNeverExpires' 'LOW' $u.SamAccountName 'PasswordNeverExpires (acceptable only for vetted svc accounts)' }
$pwNotReq = Get-ADUser -Filter "PasswordNotRequired -eq \$true" -Properties PasswordNotRequired
foreach ($u in $pwNotReq) { Add-Finding 'PwNotRequired' 'HIGH' $u.SamAccountName 'PASSWD_NOTREQD set' }
$trustedDeleg = Get-ADUser -Filter "TrustedForDelegation -eq \$true" -Properties TrustedForDelegation
foreach ($u in $trustedDeleg) { Add-Finding 'UnconstrainedDelegation' 'HIGH' $u.SamAccountName 'Trusted for (unconstrained) delegation' }
Write-Host ("  PwNeverExpires={0}  PwNotReq={1}  UnconstrainedDeleg={2}" -f $pwNeverExp.Count,$pwNotReq.Count,$trustedDeleg.Count) -ForegroundColor Gray

# --- 6. adminCount=1 orphans (former privileged accounts with broken inheritance) ---
Show-Section 'adminCount=1 objects (SDProp footprint)'
$adminCount = Get-ADUser -Filter "adminCount -eq 1" -Properties adminCount,MemberOf
foreach ($u in $adminCount) {
    Add-Finding 'AdminCount' 'LOW' $u.SamAccountName "adminCount=1; current groups: $(($u.MemberOf | ForEach-Object {($_ -split ',')[0] -replace 'CN='}) -join ', ')"
}
Write-Host "  $($adminCount.Count) object(s) with adminCount=1" -ForegroundColor Gray

# --- 7. Password policy ---
Show-Section 'Default domain password policy'
$pp = Get-ADDefaultDomainPasswordPolicy
$ppOk = $pp.MinPasswordLength -ge 14 -and $pp.ComplexityEnabled
Add-Finding 'PasswordPolicy' $(if($ppOk){'INFO'}else{'HIGH'}) 'Default Domain' `
    "MinLen=$($pp.MinPasswordLength); Complexity=$($pp.ComplexityEnabled); History=$($pp.PasswordHistoryCount); Lockout=$($pp.LockoutThreshold)/$($pp.LockoutDuration.Minutes)min"
Write-Host "  MinLen=$($pp.MinPasswordLength) Complexity=$($pp.ComplexityEnabled) Lockout=$($pp.LockoutThreshold)" -ForegroundColor Gray
Get-ADFineGrainedPasswordPolicy -Filter * | ForEach-Object {
    Add-Finding 'PasswordPolicy' 'INFO' $_.Name "PSO MinLen=$($_.MinPasswordLength) AppliesTo=$($_.AppliesTo.Count) principals"
}

# --- 8. KRBTGT password age (Golden Ticket hygiene) ---
Show-Section 'KRBTGT password age'
$krbtgt = Get-ADUser krbtgt -Properties PasswordLastSet
$age = (New-TimeSpan -Start $krbtgt.PasswordLastSet -End (Get-Date)).Days
$sev = if ($age -gt 180) {'MEDIUM'} else {'INFO'}
Add-Finding 'KRBTGT' $sev 'krbtgt' "Password age $age days (rotate periodically; twice on suspected Golden Ticket)"
Write-Host "  KRBTGT password age: $age days" -ForegroundColor $(if($age -gt 180){'Yellow'}else{'Green'})

# --- Report ---
$bySev = $findings | Group-Object Severity | ForEach-Object { "$($_.Name)=$($_.Count)" }
Write-Host "`n##### Findings by severity: $($bySev -join '  ') #####" -ForegroundColor White
$head = @"
<style>body{font-family:Segoe UI,Arial;margin:24px}h1{color:#1a2b4a}
table{border-collapse:collapse;width:100%}th,td{border:1px solid #ccc;padding:6px 10px;text-align:left;vertical-align:top}
th{background:#1a2b4a;color:#fff}.HIGH{color:#c00;font-weight:bold}.MEDIUM{color:#b80}.LOW{color:#888}.INFO{color:#444}</style>
"@
$pre = "<h1>AD Security Audit &mdash; $($domain.DNSRoot)</h1><p>Generated $(Get-Date) &middot; $($bySev -join ' &middot; ')</p>"
$null = New-Item -ItemType Directory -Force -Path (Split-Path $ReportPath)
($findings | Sort-Object @{e={switch($_.Severity){'HIGH'{0}'MEDIUM'{1}'LOW'{2}default{3}}}} |
    ConvertTo-Html -Head $head -PreContent $pre -Property Severity,Category,Object,Detail) `
    -replace '<td>HIGH</td>','<td class="HIGH">HIGH</td>' `
    -replace '<td>MEDIUM</td>','<td class="MEDIUM">MEDIUM</td>' `
    -replace '<td>LOW</td>','<td class="LOW">LOW</td>' `
    -replace '<td>INFO</td>','<td class="INFO">INFO</td>' | Set-Content $ReportPath
Write-Host "Report: $ReportPath`n" -ForegroundColor Green
