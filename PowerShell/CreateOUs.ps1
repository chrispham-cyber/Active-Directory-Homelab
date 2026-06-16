#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    Builds the tiered Organizational Unit structure for the corp.local enterprise lab.

.DESCRIPTION
    Creates the full OU tree (Admin/Tier0-2, Users by department, Groups, Servers,
    Workstations, ServiceAccounts, Staging), enables accidental-deletion protection,
    blocks GPO inheritance on the Tier 0 admin OU, and redirects the default computer
    and user containers to OU=Staging so new objects are quarantined until placed.

    The script is IDEMPOTENT: re-running it will not create duplicates or error on
    existing OUs. Safe to run repeatedly while building/iterating on the lab.

.PARAMETER DomainDN
    The distinguished name of the domain root. Defaults to the current domain.

.PARAMETER WhatIf
    Standard PowerShell -WhatIf is supported via SupportsShouldProcess.

.EXAMPLE
    .\CreateOUs.ps1
    Builds the OU tree in the current domain.

.EXAMPLE
    .\CreateOUs.ps1 -WhatIf
    Shows what would be created without making changes.

.NOTES
    Author : AD Enterprise Homelab
    Run as : a Tier 0 / Domain Admin from MGMT01 (RSAT) or a DC.
    Order  : Run FIRST, before CreateGroups.ps1 and CreateUsers.ps1.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
param(
    [string]$DomainDN = (Get-ADDomain).DistinguishedName
)

$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

# --- OU tree definition (parent-relative paths under the domain root) -----------------
# Order matters: parents must precede children.
$ouTree = @(
    'OU=CORP'
    'OU=Admin,OU=CORP'
    'OU=Tier0,OU=Admin,OU=CORP'
    'OU=Tier1,OU=Admin,OU=CORP'
    'OU=Tier2,OU=Admin,OU=CORP'
    'OU=Users,OU=CORP'
    'OU=Executives,OU=Users,OU=CORP'
    'OU=Finance,OU=Users,OU=CORP'
    'OU=HR,OU=Users,OU=CORP'
    'OU=IT,OU=Users,OU=CORP'
    'OU=Developers,OU=Users,OU=CORP'
    'OU=HelpDesk,OU=Users,OU=CORP'
    'OU=Groups,OU=CORP'
    'OU=Roles,OU=Groups,OU=CORP'
    'OU=Resources,OU=Groups,OU=CORP'
    'OU=Servers,OU=CORP'
    'OU=Workstations,OU=CORP'
    'OU=ServiceAccounts,OU=CORP'
    'OU=Staging,OU=CORP'
)

function New-LabOU {
    param([string]$RelativePath, [string]$DomainDN)

    $fullDN = "$RelativePath,$DomainDN"
    # Derive name + parent from the relative path
    $name   = ($RelativePath -split ',')[0] -replace '^OU='
    $parent = ($RelativePath -split ',', 2)[1]
    $parentDN = if ($parent) { "$parent,$DomainDN" } else { $DomainDN }

    if (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$fullDN'" -ErrorAction SilentlyContinue) {
        Write-Host "  [=] Exists : $fullDN" -ForegroundColor DarkGray
        return
    }

    if ($PSCmdlet.ShouldProcess($fullDN, 'Create OU')) {
        New-ADOrganizationalUnit -Name $name -Path $parentDN `
            -ProtectedFromAccidentalDeletion $true
        Write-Host "  [+] Created: $fullDN" -ForegroundColor Green
    }
}

Write-Host "`n=== Building tiered OU structure in $DomainDN ===`n" -ForegroundColor Cyan
foreach ($ou in $ouTree) { New-LabOU -RelativePath $ou -DomainDN $DomainDN }

# --- Block GPO inheritance on the Tier 0 admin OU ------------------------------------
# Tier 0 must only receive explicitly-linked, hardened policy.
$tier0DN = "OU=Tier0,OU=Admin,OU=CORP,$DomainDN"
if ($PSCmdlet.ShouldProcess($tier0DN, 'Block GPO inheritance')) {
    try {
        Set-GPInheritance -Target $tier0DN -IsBlocked Yes | Out-Null
        Write-Host "`n  [+] Inheritance blocked on Tier0 admin OU" -ForegroundColor Green
    } catch {
        Write-Warning "  Could not set inheritance (GroupPolicy module required): $($_.Exception.Message)"
    }
}

# --- Redirect default Computers/Users containers to Staging --------------------------
# New objects land in a quarantined OU instead of the un-GPO-able default containers.
$stagingDN = "OU=Staging,OU=CORP,$DomainDN"
if ($PSCmdlet.ShouldProcess('Default containers', "Redirect to $stagingDN")) {
    & redircmp.exe $stagingDN  2>&1 | Out-Null
    & redirusr.exe $stagingDN  2>&1 | Out-Null
    Write-Host "  [+] redircmp/redirusr -> $stagingDN" -ForegroundColor Green
}

Write-Host "`n=== OU build complete ===`n" -ForegroundColor Cyan
Write-Host "Next: run .\CreateGroups.ps1 then .\CreateUsers.ps1" -ForegroundColor Yellow
