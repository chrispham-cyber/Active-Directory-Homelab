#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    Creates the AGDLP security groups (Global role groups + Domain Local resource groups)
    and performs the Global -> Domain Local nesting.

.DESCRIPTION
    Implements the RBAC model from Architecture/05-rbac-model.md:
      * GG-*  Global groups  = roles / departments (the "who")    -> OU=Roles
      * DL-*  Domain Local   = resources / permissions (the "what") -> OU=Resources
    Then nests each Global role group into the appropriate Domain Local resource group
    (A -> G -> DL -> P). Permissions to resources are assigned ONLY to DL-* groups
    (done at the resource via Set-Acl / Restricted Groups, not here).

    Idempotent: existing groups are skipped; existing memberships are not duplicated.

.EXAMPLE
    .\CreateGroups.ps1
.NOTES
    Run AFTER CreateOUs.ps1. Run as Tier 0 / Domain Admin.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
param(
    [string]$DomainDN = (Get-ADDomain).DistinguishedName
)
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

$rolesOU     = "OU=Roles,OU=Groups,OU=CORP,$DomainDN"
$resourcesOU = "OU=Resources,OU=Groups,OU=CORP,$DomainDN"

# --- Global role groups (the "who") --------------------------------------------------
$globalGroups = @(
    @{ Name='GG-Executives';            Desc='Executive staff' }
    @{ Name='GG-Finance-Users';         Desc='Finance department' }
    @{ Name='GG-HR-Users';              Desc='Human Resources department' }
    @{ Name='GG-IT-Staff';              Desc='IT generalists' }
    @{ Name='GG-Developers';            Desc='Software developers' }
    @{ Name='GG-HelpDesk';              Desc='Tier 2 helpdesk technicians' }
    @{ Name='GG-HelpDesk-PwReset';      Desc='Delegated password reset on OU=Users' }
    @{ Name='GG-T1-ServerAdmins';       Desc='Tier 1 server administrators' }
    @{ Name='GG-T2-WorkstationAdmins';  Desc='Tier 2 workstation administrators' }
)

# --- Domain Local resource groups (the "what") ---------------------------------------
$domainLocalGroups = @(
    @{ Name='DL-Finance-Share-RW';  Desc='Modify on \\FS01\Finance' }
    @{ Name='DL-Finance-Share-RO';  Desc='Read on \\FS01\Finance' }
    @{ Name='DL-HR-Share-RW';       Desc='Modify on \\FS01\HR' }
    @{ Name='DL-HR-Share-RO';       Desc='Read on \\FS01\HR' }
    @{ Name='DL-Dept-Public-RW';    Desc='Modify on \\FS01\Public' }
    @{ Name='DL-Apps-Deploy-RO';    Desc='Read on \\FS01\Software' }
    @{ Name='DL-FS01-LocalAdmins';  Desc='Local Administrators on FS01 (Restricted Groups)' }
    @{ Name='DL-WKS-LocalAdmins';   Desc='Local Administrators on workstations (Restricted Groups)' }
    @{ Name='DL-RDP-Servers';       Desc='Allow log on through RDS on Tier 1 servers' }
)

# --- AGDLP nesting map: Global role  ->  Domain Local resource(s) ---------------------
$nesting = @{
    'GG-Finance-Users'        = @('DL-Finance-Share-RW','DL-Dept-Public-RW')
    'GG-HR-Users'             = @('DL-HR-Share-RW','DL-Dept-Public-RW')
    'GG-Executives'           = @('DL-Finance-Share-RO','DL-HR-Share-RO','DL-Dept-Public-RW')
    'GG-Developers'           = @('DL-Apps-Deploy-RO','DL-Dept-Public-RW')
    'GG-IT-Staff'             = @('DL-Dept-Public-RW')
    'GG-T1-ServerAdmins'      = @('DL-FS01-LocalAdmins','DL-RDP-Servers')
    'GG-T2-WorkstationAdmins' = @('DL-WKS-LocalAdmins')
}

function New-LabGroup {
    param($Name, $Desc, $Path, [ValidateSet('Global','DomainLocal')]$Scope)
    if (Get-ADGroup -Filter "Name -eq '$Name'" -ErrorAction SilentlyContinue) {
        Write-Host "  [=] Exists : $Name" -ForegroundColor DarkGray; return
    }
    if ($PSCmdlet.ShouldProcess($Name, "Create $Scope group")) {
        New-ADGroup -Name $Name -GroupScope $Scope -GroupCategory Security `
            -Path $Path -Description $Desc
        Write-Host "  [+] Created: $Name ($Scope)" -ForegroundColor Green
    }
}

Write-Host "`n=== Creating Global role groups ===`n" -ForegroundColor Cyan
foreach ($g in $globalGroups)      { New-LabGroup @g -Path $rolesOU     -Scope Global }

Write-Host "`n=== Creating Domain Local resource groups ===`n" -ForegroundColor Cyan
foreach ($g in $domainLocalGroups) { New-LabGroup @g -Path $resourcesOU -Scope DomainLocal }

Write-Host "`n=== Applying AGDLP nesting (Global -> Domain Local) ===`n" -ForegroundColor Cyan
foreach ($global in $nesting.Keys) {
    foreach ($dl in $nesting[$global]) {
        $already = Get-ADGroupMember -Identity $dl -ErrorAction SilentlyContinue |
                   Where-Object { $_.Name -eq $global }
        if ($already) {
            Write-Host "  [=] $global already in $dl" -ForegroundColor DarkGray
        } elseif ($PSCmdlet.ShouldProcess("$global -> $dl", 'Nest group')) {
            Add-ADGroupMember -Identity $dl -Members $global
            Write-Host "  [+] $global -> $dl" -ForegroundColor Green
        }
    }
}

Write-Host "`n=== Group build complete ===`n" -ForegroundColor Cyan
Write-Host "Next: run .\CreateUsers.ps1 (places users into GG-* role groups)" -ForegroundColor Yellow
