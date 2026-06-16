#Requires -Modules ActiveDirectory, GroupPolicy
<#
.SYNOPSIS
    Orchestrator: builds the entire corp.local directory in the correct order by calling the
    PowerShell build scripts. Convenience wrapper so the lab can be (re)built with one command.

.DESCRIPTION
    Runs, in order: CreateOUs -> CreateGroups -> CreateUsers -> Deploy-GPOs. Each underlying script
    is idempotent, so this is safe to re-run. Use -SeedWeaknesses to include the attack-lab targets.

.PARAMETER SeedWeaknesses
    Pass through to CreateUsers.ps1 to create the intentional attack-simulation weaknesses (lab only).

.EXAMPLE
    .\Install-Lab.ps1 -SeedWeaknesses
.NOTES
    Run from MGMT01 as a Domain Admin. Assumes the forest/DC already exist.
#>
[CmdletBinding(SupportsShouldProcess)]
param([switch]$SeedWeaknesses)
$ErrorActionPreference = 'Stop'

$ps = Join-Path (Split-Path $PSScriptRoot -Parent) 'PowerShell'
$steps = @(
    @{ Name = 'OUs';    Script = 'CreateOUs.ps1';    Args = @{} }
    @{ Name = 'Groups'; Script = 'CreateGroups.ps1'; Args = @{} }
    @{ Name = 'Users';  Script = 'CreateUsers.ps1';  Args = @{ SeedWeaknesses = $SeedWeaknesses } }
    @{ Name = 'GPOs';   Script = 'Deploy-GPOs.ps1';  Args = @{} }
)

Write-Host "`n##### Building corp.local lab #####`n" -ForegroundColor White
foreach ($s in $steps) {
    $path = Join-Path $ps $s.Script
    if (-not (Test-Path $path)) { throw "Missing script: $path" }
    Write-Host ">>> [$($s.Name)] $($s.Script)" -ForegroundColor Cyan
    if ($PSCmdlet.ShouldProcess($s.Script, 'Run build step')) {
        $splat = $s.Args
        & $path @splat *>&1 | Out-Host
    }
}
Write-Host "`n##### Build complete. Next: deploy Sysmon (Deploy-Sysmon.ps1), WEF/Wazuh, then run simulations. #####`n" -ForegroundColor Green
