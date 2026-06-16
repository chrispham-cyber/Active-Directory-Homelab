#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Registers weekly scheduled tasks on MGMT01 to run the AD health check and security audit, so the
    HTML reports in Reports/ are produced and diffable over time without manual effort.

.DESCRIPTION
    Creates two scheduled tasks running as a (g)MSA or service account with read access to AD:
      * CORP-AD-HealthCheck   - Monday 06:00  -> HealthCheck.ps1
      * CORP-AD-SecurityAudit - Monday 06:30  -> AuditReport.ps1
    Both scripts are read-only. Re-running this script updates the tasks idempotently.

.PARAMETER RunAsUser
    Account to run the tasks under (recommend a gMSA, e.g. 'CORP\svc-audit$').

.EXAMPLE
    .\Register-ScheduledAudits.ps1 -RunAsUser 'CORP\svc-audit$'
.NOTES
    Run as Administrator on MGMT01. Reports land in ..\Reports\.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$RunAsUser = "$env:USERDOMAIN\$env:USERNAME"
)
$ErrorActionPreference = 'Stop'

$psDir   = Join-Path (Split-Path $PSScriptRoot -Parent) 'PowerShell'
$pwsh    = (Get-Command powershell.exe).Source

$tasks = @(
    @{ Name = 'CORP-AD-HealthCheck';   Script = 'HealthCheck.ps1'; Time = '06:00' }
    @{ Name = 'CORP-AD-SecurityAudit'; Script = 'AuditReport.ps1'; Time = '06:30' }
)

foreach ($t in $tasks) {
    $script = Join-Path $psDir $t.Script
    if (-not (Test-Path $script)) { Write-Warning "Missing $script"; continue }

    $action  = New-ScheduledTaskAction  -Execute $pwsh `
                 -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$script`""
    $trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Monday -At $t.Time
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -RunOnlyIfNetworkAvailable `
                 -ExecutionTimeLimit (New-TimeSpan -Hours 1)
    $principal = New-ScheduledTaskPrincipal -UserId $RunAsUser -LogonType Password -RunLevel Highest

    if ($PSCmdlet.ShouldProcess($t.Name, 'Register scheduled task')) {
        Register-ScheduledTask -TaskName $t.Name -Action $action -Trigger $trigger `
            -Settings $settings -Principal $principal -Force | Out-Null
        Write-Host "  [+] $($t.Name) -> $($t.Script) weekly @ $($t.Time)" -ForegroundColor Green
    }
}
Write-Host "`nScheduled audit tasks registered. Reports -> ..\Reports\" -ForegroundColor Cyan
