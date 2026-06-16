<#
.SYNOPSIS
    Installs or updates Sysmon with the lab configuration. Designed to run as a computer startup
    script (GPO) so every host stays on the current config.

.DESCRIPTION
    Copies sysmon64.exe + the config from a central share, then installs (if absent) or updates
    (-c) the running configuration. Idempotent and fast on subsequent boots.

.PARAMETER Source
    UNC path to the folder holding sysmon64.exe and sysmon-config.xml.

.EXAMPLE
    .\Deploy-Sysmon.ps1 -Source \\FS01\Software\Sysmon
.NOTES
    Deploy via GPO: Computer Config > Policies > Windows Settings > Scripts > Startup.
    Runs as SYSTEM at boot; -accepteula required on first install.
#>
[CmdletBinding()]
param(
    [string]$Source = '\\FS01\Software\Sysmon'
)
$ErrorActionPreference = 'Stop'

$local = "$env:ProgramData\Sysmon"
$exe   = Join-Path $local 'sysmon64.exe'
$cfg   = Join-Path $local 'sysmon-config.xml'

# Stage binaries/config locally
New-Item -ItemType Directory -Force -Path $local | Out-Null
Copy-Item (Join-Path $Source 'sysmon64.exe')      $exe -Force
Copy-Item (Join-Path $Source 'sysmon-config.xml') $cfg -Force

$svc = Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue
if (-not $svc) {
    Write-Host "Installing Sysmon..."
    & $exe -accepteula -i $cfg
} else {
    Write-Host "Updating Sysmon config..."
    & $exe -c $cfg
}

# Sanity check
if (Get-Service Sysmon64 -ErrorAction SilentlyContinue | Where-Object Status -eq 'Running') {
    Write-Host "Sysmon running with current config." -ForegroundColor Green
} else {
    Write-Warning "Sysmon not running after deployment - investigate."
    exit 1
}
