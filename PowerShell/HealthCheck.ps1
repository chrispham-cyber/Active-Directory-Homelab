#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    Active Directory health check: DC diagnostics, replication, SYSVOL/NETLOGON, time,
    DNS, FSMO roles, and DC service state. Produces console output and an HTML report.

.DESCRIPTION
    A read-only operational health report suitable for scheduling. Wraps dcdiag and
    repadmin (the canonical Microsoft tools) and adds AD-module checks. Designed to be
    run from MGMT01 against all DCs in the domain.

.PARAMETER ReportPath
    Where to write the HTML report. Defaults to .\Reports\HealthCheck-<date>.html

.EXAMPLE
    .\HealthCheck.ps1
.EXAMPLE
    .\HealthCheck.ps1 -ReportPath C:\Reports\adhealth.html
.NOTES
    Read-only. Safe to schedule (see Automation/Register-ScheduledAudits.ps1).
#>
[CmdletBinding()]
param(
    [string]$ReportPath = (Join-Path $PSScriptRoot "..\Reports\HealthCheck-$(Get-Date -f yyyyMMdd-HHmm).html")
)
$ErrorActionPreference = 'Continue'
Import-Module ActiveDirectory

$results = [System.Collections.Generic.List[object]]::new()
function Add-Result { param($Check,$Target,$Status,$Detail)
    $results.Add([pscustomobject]@{ Check=$Check; Target=$Target; Status=$Status; Detail=$Detail })
    $c = switch ($Status) { 'PASS'{'Green'} 'WARN'{'Yellow'} 'FAIL'{'Red'} default{'Gray'} }
    Write-Host ("  [{0,-4}] {1,-22} {2,-12} {3}" -f $Status,$Check,$Target,$Detail) -ForegroundColor $c
}

$domain = Get-ADDomain
$dcs    = Get-ADDomainController -Filter *
Write-Host "`n=== AD Health Check : $($domain.DNSRoot) : $(Get-Date) ===`n" -ForegroundColor Cyan

# --- FSMO roles ---
Write-Host "[*] FSMO role holders" -ForegroundColor Cyan
Add-Result 'FSMO-PDCe'   $domain.PDCEmulator              'INFO' 'PDC Emulator'
Add-Result 'FSMO-RID'    $domain.RIDMaster                'INFO' 'RID Master'
Add-Result 'FSMO-Infra'  $domain.InfrastructureMaster     'INFO' 'Infrastructure Master'
$forest = Get-ADForest
Add-Result 'FSMO-Schema' $forest.SchemaMaster             'INFO' 'Schema Master'
Add-Result 'FSMO-Naming' $forest.DomainNamingMaster       'INFO' 'Domain Naming Master'

# --- Per-DC checks ---
foreach ($dc in $dcs) {
    $name = $dc.HostName
    Write-Host "`n[*] $name" -ForegroundColor Cyan

    # Reachability
    if (Test-Connection -ComputerName $name -Count 1 -Quiet) {
        Add-Result 'Reachability' $dc.Name 'PASS' 'ICMP reply'
    } else { Add-Result 'Reachability' $dc.Name 'FAIL' 'No ICMP reply'; continue }

    # Critical AD services
    $svcs = 'NTDS','DNS','Netlogon','kdc','w32time'
    foreach ($s in $svcs) {
        $svc = Get-Service -ComputerName $dc.Name -Name $s -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -eq 'Running') { Add-Result "Svc:$s" $dc.Name 'PASS' 'Running' }
        elseif ($svc) { Add-Result "Svc:$s" $dc.Name 'FAIL' $svc.Status }
        else          { Add-Result "Svc:$s" $dc.Name 'WARN' 'Not found' }
    }

    # SYSVOL / NETLOGON shares
    foreach ($share in 'SYSVOL','NETLOGON') {
        if (Test-Path "\\$name\$share") { Add-Result "Share:$share" $dc.Name 'PASS' 'Accessible' }
        else { Add-Result "Share:$share" $dc.Name 'FAIL' 'Not accessible' }
    }
}

# --- Replication summary (repadmin) ---
Write-Host "`n[*] Replication (repadmin /replsummary)" -ForegroundColor Cyan
$repl = repadmin /replsummary 2>&1 | Out-String
if ($repl -match '(\d+)\s*/\s*\d+\s*\d+' -and $repl -notmatch 'fail') {
    Add-Result 'Replication' 'forest' 'PASS' 'No failures reported'
} elseif ($repl -match 'error|fail') {
    Add-Result 'Replication' 'forest' 'FAIL' 'Failures present - see repadmin output'
} else { Add-Result 'Replication' 'forest' 'WARN' 'Could not parse - review manually' }

# --- Time skew vs PDCe (Kerberos depends on <5 min) ---
Write-Host "`n[*] Time synchronization" -ForegroundColor Cyan
try {
    $pdcTime = Invoke-Command -ComputerName $domain.PDCEmulator -ScriptBlock { Get-Date } -ErrorAction Stop
    $skew = [math]::Abs(((Get-Date) - $pdcTime).TotalSeconds)
    $st = if ($skew -lt 60) {'PASS'} elseif ($skew -lt 300) {'WARN'} else {'FAIL'}
    Add-Result 'TimeSkew' 'vs PDCe' $st ("{0:N0}s skew (Kerberos tolerance 300s)" -f $skew)
} catch { Add-Result 'TimeSkew' 'vs PDCe' 'WARN' "Could not query: $($_.Exception.Message)" }

# --- DNS resolution of domain SRV records ---
Write-Host "`n[*] DNS locator records" -ForegroundColor Cyan
try {
    $srv = Resolve-DnsName -Type SRV -Name "_ldap._tcp.dc._msdcs.$($domain.DNSRoot)" -ErrorAction Stop
    Add-Result 'DNS-SRV' '_ldap._tcp' 'PASS' "$($srv.Count) record(s)"
} catch { Add-Result 'DNS-SRV' '_ldap._tcp' 'FAIL' 'SRV lookup failed' }

# --- dcdiag (summary) ---
Write-Host "`n[*] dcdiag (this may take a moment)" -ForegroundColor Cyan
$dcdiag = dcdiag /s:$($domain.PDCEmulator) 2>&1 | Out-String
$failed = ([regex]::Matches($dcdiag,'failed test (\w+)')).Value
if ($failed) { Add-Result 'dcdiag' $domain.PDCEmulator 'FAIL' ($failed -join ', ') }
else         { Add-Result 'dcdiag' $domain.PDCEmulator 'PASS' 'All tests passed' }

# --- HTML report ---
$summary = $results | Group-Object Status | ForEach-Object { "$($_.Name)=$($_.Count)" }
$head = @"
<style>body{font-family:Segoe UI,Arial;margin:24px}h1{color:#1a2b4a}
table{border-collapse:collapse;width:100%}th,td{border:1px solid #ccc;padding:6px 10px;text-align:left}
th{background:#1a2b4a;color:#fff}.PASS{color:#0a0}.WARN{color:#b80}.FAIL{color:#c00;font-weight:bold}.INFO{color:#555}</style>
"@
$body = "<h1>AD Health Check &mdash; $($domain.DNSRoot)</h1><p>Generated $(Get-Date) &middot; $($summary -join ' &middot; ')</p>"
$null = New-Item -ItemType Directory -Force -Path (Split-Path $ReportPath)
($results | ConvertTo-Html -Head $head -PreContent $body -Property Check,Target,Status,Detail) `
    -replace '<td>PASS</td>','<td class="PASS">PASS</td>' `
    -replace '<td>WARN</td>','<td class="WARN">WARN</td>' `
    -replace '<td>FAIL</td>','<td class="FAIL">FAIL</td>' `
    -replace '<td>INFO</td>','<td class="INFO">INFO</td>' | Set-Content $ReportPath

Write-Host "`nSummary: $($summary -join '  ')" -ForegroundColor Cyan
Write-Host "Report : $ReportPath`n" -ForegroundColor Green
if ($results.Status -contains 'FAIL') { exit 1 } else { exit 0 }
