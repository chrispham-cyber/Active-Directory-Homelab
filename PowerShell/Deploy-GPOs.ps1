#Requires -Modules GroupPolicy, ActiveDirectory
<#
.SYNOPSIS
    Creates the baseline GPOs, links them to the correct OUs, and sets the registry-backed
    policy values that can be configured programmatically.

.DESCRIPTION
    Implements the link map from Architecture/04-ou-hierarchy.md and a representative subset
    of the settings catalogued in Documentation/gpo-implementation.md.

    Two kinds of settings exist in a GPO:
      1. Registry-backed (Administrative Templates + many security toggles) -> set here with
         Set-GPRegistryValue (fully scriptable, shown below).
      2. Security-template settings (password policy, user-rights assignment, advanced audit
         policy, restricted groups) -> applied via the GPMC editor, secedit/LGPO.exe, or by
         importing the Microsoft Security Compliance Toolkit / CIS baselines. These are
         documented step-by-step in gpo-implementation.md and flagged with [MANUAL/SCT] below.

    Idempotent: existing GPOs and links are detected and not duplicated.

.EXAMPLE
    .\Deploy-GPOs.ps1
.NOTES
    Run AFTER CreateOUs.ps1. Run as Tier 0 / Domain Admin from MGMT01 or a DC.
    WEC host for WEF is MGMT01 (10.10.20.25).
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
param(
    [string]$WecFqdn = 'MGMT01.corp.local'
)
$ErrorActionPreference = 'Stop'
Import-Module GroupPolicy, ActiveDirectory

$DomainDN = (Get-ADDomain).DistinguishedName

# GPO name -> target OU (relative to domain root). '' = domain root.
$gpoLinks = [ordered]@{
    'BL-Audit-Policy'             = 'OU=CORP'
    'BL-PowerShell-Logging'       = 'OU=CORP'
    'BL-WEF-Subscription'         = 'OU=CORP'
    'BL-Server-Hardening'         = 'OU=Servers,OU=CORP'
    'BL-Workstation-Hardening'    = 'OU=Workstations,OU=CORP'
    'BL-LAPS'                     = 'OU=Workstations,OU=CORP'
    'BL-Tier-LogonRestrictions'   = 'OU=Workstations,OU=CORP'
    'BL-Tier0-DC-Hardening'       = 'OU=Domain Controllers'
    'BL-Tier0-Admin-Restrictions' = 'OU=Tier0,OU=Admin,OU=CORP'
}

function New-LinkedGPO {
    param([string]$Name, [string]$RelativeOU)
    $gpo = Get-GPO -Name $Name -ErrorAction SilentlyContinue
    if (-not $gpo) {
        if ($PSCmdlet.ShouldProcess($Name, 'Create GPO')) {
            $gpo = New-GPO -Name $Name -Comment 'Enterprise lab baseline (see gpo-implementation.md)'
            Write-Host "  [+] Created GPO: $Name" -ForegroundColor Green
        }
    } else { Write-Host "  [=] GPO exists: $Name" -ForegroundColor DarkGray }

    $targetDN = if ($RelativeOU) { "$RelativeOU,$DomainDN" } else { $DomainDN }
    $linked = (Get-GPInheritance -Target $targetDN).GpoLinks | Where-Object DisplayName -eq $Name
    if (-not $linked -and $PSCmdlet.ShouldProcess("$Name -> $targetDN", 'Link GPO')) {
        New-GPLink -Name $Name -Target $targetDN -LinkEnabled Yes | Out-Null
        Write-Host "      linked -> $targetDN" -ForegroundColor Gray
    }
    return $gpo
}

Write-Host "`n=== Creating + linking baseline GPOs ===`n" -ForegroundColor Cyan
foreach ($name in $gpoLinks.Keys) { New-LinkedGPO -Name $name -RelativeOU $gpoLinks[$name] | Out-Null }

# ---------------------------------------------------------------------------------------
#  Registry-backed settings (scriptable). HKLM unless noted.
# ---------------------------------------------------------------------------------------
function Set-Reg {
    param($Gpo, $Key, $Value, $Type, $Data)
    if ($PSCmdlet.ShouldProcess("$Gpo : $Key\$Value = $Data", 'Set policy registry value')) {
        Set-GPRegistryValue -Name $Gpo -Key $Key -ValueName $Value -Type $Type -Value $Data | Out-Null
        Write-Host "  [cfg] $Gpo : $Value = $Data" -ForegroundColor DarkCyan
    }
}

Write-Host "`n=== PowerShell logging (Script Block + Module + Transcription) ===`n" -ForegroundColor Cyan
$psSB = 'HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
Set-Reg 'BL-PowerShell-Logging' $psSB 'EnableScriptBlockLogging' DWord 1
$psMod = 'HKLM\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging'
Set-Reg 'BL-PowerShell-Logging' $psMod 'EnableModuleLogging' DWord 1
Set-GPRegistryValue -Name 'BL-PowerShell-Logging' -Key "$psMod\ModuleNames" -ValueName '*' -Type String -Value '*' | Out-Null
$psTr = 'HKLM\Software\Policies\Microsoft\Windows\PowerShell\Transcription'
Set-Reg 'BL-PowerShell-Logging' $psTr 'EnableTranscripting' DWord 1
Set-Reg 'BL-PowerShell-Logging' $psTr 'EnableInvocationHeader' DWord 1
Set-Reg 'BL-PowerShell-Logging' $psTr 'OutputDirectory' String '\\FS01\PSTranscripts$'

Write-Host "`n=== WEF subscription manager -> WEC ($WecFqdn) ===`n" -ForegroundColor Cyan
$wefKey = 'HKLM\Software\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager'
Set-GPRegistryValue -Name 'BL-WEF-Subscription' -Key $wefKey -ValueName '1' -Type String `
    -Value "Server=http://$WecFqdn`:5985/wsman/SubscriptionManager/WEC,Refresh=60" | Out-Null
Write-Host "  [cfg] SubscriptionManager -> http://$WecFqdn:5985/wsman/..." -ForegroundColor DarkCyan

Write-Host "`n=== Workstation hardening (SmartScreen, USB, firewall, NLA) ===`n" -ForegroundColor Cyan
Set-Reg 'BL-Workstation-Hardening' 'HKLM\Software\Policies\Microsoft\Windows\System' 'EnableSmartScreen' DWord 1
Set-Reg 'BL-Workstation-Hardening' 'HKLM\Software\Policies\Microsoft\Windows\System' 'ShellSmartScreenLevel' String 'Block'
# Block removable storage (USB mass storage) - deny read/write/execute
$usb = 'HKLM\Software\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}'
Set-Reg 'BL-Workstation-Hardening' $usb 'Deny_Read'    DWord 1
Set-Reg 'BL-Workstation-Hardening' $usb 'Deny_Write'   DWord 1
Set-Reg 'BL-Workstation-Hardening' $usb 'Deny_Execute' DWord 1
# RDP: Network Level Authentication required
$rdp = 'HKLM\Software\Policies\Microsoft\Windows NT\Terminal Services'
Set-Reg 'BL-Workstation-Hardening' $rdp 'UserAuthentication' DWord 1

Write-Host "`n=== Server hardening (SMB signing, SMBv1 off, RDP NLA) ===`n" -ForegroundColor Cyan
$lanman = 'HKLM\System\CurrentControlSet\Services\LanmanServer\Parameters'
Set-Reg 'BL-Server-Hardening' $lanman 'RequireSecuritySignature' DWord 1   # SMB signing required
Set-Reg 'BL-Server-Hardening' $lanman 'SMB1' DWord 0                       # disable SMBv1 server
Set-Reg 'BL-Server-Hardening' $rdp     'UserAuthentication' DWord 1

Write-Host "`n=== Defender ASR (sample high-value rules, Block mode) ===`n" -ForegroundColor Cyan
# ASR rules are GUIDs; 1 = Block. Set on workstation policy.
$asr = 'HKLM\Software\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules'
$asrRules = @{
    'BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550' = 1  # Block executable content from email/webmail
    'D4F940AB-401B-4EFC-AADC-AD5F3C50688A' = 1  # Block Office apps creating child processes
    '3B576869-A4EC-4529-8536-B80A7769E899' = 1  # Block Office apps creating executable content
    '75668C1F-73B5-4CF0-BB93-3ECF5CB7CC84' = 1  # Block Office injecting into other processes
    'D3E037E1-3EB8-44C8-A917-57927947596D' = 1  # Block JS/VBS launching downloaded executable
    '9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2' = 1  # Block credential stealing from LSASS
}
foreach ($g in $asrRules.Keys) { Set-Reg 'BL-Workstation-Hardening' $asr $g String "$($asrRules[$g])" }

Write-Host "`n=== Done (registry-backed settings) ===" -ForegroundColor Cyan
Write-Host @"

[MANUAL/SCT] The following are applied via the GPO editor / LGPO.exe / Security Compliance
Toolkit and are documented in Documentation/gpo-implementation.md:
  * Default Domain Policy : password length 14, complexity, history 24, lockout 5/15
  * Fine-Grained Password Policy (PSO) for admins + service accounts
  * BL-Audit-Policy        : Advanced Audit Policy subcategories (logon, account mgmt, DS, object access)
  * BL-Tier-LogonRestrictions / BL-Tier0-* : Deny log on (URA) for cross-tier accounts
  * Restricted Groups      : DL-FS01-LocalAdmins / DL-WKS-LocalAdmins -> local Administrators
  * BL-LAPS                : Windows LAPS policy (backup to AD, complexity, 30-day rotation)
After changes: run 'gpupdate /force' on targets and capture gpresult/RSoP for Screenshots/.
"@ -ForegroundColor Yellow
