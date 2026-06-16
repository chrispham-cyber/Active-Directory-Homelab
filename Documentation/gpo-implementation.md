# GPO Implementation — Settings, Paths & Evidence

The exact Group Policy settings deployed in the lab, with the GPMC navigation path for each, the
value set, the enforcement evidence (event/command), and the screenshot that proves it. Registry-
backed settings are automated by [`../PowerShell/Deploy-GPOs.ps1`](../PowerShell/Deploy-GPOs.ps1);
security-template settings are applied in the GPO editor / via the Microsoft Security Compliance
Toolkit (SCT) and flagged **[SCT/manual]**.

GPO → OU link map is in [`../Architecture/04-ou-hierarchy.md`](../Architecture/04-ou-hierarchy.md).
Design rationale (the "why") is in [`security-baseline.md`](security-baseline.md).

---

## 1. Password & lockout — `Default Domain Policy` (linked at domain root)

> Account/password policy is domain-wide and (per Microsoft) belongs in the Default Domain Policy or
> a PSO — it cannot be scoped per-OU for domain accounts.

`Computer Configuration > Policies > Windows Settings > Security Settings > Account Policies`

| Setting | Value | Path |
|---|---|---|
| Enforce password history | 24 | Password Policy |
| Maximum password age | 365 days* | Password Policy |
| Minimum password length | **14** | Password Policy |
| Password must meet complexity | **Enabled** | Password Policy |
| Store passwords using reversible encryption | Disabled | Password Policy |
| Account lockout threshold | **5** invalid attempts | Account Lockout Policy |
| Account lockout duration | **15** minutes | Account Lockout Policy |
| Reset lockout counter after | 15 minutes | Account Lockout Policy |

*Long max-age paired with a 14-char minimum and banned-password list reflects current NIST guidance
(length + screening over aggressive rotation). **[SCT/manual]**

**Fine-Grained Password Policy (PSO)** — stricter for privileged/service accounts
(`ADAC > System > Password Settings Container`): min length **20**, lockout 3/30m, applies to
`GG-T1-ServerAdmins`, `t0-*`, `OU=ServiceAccounts`.

**Evidence:** `Get-ADDefaultDomainPasswordPolicy`, `Get-ADFineGrainedPasswordPolicy -Filter *` →
`Screenshots/gpo-password-policy.png`.

---

## 2. Advanced Audit Policy — `BL-Audit-Policy` (linked at `OU=CORP`, Enforced)

`Computer Configuration > Policies > Windows Settings > Security Settings > Advanced Audit Policy Configuration`

Plus **Security Options →** *"Audit: Force audit policy subcategory settings to override audit policy
category settings" = Enabled*, and **Process Creation →** *"Include command line in process creation
events" = Enabled* (`Administrative Templates > System > Audit Process Creation`).

| Subcategory | Setting | Events |
|---|---|---|
| Logon / Logoff | Success+Failure | 4624/4625/4634/4647/4648 |
| Account Lockout | Success | 4740 |
| Special Logon | Success | 4672 |
| Kerberos Authentication Service | Success+Failure | 4768/4771 |
| Kerberos Service Ticket Operations | Success+Failure | 4769 |
| Credential Validation | Success+Failure | 4776 |
| User Account Management | Success+Failure | 4720/4722/4724/4725/4726/4738/4767 |
| Security Group Management | Success+Failure | 4727/4728/4732/4756 |
| Directory Service Changes | Success | 5136/5137/5141 |
| Audit Policy Change | Success | 4719 |
| Process Creation | Success | 4688 (+ cmdline) |

**Evidence:** `auditpol /get /category:*` on a target → `Screenshots/gpo-audit-policy.png`. **[SCT/manual]**

---

## 3. PowerShell logging — `BL-PowerShell-Logging` (linked at `OU=CORP`) — *automated*

`Computer Configuration > Policies > Administrative Templates > Windows Components > Windows PowerShell`

| Setting | Value |
|---|---|
| Turn on PowerShell Script Block Logging | **Enabled** (logs de-obfuscated code → 4104) |
| Turn on Module Logging | Enabled, module names `*` (→ 4103) |
| Turn on PowerShell Transcription | Enabled → `\\FS01\PSTranscripts$` + include invocation headers |

**Evidence:** run `powershell -enc <b64>` then `Get-WinEvent Microsoft-Windows-PowerShell/Operational`
shows 4104 with the decoded block → `Screenshots/gpo-powershell-logging.png`.

---

## 4. Workstation hardening — `BL-Workstation-Hardening` (`OU=Workstations`) — *automated*

| Control | Setting / path | Value |
|---|---|---|
| SmartScreen | `Admin Templates > Windows Components > File Explorer / Windows Defender SmartScreen` | Enabled, **Block** |
| Microsoft Defender | `... > Microsoft Defender Antivirus` real-time protection | Enabled, tamper protection on |
| **ASR rules** | `... > Microsoft Defender Exploit Guard > ASR` | 6 high-value rules in **Block** (incl. *Block credential stealing from LSASS*, *Block Office child processes*) |
| Windows Firewall | `Windows Defender Firewall with Advanced Security` | On for Domain/Private/Public; inbound default deny |
| USB mass storage | `Admin Templates > System > Removable Storage Access` | Deny read/write/execute on removable disks |
| RDP NLA | `... > Remote Desktop Services > Security` | Require Network Level Authentication |
| Cached logons | `Security Options` | Interactive logon: cache = 1 |

**Evidence:** `Get-MpPreference` (ASR GUIDs), `gpresult /h ws.html` → `Screenshots/gpo-defender-asr.png`,
`gpo-usb-block.png`.

---

## 5. Server hardening — `BL-Server-Hardening` (`OU=Servers`) — *automated*

| Control | Path | Value |
|---|---|---|
| SMB signing required (server) | `Security Options` / LanmanServer | Microsoft network server: Digitally sign communications (always) = Enabled |
| SMBv1 removed | LanmanServer params | SMB1 = 0 (and feature uninstalled) |
| RDP NLA | Remote Desktop Services | Required |
| Restrict RDP users | URA "Allow log on through RDS" | `DL-RDP-Servers` only (no Domain Users) |

**Evidence:** `Get-SmbServerConfiguration | select RequireSecuritySignature,EnableSMB1Protocol` →
`Screenshots/gpo-smb-hardening.png`.

---

## 6. Windows LAPS — `BL-LAPS` (`OU=Servers`, `OU=Workstations`) — **[SCT/manual]**

`Computer Configuration > Policies > Administrative Templates > System > LAPS`

| Setting | Value |
|---|---|
| Configure password backup directory | **Active Directory** |
| Password age (days) | 30 |
| Password complexity | Large letters + small + numbers + specials |
| Password length | 20 |
| Post-authentication actions | Reset password + logoff/reset after grace |

Schema extended (`Update-LapsADSchema`); read permission delegated to `GG-T1-ServerAdmins` /
helpdesk via `Set-LapsADReadPasswordPermission`. **Evidence:** `Get-LapsADPassword -Identity WKS01`
from MGMT01 → `Screenshots/laps-password.png`.

---

## 7. Tiered logon restrictions — `BL-Tier-LogonRestrictions` / `BL-Tier0-*` — **[SCT/manual]**

`Computer Configuration > Policies > Windows Settings > Security Settings > Local Policies > User Rights Assignment`

The control that makes tiering real (see `../Architecture/06-tiered-admin-model.md`):

| URA (on workstation/server GPOs) | Members |
|---|---|
| Deny log on locally | `GG-T0-Admins`, `t0-*`, `GG-T1-ServerAdmins` (on Tier 2) |
| Deny log on through Remote Desktop Services | same |
| Deny access to this computer from the network | same |

Plus **Protected Users** group membership for all `t0-*`/`t1-*` accounts, and *"Account is sensitive
and cannot be delegated"* on Tier 0 accounts. **Evidence:** attempt a `t0-admin` RDP to `WKS01` →
denied; DET-0017 fires → `Screenshots/gpo-tier-logon-restrictions.png`.

---

## 8. Restricted Groups (local admin control) — within server/workstation GPOs — **[SCT/manual]**

`Security Settings > Restricted Groups` (or *Local Users and Groups* preference, Replace):

| On | Local "Administrators" = |
|---|---|
| Workstations | `DL-WKS-LocalAdmins` (+ built-in Administrator) — **no Domain Users** |
| FS01 | `DL-FS01-LocalAdmins` |

This strips standing local-admin from end users (a core least-privilege win). **Evidence:**
`net localgroup administrators` on WKS01 → `Screenshots/restricted-groups.png`.

---

## 9. WEF subscription target — `BL-WEF-Subscription` (`OU=CORP`) — *automated*

`Admin Templates > Windows Components > Event Forwarding > Configure target Subscription Manager` =
`Server=http://MGMT01.corp.local:5985/wsman/SubscriptionManager/WEC,Refresh=60`, plus Network Service
added to **Event Log Readers** and WinRM enabled. Detail:
[`../Monitoring/wef/README.md`](../Monitoring/wef/README.md). **Evidence:** `ForwardedEvents`
populating on MGMT01 → `Screenshots/wef-forwardedevents.png`.

---

## 10. DC hardening — `BL-Tier0-DC-Hardening` (`OU=Domain Controllers`) — **[SCT/manual]**

LDAP channel binding + signing required, SMB signing, no SMBv1, restricted RDP, plus the
Microsoft/CIS **Domain Controller** baseline imported from the SCT. Layered over the *Default Domain
Controllers Policy* (not replacing it). **Evidence:** `Screenshots/gpo-dc-hardening.png`.

---

## Validation workflow (every GPO)

```powershell
gpupdate /force                       # on the target
gpresult /h C:\report.html            # RSoP - confirms which GPO won each setting
Get-GPOReport -All -ReportType Html -Path C:\all-gpos.html   # from MGMT01
```
Capture the RSoP HTML for each tier as portfolio evidence; the screenshot index
([`../Screenshots/README.md`](../Screenshots/README.md)) lists exactly which to capture.
