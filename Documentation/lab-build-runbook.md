# Lab Build & Run Runbook (with Evidence Capture)

The hands-on, copy-paste guide to **launch, build, and run** the lab — and **capture the screenshots**
that turn this repo from a blueprint into an evidenced portfolio. Follow it top to bottom; each phase
ends with a ✅ validation and 📸 evidence to capture into [`../Screenshots/`](../Screenshots/README.md).

> This is the executable companion to the week-by-week [`../Career/30-day-roadmap.md`](../Career/30-day-roadmap.md).
> The roadmap is *when*; this runbook is *exactly how*.

---

## 0. Prerequisites

### Hardware (host machine)
- **RAM:** 32 GB ideal (16 GB works if you run hosts in stages and give SEC01 8 GB). Wazuh's indexer
  is the memory hog.
- **CPU:** 6+ cores. **Disk:** 250 GB+ SSD free.
- **Virtualization** enabled in BIOS (VT-x/AMD-V).

### Hypervisor (pick one)
- **Proxmox VE 8** (bare-metal, free) — what this repo assumes.
- **VMware Workstation/ESXi** or **VirtualBox** — fine; use LAN segments / host-only networks for the
  VLANs (notes in [`../Architecture/02-network-design.md`](../Architecture/02-network-design.md#vmware-equivalent)).

### ISOs / installers to download (all free/eval)
| Software | Where | Notes |
|---|---|---|
| Windows Server 2022 **Evaluation** | MS Evaluation Center | 180-day eval; for DC01/DC02/FS01/MGMT01 |
| Windows 11 **Enterprise Evaluation** | MS Evaluation Center | 90-day eval; for WKS01/WKS02 |
| Ubuntu Server 22.04 LTS | ubuntu.com | for SEC01 (Wazuh) |
| pfSense CE | pfsense.org | firewall/router |
| Kali Linux | kali.org | attacker |
| Sysmon | Sysinternals | + use `sysmon-config.xml` from this repo |
| Wazuh 4.x | wazuh.com | install script in Phase 6 |
| RSAT | (Windows feature) | on MGMT01 for AD/GPO PowerShell modules |

> **Windows LAPS** is **in-box** on updated Windows 11 / Server 2022 — no separate download (the old
> "LAPS MSI" is the legacy version; use modern Windows LAPS).

### Snapshot discipline
Snapshot each VM after a clean OS install and again after domain join. If a phase breaks, roll back
instead of rebuilding.

---

## 1. Network & firewall (pfSense)

1. Create 4 internal networks/VLANs: `10` (10.10.10.0/24), `20` (.20.0/24), `30` (.30.0/24),
   `40` (.40.0/24). On Proxmox these are Linux bridges/VLAN-aware bridge; on VMware they're LAN
   segments.
2. Deploy pfSense with an interface in each VLAN at `.1`, plus a WAN for controlled updates.
3. Apply the deny-by-default inter-VLAN rules from
   [`../Architecture/02-network-design.md`](../Architecture/02-network-design.md#firewall-policy-pfsense--default-deny-inter-vlan).
4. Keep `KALI01`'s east-west rule **disabled** until you run simulations.

✅ **Validate:** from a VLAN 30 test host you can reach `10.10.10.1` but *not* RDP to `10.10.10.10`.
📸 `network-pfsense-rules.png` (the firewall rules table).

---

## 2. Domain Controllers (Tier 0)

On **DC01** (static `10.10.10.10`, DNS → itself):
```powershell
# Rename + install AD DS, then promote to a new forest
Rename-Computer -NewName DC01 -Restart
Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
Install-ADDSForest -DomainName "corp.local" -DomainNetbiosName "CORP" `
  -ForestMode WinThreshold -DomainMode WinThreshold -InstallDns -Force
# (WinThreshold = Windows Server 2016 functional level)
```
After reboot, set the PDC emulator as authoritative time:
```powershell
w32tm /config /manualpeerlist:"pool.ntp.org" /syncfromflags:manual /reliable:yes /update
Restart-Service w32time; w32tm /resync
```
On **DC02** (`10.10.10.11`, DNS → 10.10.10.10): join then promote as an additional DC:
```powershell
Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
Install-ADDSDomainController -DomainName "corp.local" -InstallDns `
  -Credential (Get-Credential CORP\Administrator) -Force
```
Enable the AD Recycle Bin (once):
```powershell
Enable-ADOptionalFeature 'Recycle Bin Feature' -Scope ForestOrConfigurationSet `
  -Target 'corp.local' -Confirm:$false
```

✅ **Validate:**
```powershell
Get-ADForest | fl Name,ForestMode ; Get-ADDomain | fl Name,DomainMode
netdom query fsmo
repadmin /replsummary        # expect 0 failures
dcdiag /s:DC01               # expect all tests pass
```
📸 `ad-forest-summary.png`, `fsmo-roles.png`, `replication-healthy.png`.

---

## 3. Members, endpoints & the management host

1. Build **FS01** (`10.10.20.20`), **MGMT01** (`10.10.20.25`), **WKS01** (`10.10.30.30`), **WKS02**
   (`10.10.30.31`); set DNS to the DCs and domain-join each:
   ```powershell
   Add-Computer -DomainName corp.local -Credential (Get-Credential CORP\Administrator) -Restart
   ```
2. On **MGMT01**, install the management tooling you'll run scripts from:
   ```powershell
   # RSAT AD DS + Group Policy modules
   Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0
   Add-WindowsCapability -Online -Name Rsat.GroupPolicy.Management.Tools~~~~0.0.1.0
   ```

✅ **Validate:** `Get-ADDomain` works from MGMT01 (proves RSAT + connectivity).

---

## 4. Build the directory (run the PowerShell)

Get this repo onto **MGMT01** — clone from your GitHub (after you push) or copy via a shared folder/
ISO. Then, in an **elevated** PowerShell as a Domain Admin:
```powershell
cd C:\homeLab\PowerShell           # wherever you placed the repo
Set-ExecutionPolicy -Scope Process Bypass -Force   # allow the scripts for this session

# Option A: one command (orchestrator)
..\Automation\Install-Lab.ps1 -SeedWeaknesses

# Option B: step by step (same result)
.\CreateOUs.ps1
.\CreateGroups.ps1
.\CreateUsers.ps1 -SeedWeaknesses    # -SeedWeaknesses creates the attack-lab targets
.\Deploy-GPOs.ps1
```
> Tip: run any script with `-WhatIf` first to preview changes. All scripts are idempotent — safe to
> re-run.

Then build the file shares on **FS01** (DFS + folders) and apply NTFS permissions to the `DL-*`
groups per [`../Architecture/05-rbac-model.md`](../Architecture/05-rbac-model.md).

✅ **Validate:**
```powershell
(Get-ADUser -Filter * -SearchBase "OU=Users,OU=CORP,$((Get-ADDomain).DistinguishedName)").Count   # 27
Get-ADGroupMember DL-Finance-Share-RW          # shows GG-Finance-Users (AGDLP nesting)
Get-ADUser svc-sql -Properties servicePrincipalName | select servicePrincipalName   # W1 SPN present
```
📸 `ou-structure.png` (ADUC/ADAC tree), `users-count.png`, `agdlp-nesting.png`.

---

## 5. Apply & prove the hardening (GPO)

1. Import the Microsoft **Security Compliance Toolkit** baselines (DC, member server, Win11) and link
   to the tier OUs.
2. `Deploy-GPOs.ps1` already created/linked the lab GPOs and set registry-backed values. Apply the
   **[SCT/manual]** items from
   [`gpo-implementation.md`](gpo-implementation.md) (password policy, audit policy, Deny-logon URA,
   Restricted Groups, LAPS).
3. Deploy **LAPS**:
   ```powershell
   Update-LapsADSchema -Confirm:$false
   Set-LapsADComputerSelfPermission -Identity "OU=Workstations,OU=CORP,$((Get-ADDomain).DistinguishedName)"
   # configure the BL-LAPS GPO settings (directory=AD, length 20, age 30) per gpo-implementation.md
   ```
4. Push policy to targets: `gpupdate /force` on each (or wait for refresh).

✅ **Validate / 📸 (this is the "screenshots proving enforcement" the rubric wants):**
```powershell
Get-ADDefaultDomainPasswordPolicy            # 📸 gpo-password-policy.png
auditpol /get /category:*                     # 📸 gpo-audit-policy.png  (run on a target)
Get-MpPreference | select AttackSurfaceReductionRules_Ids   # 📸 gpo-defender-asr.png
Get-SmbServerConfiguration | select RequireSecuritySignature,EnableSMB1Protocol  # 📸 gpo-smb-hardening.png
Get-LapsADPassword -Identity WKS01 -AsPlainText            # 📸 laps-password.png
gpresult /h C:\rsop.html                                   # 📸 gpo-rsop.png
net localgroup administrators   # on WKS01 -> no Domain Users  # 📸 restricted-groups.png
```
Also: try to RDP to WKS01 as a `t0-*` account → it should be **denied** (📸 `gpo-tier-logon-restrictions.png`).

---

## 6. Stand up monitoring (Sysmon → WEF → Wazuh)

### 6a. Sysmon (every Windows host)
Stage `sysmon64.exe` + `sysmon-config.xml` on `\\FS01\Software\Sysmon\`, then deploy via the
`BL-Sysmon` GPO startup script ([`../Automation/Deploy-Sysmon.ps1`](../Automation/Deploy-Sysmon.ps1))
— or manually per host:
```powershell
.\sysmon64.exe -accepteula -i \\FS01\Software\Sysmon\sysmon-config.xml
```
✅ `Get-Service Sysmon64` running; events in `Microsoft-Windows-Sysmon/Operational`. 📸 `sysmon-running.png`.

### 6b. WEF collector (MGMT01)
```cmd
wecutil qc /q
wecutil cs C:\homeLab\Monitoring\wef\corp-security-subscription.xml
wecutil gr CORP-Security-Telemetry      :: per-source status
```
Ensure clients get the `BL-WEF-Subscription` GPO + Network Service in **Event Log Readers** + WinRM on.
✅ Events arriving: `Get-WinEvent -LogName ForwardedEvents -MaxEvents 20`. 📸 `wef-forwardedevents.png`.

### 6c. Wazuh (SEC01, Ubuntu)
```bash
curl -sO https://packages.wazuh.com/4.x/wazuh-install.sh
sudo bash ./wazuh-install.sh -a            # admin password printed at the end
# dashboard: https://10.10.40.40
```
Enroll Windows agents (each host), merge the `localfile` blocks from
[`../Monitoring/wazuh/agent-ossec.conf`](../Monitoring/wazuh/agent-ossec.conf):
```powershell
msiexec /i wazuh-agent.msi /q WAZUH_MANAGER="10.10.40.40" WAZUH_AGENT_GROUP="windows"
NET START Wazuh
```
✅ `sudo /var/ossec/bin/agent_control -l` shows agents active. 📸 `wazuh-agents.png`, `wazuh-events-live.png`.

### 6d. Load detections
```bash
sudo cp /path/Detection-Rules/wazuh/local_rules.xml /var/ossec/etc/rules/
sudo systemctl restart wazuh-manager
/var/ossec/bin/wazuh-logtest      # paste a sample event to confirm a rule fires
```

✅ **Pipeline test:** type a wrong password 6× on WKS01 → see 4625 locally → in `ForwardedEvents` on
MGMT01 → as an alert in Wazuh. 📸 `pipeline-test-alert.png`.

---

## 7. Attack simulations (capture the headline evidence)

On **KALI01**, install tooling and enable its east-west firewall rule for the session:
```bash
sudo apt update && sudo apt install -y netexec impacket-scripts kerbrute hashcat bloodhound
pipx install bloodhound-ce   # or use the apt bloodhound; bloodhound-python for collection
```
Run each simulation following its report; capture **the attack** and **the resulting Wazuh alert**:

| Sim | Run (see report for full commands) | 📸 capture |
|---|---|---|
| [1 Spray](../Attack-Simulations/01-password-spraying.md) | `nxc smb 10.10.10.10 -u users.txt -p 'Password123!'` | `sim01-spray-attempt.png`, `sim01-det0002-alert.png` |
| [2 Kerberoast](../Attack-Simulations/02-kerberoasting.md) | `impacket-GetUserSPNs ... -request` → `hashcat -m 13100` | `sim02-kerberoast-hashcat.png`, `sim02-det0005-alert.png` |
| [3 AS-REP](../Attack-Simulations/03-asrep-roasting.md) | `impacket-GetNPUsers ...` → `hashcat -m 18200` | `sim03-asrep-hashcat.png`, `sim03-det0006-alert.png` |
| [6 BloodHound](../Attack-Simulations/06-bloodhound-analysis.md) | `bloodhound-python -c All ...` → run path query | **`sim06-before-path.png`** |
| [4 Lateral](../Attack-Simulations/04-lateral-movement.md) | LSASS dump → `nxc`/`impacket-psexec` PtH | `sim04-lsass-dump.png`, `sim04-det0010-alert.png` |
| [5 PrivEsc](../Attack-Simulations/05-privilege-escalation.md) | abuse helpdesk nesting → group add | `sim05-privesc.png`, `sim05-det0007-alert.png` |

Then **remediate** per each report, re-run BloodHound, and capture **`sim06-after-nopath.png`** (the
path is gone). That before/after pair is your single best artifact.

> ⚠️ Disable KALI01's east-west rule again when done.

---

## 8. Operationalize & generate reports

```powershell
# From MGMT01
.\PowerShell\HealthCheck.ps1     # -> Reports\HealthCheck-<date>.html   📸 healthcheck-report.png
.\PowerShell\AuditReport.ps1     # -> Reports\SecurityAudit-<date>.html 📸 auditreport-report.png
.\Automation\Register-ScheduledAudits.ps1 -RunAsUser 'CORP\svc-audit$'
```
After remediation, `AuditReport.ps1` should show **0** Kerberoastable-weak / AS-REP / weak-password
findings — capture that as proof the fixes held.

---

## 9. Capture-evidence method (do it as you go)

**Don't leave screenshots for the end** — capture at each ✅ above; you can't screenshot a DC that's
been torn down.

- **Windows:** `Win + Shift + S` (Snipping Tool) → crop to the relevant pane → save to `Screenshots/`
  with the **exact filename** from [`../Screenshots/README.md`](../Screenshots/README.md).
- **Kali:** `flameshot gui` (or `gnome-screenshot`) for the attack terminals.
- **Show causation in one frame** where possible: command + output together; timestamp visible for
  attack↔alert correlation.
- **Pair before/after** for every remediation (`-before` / `-after`).
- It's a lab with fictional data — nothing to redact; just keep frames clean and readable.

✅ **Done when:** every filename in the Screenshots index exists, and each attack report has its
attack + alert images.

---

## 10. Publish

```bash
# fill LICENSE <Your Name> and README contact first
gh repo create AD-Enterprise-Homelab --public --source=. --remote=origin --push
# or: git remote add origin <url> && git push -u origin main
```
Confirm the README renders, the Mermaid diagrams display, and the Screenshots show. Share the link.

---

## Troubleshooting (the usual suspects)

| Symptom | Likely cause | Fix |
|---|---|---|
| `Install-ADDSForest` fails on DNS | static IP/DNS not set to self | set NIC DNS to its own IP, retry |
| Kerberos errors / `KRB_AP_ERR_SKEW` | clock skew > 5 min | fix time; PDCe → external NTP, others sync down |
| Scripts: "cannot be loaded… not digitally signed" | execution policy | `Set-ExecutionPolicy -Scope Process Bypass` |
| `Get-ADUser` not recognized on MGMT01 | RSAT AD module missing | install the RSAT capabilities (Phase 3) |
| `ForwardedEvents` empty | WinRM off / Event Log Reader perms / GPO not applied | `gpupdate /force`; check `wecutil gr`; verify Network Service in Event Log Readers |
| Wazuh agent "never connected" | ports 1514/1515 blocked or wrong manager IP | open pfSense rule; re-check `WAZUH_MANAGER` |
| Detection won't fire | logging not enabled or rule not loaded | confirm audit/PowerShell GPOs applied; `wazuh-logtest` the event |
| Kerberoast returns AES not RC4 | account already AES-only (good!) | for the lab, W1 `svc-sql` must keep RC4 to be roastable |

> Stuck on a specific step? The matching deep-dive doc is linked at that phase — and you can ask for
> help with the exact error text.
