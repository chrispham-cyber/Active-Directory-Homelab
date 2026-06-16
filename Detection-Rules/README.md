# Detection Catalog

**18 detections**, authored in [Sigma](https://github.com/SigmaHQ/sigma) (the vendor-neutral source
of truth in [`sigma/`](sigma/)) and compiled to **Wazuh** ([`wazuh/local_rules.xml`](wazuh/local_rules.xml))
and **Splunk SPL** ([`splunk/detections.spl`](splunk/detections.spl)).

Every detection has: an **ID**, a **name**, a **MITRE ATT&CK** mapping, its **data source**, the
**logic**, an **example alert**, and an **investigation workflow**. Detections tied to an attack
simulation cross-link to the report that exercises them.

## Authoring philosophy

- **Sigma first.** Write once, deploy to any SIEM. Demonstrates portability and is the industry norm.
- **Map to ATT&CK.** Every rule carries technique IDs so alerts pivot in the ATT&CK matrix and gaps
  are visible.
- **Behaviour over IOCs.** Detect the *technique* (RC4 service tickets, LSASS handle access), not a
  specific tool name that changes weekly.
- **Threshold the noisy ones.** Brute force / spraying / mass-create are aggregations over a window,
  not per-event alerts.
- **Tune deliberately.** Excludes are specific (signed binary + path + parent), documented, and
  reviewed — see the tuning loop in [`../Documentation/monitoring-guide.md`](../Documentation/monitoring-guide.md#6-tuning-methodology-false-positive-reduction).

## Coverage matrix

| ID | Detection | ATT&CK | Data source | Sim |
|----|-----------|--------|-------------|-----|
| DET-0001 | Brute force — many failed logons, one account | T1110 | 4625 | [1](../Attack-Simulations/01-password-spraying.md) |
| DET-0002 | Password spraying — one password, many accounts | T1110.003 | 4625 / 4771 | [1](../Attack-Simulations/01-password-spraying.md) |
| DET-0003 | Brute-force success — failures then a success | T1110 | 4625 → 4624 | [1](../Attack-Simulations/01-password-spraying.md) |
| DET-0004 | Mass account lockout | T1110 | 4740 | [1](../Attack-Simulations/01-password-spraying.md) |
| DET-0005 | Kerberoasting — RC4 service tickets | T1558.003 | 4769 | [2](../Attack-Simulations/02-kerberoasting.md) |
| DET-0006 | AS-REP roasting — preauth-less AS-REQ | T1558.004 | 4768 | [3](../Attack-Simulations/03-asrep-roasting.md) |
| DET-0007 | Privileged group membership change | T1098 | 4728/4732/4756 | [5](../Attack-Simulations/05-privilege-escalation.md) |
| DET-0008 | New/elevated Domain Admin | T1078.002 / T1136 | 4720 + 4728 | [5](../Attack-Simulations/05-privilege-escalation.md) |
| DET-0009 | Lateral movement — PsExec / remote service | T1021.002 / T1569.002 | 7045, Sysmon 17/18, 4624(3)+4672 | [4](../Attack-Simulations/04-lateral-movement.md) |
| DET-0010 | LSASS credential access | T1003.001 | Sysmon 10 | [4](../Attack-Simulations/04-lateral-movement.md) |
| DET-0011 | Suspicious PowerShell — encoded / download cradle | T1059.001 | 4104, Sysmon 1 | [4](../Attack-Simulations/04-lateral-movement.md) |
| DET-0012 | Defender disabled / tampered | T1562.001 | Defender 5001/5010, 4104 | [5](../Attack-Simulations/05-privilege-escalation.md) |
| DET-0013 | Security/audit log cleared or Sysmon stopped | T1070.001 / T1562.001 | 1102, System 104 | all |
| DET-0014 | Persistence — Run key / service / scheduled task | T1547.001 / T1543.003 / T1053.005 | Sysmon 13, 7045, 4698 | [5](../Attack-Simulations/05-privilege-escalation.md) |
| DET-0015 | New/modified GPO | T1484.001 | 5136/5137 | [5](../Attack-Simulations/05-privilege-escalation.md) |
| DET-0016 | AD recon — SharpHound/BloodHound | T1087 / T1069 / T1482 | 4661/4662, burst 4769, 4688 | [6](../Attack-Simulations/06-bloodhound-analysis.md) |
| DET-0017 | Tier violation — high-tier admin on low-tier host | T1078 | 4624 + group context | [4](../Attack-Simulations/04-lateral-movement.md) |
| DET-0018 | Mass account creation/deletion | T1136 / T1531 | 4720 / 4726 | — |

---

## DET-0001 — Brute force: many failed logons against one account
- **ATT&CK:** T1110 (Brute Force)
- **Source:** Security 4625 (failed logon)
- **Logic:** ≥ 10 × 4625 for the **same** `TargetUserName` within 5 minutes.
- **Example alert:** `jsmith` — 14 failed logons from `10.10.30.66` in 3m (LogonType 3).
- **Investigation:** Identify source IP/workstation (4625 `IpAddress`/`WorkstationName`). Is it the
  user's own host (mistyped/expired password) or foreign? Check for a subsequent 4624 success
  (→ escalate to DET-0003). Confirm whether the account locked (4740).
- **Response:** If foreign source → reset password, lock source at firewall, hunt for reuse.

## DET-0002 — Password spraying: one password across many accounts
- **ATT&CK:** T1110.003 (Password Spraying)
- **Source:** 4625 (and 4771 for Kerberos pre-auth failures)
- **Logic:** A single source produces 4625/4771 against **≥ 10 distinct** `TargetUserName` within
  15 minutes, with a **low** count per account (≤ 3) — the spraying signature (broad, shallow).
- **Example alert:** `10.10.30.66` failed auth for 22 distinct accounts in 11m, ≤2 each.
- **Investigation:** Pivot on source IP. Enumerate the targeted accounts — were any *successful*
  (4624) in the same window? Cross-ref Kerberos 4771 `Status 0x18` (bad password). Check whether the
  account list matches a directory enumeration (recon precursor, DET-0016).
- **Response:** Reset any compromised accounts, block source, consider MFA/lockout tuning, review
  exposed auth surfaces.
- **Exercised by:** [Sim 1 — Password Spraying](../Attack-Simulations/01-password-spraying.md).

## DET-0003 — Brute-force / spray success
- **ATT&CK:** T1110
- **Source:** 4625 → 4624 correlation
- **Logic:** A 4624 **success** for an account that had ≥ 8 × 4625 from the **same source** in the
  preceding 10 minutes.
- **Example alert:** `lwang` succeeded from `10.10.30.66` after 9 failures.
- **Investigation:** Treat as a likely compromise. Pull the session (LogonId), subsequent process
  creation (Sysmon 1 / 4688), and any privilege use (4672). Scope lateral movement.
- **Response:** Disable/reset account, isolate source, begin IR (see playbook).

## DET-0004 — Mass account lockout
- **ATT&CK:** T1110
- **Source:** Security 4740 (account locked out)
- **Logic:** ≥ 5 × 4740 within 10 minutes (domain-wide), or any single account locking repeatedly.
- **Example alert:** 7 accounts locked in 6m — consistent with an aggressive spray hitting the
  lockout threshold.
- **Investigation:** 4740 records the **caller computer**; pivot there. Distinguish attack from a
  service running stale credentials (single account, one source, periodic).
- **Response:** Identify/lock source; if service creds → fix the service; communicate to helpdesk.

## DET-0005 — Kerberoasting (RC4 service tickets)
- **ATT&CK:** T1558.003 (Kerberoasting)
- **Source:** Security 4769 (Kerberos service ticket requested)
- **Logic:** 4769 where `TicketEncryptionType = 0x17` (RC4-HMAC) **and** `TicketOptions = 0x40810000`,
  `ServiceName` ≠ `krbtgt` and not a machine account (`$`). Optionally: one user requests TGS for
  **many distinct SPNs** in a short window.
- **Example alert:** `jsmith` requested an RC4 TGS for SPN `MSSQLSvc/sql01.corp.local` — RC4 is the
  crackable encryption an attacker forces to roast offline.
- **Investigation:** Identify the requesting account and the targeted SPN account. Is the SPN account
  a high-value service account? Was it followed by an account using those service creds elsewhere?
  Check whether the SPN account supports AES (if not, that's the root weakness).
- **Response:** Rotate the service account's password to 25+ chars / migrate to gMSA; force AES; alert
  on continued RC4. **Prevention beats detection here.**
- **Exercised by:** [Sim 2 — Kerberoasting](../Attack-Simulations/02-kerberoasting.md).

## DET-0006 — AS-REP roasting
- **ATT&CK:** T1558.004 (AS-REP Roasting)
- **Source:** Security 4768 (Kerberos TGT requested)
- **Logic:** 4768 with `PreAuthType = 0` (no pre-authentication) — only possible for accounts with
  *"Do not require Kerberos preauth"*. Especially RC4 (`TicketEncryptionType 0x17`).
- **Example alert:** AS-REQ for `jlegacy` with PreAuthType 0 — the encrypted blob is offline-crackable.
- **Investigation:** Which account, from where? Enumerate all accounts with preauth disabled
  (`AuditReport.ps1` already flags them). Was the same account later used to authenticate elsewhere?
- **Response:** Re-enable pre-auth on the account, reset to a strong password, eliminate the flag
  org-wide. Alert on *any* preauth-disabled account existing.
- **Exercised by:** [Sim 3 — AS-REP Roasting](../Attack-Simulations/03-asrep-roasting.md).

## DET-0007 — Privileged group membership change
- **ATT&CK:** T1098 (Account Manipulation)
- **Source:** 4728 (global), 4732 (domain local), 4756 (universal) — member added to security group
- **Logic:** Member added where the target group is in a watchlist: Domain Admins, Enterprise Admins,
  Schema Admins, Administrators, Account/Server/Backup Operators, `GG-T1-ServerAdmins`, etc.
- **Example alert:** `mbell` added to **Domain Admins** by `t1-jsmith`.
- **Investigation:** Is there a change ticket? Who made the change (`SubjectUserName`)? Is the actor
  authorized to modify Tier 0? Correlate with a recent account compromise.
- **Response:** If unauthorized → remove membership, disable both actor and target, IR. This is a
  classic post-exploitation persistence/escalation step.

## DET-0008 — New or newly-elevated Domain Admin
- **ATT&CK:** T1136 (Create Account) / T1078.002 (Domain Accounts)
- **Source:** 4720 (user created) correlated with 4728 (added to Domain Admins)
- **Logic:** A 4720 followed within 1 hour by 4728 adding that principal to a Tier 0 group; or any
  4720 where the new account is created directly in a privileged context.
- **Example alert:** New user `svc-helper` created, then added to Domain Admins 4m later.
- **Investigation:** Legitimate provisioning or attacker persistence? Check creator, source host,
  naming (attackers favour innocuous names). Validate against onboarding records.
- **Response:** Disable/delete, rotate KRBTGT if Tier 0 compromise suspected, full IR.

## DET-0009 — Lateral movement: PsExec / remote service execution
- **ATT&CK:** T1021.002 (SMB/Admin Shares), T1569.002 (Service Execution), T1570 (Lateral Tool Transfer)
- **Source:** System 7045 (service installed), Sysmon 17/18 (named pipe `PSEXESVC`), 4624 Type 3 + 4672
- **Logic:** A new service (7045) with a suspicious/temp/random `ImagePath`, **or** a `PSEXESVC`/
  `remcom`/`paexec` named pipe, **or** a network logon (4624 Type 3) immediately followed by special
  privileges (4672) and service/process creation on the target.
- **Example alert:** `FS01` — service `XYZ123` installed by `t1-jsmith` over SMB; `PSEXESVC` pipe seen.
- **Investigation:** Map source→target (account, host, time). Was this admin activity from the jump
  host (`MGMT01`, expected) or workstation-to-server (abnormal)? Pull what ran under the service.
- **Response:** Isolate target, kill service, scope the account's reach, IR.
- **Exercised by:** [Sim 4 — Lateral Movement](../Attack-Simulations/04-lateral-movement.md).

## DET-0010 — LSASS credential access
- **ATT&CK:** T1003.001 (LSASS Memory)
- **Source:** Sysmon 10 (ProcessAccess) targeting `lsass.exe`
- **Logic:** `TargetImage` ends with `\lsass.exe` and `GrantedAccess` includes read/copy rights
  (e.g., `0x1010`, `0x1410`, `0x143A`), excluding known-good readers (Defender, wininit).
- **Example alert:** `rundll32.exe` opened `lsass.exe` with `0x1410` — consistent with
  `comsvcs.exe MiniDump` / Mimikatz.
- **Investigation:** What is `SourceImage`? Signed? Expected? Pull the parent chain (Sysmon 1) and
  any file writes (Sysmon 11 — a dump file). Tie to a logged-on privileged session.
- **Response:** Isolate host, assume cached creds stolen → reset exposed accounts, IR. High severity.
- **Exercised by:** [Sim 4 — Lateral Movement](../Attack-Simulations/04-lateral-movement.md).

## DET-0011 — Suspicious PowerShell (encoded / download cradle)
- **ATT&CK:** T1059.001 (PowerShell)
- **Source:** PowerShell 4104 (script block), Sysmon 1 (command line)
- **Logic:** 4104 `ScriptBlockText` or Sysmon 1 `CommandLine` matches: `-enc`/`-EncodedCommand`,
  `FromBase64String`, `IEX`/`Invoke-Expression`, `DownloadString`/`DownloadFile`, `-nop -w hidden`,
  `Net.WebClient`, `Add-MpPreference`.
- **Example alert:** `powershell.exe -nop -w hidden -enc SQBFAFgA...` on `WKS01`.
- **Investigation:** Decode the base64 (4104 logs the *de-obfuscated* block too). What does it do —
  download, inject, persist? Parent process (Office → PowerShell = phishing pattern). Network
  egress (Sysmon 3/22).
- **Response:** Isolate, collect the script, block the C2 domain/IP, hunt for the same block
  elsewhere.
- **Exercised by:** [Sim 4 — Lateral Movement](../Attack-Simulations/04-lateral-movement.md).

## DET-0012 — Defender disabled / tampered
- **ATT&CK:** T1562.001 (Impair Defenses)
- **Source:** Defender 5001 (real-time protection disabled), 5010 (AV disabled), 4104 (`Add-MpPreference -ExclusionPath`)
- **Logic:** Any real-time-protection-disabled event, exclusion added, or `Set-MpPreference
  -DisableRealtimeMonitoring $true` in script-block logs.
- **Example alert:** `Add-MpPreference -ExclusionPath C:\Temp` executed on `WKS01`.
- **Investigation:** Who/what disabled it? Authorized maintenance or precursor to malware? Check
  what executed in the exclusion path afterward.
- **Response:** Re-enable, investigate the surrounding activity, isolate if unexplained.

## DET-0013 — Security/audit log cleared or Sysmon stopped
- **ATT&CK:** T1070.001 (Clear Windows Event Logs), T1562.001
- **Source:** Security 1102 (audit log cleared), System 104 (a log cleared), Sysmon service stop
- **Logic:** Any 1102/104, or the Sysmon service stopping/uninstalling (System 7036/7045 + service
  state), or a gap in expected heartbeat telemetry.
- **Example alert:** Security log cleared on `WKS01` by `WKS01\localadmin`.
- **Investigation:** Log clearing is almost never legitimate on a server/workstation — treat as
  anti-forensics. What happened just before the gap? Use the centralized copy on the SIEM (which the
  attacker can't clear) to reconstruct.
- **Response:** Isolate, IR. This is why central forwarding exists — the SIEM copy survives.

## DET-0014 — Persistence: Run key / new service / scheduled task
- **ATT&CK:** T1547.001 (Registry Run Keys), T1543.003 (Windows Service), T1053.005 (Scheduled Task)
- **Source:** Sysmon 13 (Run/RunOnce/Services registry), System 7045, Security 4698 (scheduled task created)
- **Logic:** New autostart in a Run key, a new service with a non-standard binary, or a new scheduled
  task — especially pointing at temp/user-writable paths or script interpreters.
- **Example alert:** Run-key value `Updater` → `C:\Users\Public\u.ps1` set on `WKS01`.
- **Investigation:** What does the autostart launch? Signed? Path? Tie to the installing process and
  user. Hunt the same artifact fleet-wide.
- **Response:** Remove persistence, root-cause the initial access, IR.

## DET-0015 — New or modified GPO
- **ATT&CK:** T1484.001 (Group Policy Modification)
- **Source:** Security 5137 (directory object created), 5136 (object modified) on `groupPolicyContainer`
  / `gPLink` attributes
- **Logic:** Creation of a new GPO object, modification of an existing GPO, or a new `gPLink` on an OU
  — outside a change window / by a non-Tier-0 actor.
- **Example alert:** New GPO linked to `OU=Workstations` by `t1-jsmith` (not a Tier 0 admin).
- **Investigation:** GPOs are a powerful persistence/lateral mechanism (push a startup script/scheduled
  task to every targeted host). Who changed it, what setting, what scope? Diff the GPO.
- **Response:** Revert unauthorized GPO, scope what already applied (machines that ran it), IR.
- **Exercised by:** [Sim 5 — Privilege Escalation](../Attack-Simulations/05-privilege-escalation.md).

## DET-0016 — AD reconnaissance (SharpHound / BloodHound)
- **ATT&CK:** T1087 (Account Discovery), T1069 (Group Discovery), T1482 (Domain Trust Discovery)
- **Source:** Security 4661/4662 (DS object access), burst 4769 (TGS for many SPNs), 4688/Sysmon 1
  (`nltest`, `net group "Domain Admins" /domain`), heavy LDAP
- **Logic:** A single principal accessing an abnormally large number of directory objects in a short
  window, or rapid TGS requests across many SPNs, or known recon commands.
- **Example alert:** `jsmith` enumerated 600+ AD objects in 2m (SharpHound collection signature).
- **Investigation:** Is this a known admin/inventory tool or an attacker mapping paths? Correlate with
  the host and whether the account was recently compromised. SharpHound is loud — volume is the tell.
- **Response:** Investigate the host/account, review what paths they could have found, prioritize
  closing the BloodHound findings (Sim 6).
- **Exercised by:** [Sim 6 — BloodHound Analysis](../Attack-Simulations/06-bloodhound-analysis.md).

## DET-0017 — Tier violation: high-tier admin logon on a low-tier host
- **ATT&CK:** T1078 (Valid Accounts)
- **Source:** Security 4624 + account group context (from AD enrichment)
- **Logic:** A 4624 (any type) on a **Tier 2** host (`OU=Workstations`) or **Tier 1** host by an
  account that is a member of a **Tier 0** group (Domain/Enterprise Admins, `t0-*`), or a `t1-*`
  account on a Tier 2 host. The tier model says this should be *impossible* (denied by URA) — so any
  occurrence is either a misconfig or an attack.
- **Example alert:** `t0-admin` interactive logon on `WKS01`.
- **Investigation:** How did it bypass the Deny-logon URA? Is the deny GPO applied? Was the account
  compromised and the restriction recently removed (correlate DET-0015/0007)?
- **Response:** This is the alarm that backstops the whole tiering model — treat as Tier 0 incident:
  isolate, rotate, IR.

## DET-0018 — Mass account creation / deletion
- **ATT&CK:** T1136 (Create Account) / T1531 (Account Access Removal)
- **Source:** Security 4720 (created), 4726 (deleted)
- **Logic:** ≥ 5 × 4720 or ≥ 5 × 4726 by a single actor within 10 minutes.
- **Example alert:** 8 accounts deleted by `t1-jsmith` in 4m.
- **Investigation:** Bulk HR offboarding (expected, ticketed) vs. destructive action / persistence
  seeding. Check the actor, source, and whether a script/automation legitimately did it.
- **Response:** If unauthorized → halt, restore from AD Recycle Bin (deletions), disable actor, IR.

---

## Deploying these rules

- **Wazuh:** copy [`wazuh/local_rules.xml`](wazuh/local_rules.xml) to `/var/ossec/etc/rules/`,
  restart the manager, validate with `wazuh-logtest`. Rule IDs 100001–100018 map 1:1 to DET IDs.
- **Splunk:** the searches in [`splunk/detections.spl`](splunk/detections.spl) become saved
  searches / correlation searches; CIM field names assume the Windows + Sysmon TAs.
- **Sigma:** [`sigma/`](sigma/) holds one `.yml` per detection; compile with `sigma convert` to any
  supported backend (`-t splunk`, `-t wazuh`, `-t elasticsearch`, …).
