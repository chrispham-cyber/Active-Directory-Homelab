# Attack Simulation 05 — Privilege Escalation

> ⚠️ **Authorized lab only.** `corp.local` is an isolated lab I own.

| | |
|---|---|
| **ATT&CK** | T1078.002 (Domain Accounts), T1098 (Account Manipulation), T1484.001 (GPO Modification), T1003.006 (DCSync), T1562.001 (Impair Defenses) |
| **Attacker** | `KALI01`, holding `svc-sql` / a helpdesk-tier credential |
| **Goal** | Escalate from a low-privilege foothold to Tier 0 (Domain Admin) |
| **Detections** | DET-0007, DET-0008, DET-0012, DET-0013, DET-0014, DET-0015 |
| **Seeded weakness** | W3 — `GG-HelpDesk` is nested into `GG-T1-ServerAdmins` |

## 1. Objective

Show how a **misconfigured group nesting** turns a helpdesk account into a server admin, how that
foothold is leveraged toward domain dominance, and how each escalation action is detected.

## 2. Methodology

### 2.1 Discover the path (BloodHound — see Sim 6)
SharpHound reveals: `areed` (helpdesk) → `GG-HelpDesk` → **nested into** `GG-T1-ServerAdmins` →
local admin on `FS01`/`MGMT01`. A helpdesk user unexpectedly administers Tier 1 servers (W3).

### 2.2 Abuse Tier 1 access
Using helpdesk creds that now have server-admin rights, the attacker logs on to `MGMT01` (which holds
RSAT, the LAPS console, and — critically — is where Tier 1 admins operate). From there they harvest
Tier 1 admin credentials (Sim 4 technique) and look for a Tier 0 path.

### 2.3 Persistence / escalation primitives observed
Depending on what's reachable, the attacker attempts one or more:
- **Add self to a privileged group** (if write access exists): `net group "Domain Admins" attacker /add /domain` → 4728.
- **GPO abuse** (T1484.001): modify/link a GPO that runs a scheduled task as SYSTEM on targeted hosts → 5136/5137.
- **DCSync** (if it reaches replication rights): `impacket-secretsdump -just-dc` to pull KRBTGT/all hashes → 4662 with the replication GUID.
- **Defense evasion** first: `Add-MpPreference -ExclusionPath`, then clear logs (4104, 1102).

## 3. Detection

| Action | Event | Detection |
|---|---|---|
| Added to a privileged group | 4728/4732/4756 | **DET-0007** |
| New account elevated to DA | 4720 + 4728 | **DET-0008** |
| GPO created/linked/modified | 5136/5137 | **DET-0015** |
| Defender disabled / exclusion added | 5001/5010, 4104 | DET-0012 |
| Log cleared (anti-forensics) | 1102 / 104 | DET-0013 |
| Persistence (task/service/run key) | 4698, 7045, Sysmon 13 | DET-0014 |
| DCSync | 4662 replication access by non-DC | (hunt; add as needed) |

**Example Wazuh alert (DET-0007 → DET-0008):**
```
Rule 100007 (level 12) - DET-0007 attacker added to privileged group Domain Admins
Rule 100008 (level 13) - DET-0008 New/elevated Tier 0 admin: attacker -> Domain Admins
  MITRE: T1098, T1078.002
```

## 4. Investigation

1. **DET-0007/0008** — who was added to what, by whom (`SubjectUserName`), from where? No change
   ticket → unauthorized.
2. **Walk it back:** the actor was a helpdesk-tier account that *shouldn't* be able to do this →
   find the privilege source (the W3 nesting) via BloodHound (Sim 6).
3. **Check for anti-forensics first:** DET-0012/0013 often precede the loud action — look for a
   Defender exclusion or a cleared log just before.
4. **Scope Tier 0:** if DCSync or DA membership occurred, assume **full domain compromise** →
   KRBTGT rotation and the IR playbook's domain-compromise path.

## 5. Remediation

| Control | Action |
|---|---|
| **Fix the nesting (root cause)** | Remove `GG-HelpDesk` from `GG-T1-ServerAdmins`; helpdesk gets *only* delegated password-reset on `OU=Users` (AGDLP fix in `05-rbac-model.md`) |
| **Tiering** | Enforce Deny-logon URA so a Tier 2 account can't log on to Tier 1 even if mis-grouped (DET-0017 backstop) |
| **Restrict GPO editing** | Only Tier 0 admins can create/link GPOs; monitor with DET-0015 |
| **Protect replication rights** | Audit who holds `DS-Replication-Get-Changes*`; only DCs should |
| **Tamper-resistant logging** | Central forwarding means cleared local logs (DET-0013) are still in the SIEM |
| **Continuous audit** | `AuditReport.ps1` enumerates privileged group members weekly and flags nesting |

### Verification
After removing the nesting: BloodHound shows **no path** from `areed`/`GG-HelpDesk` to Tier 1/0;
helpdesk can reset passwords but cannot log on to servers; re-running the escalation fails at the
first step. Evidence: `Screenshots/sim05-*` (before/after BloodHound).

## 6. Interview soundbite

> "Most AD privilege escalation isn't a CVE — it's a group nesting or an ACL that grants more than
> intended. A helpdesk group nested into a server-admin group hands Tier 1 to Tier 2. The fix is
> RBAC discipline (AGDLP, no surprise nesting) plus tiering so the trust boundary holds even when
> someone fat-fingers a group. BloodHound finds the path; clean groups remove it."
