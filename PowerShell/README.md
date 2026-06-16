# PowerShell Automation

Idempotent PowerShell that builds and audits the `corp.local` enterprise lab. Re-running any
script is safe — existing objects are detected and skipped/updated, never duplicated.

## Prerequisites

- Run from **MGMT01** (with RSAT/`ActiveDirectory` + `GroupPolicy` modules) or directly on a DC.
- Run as a **Tier 0 / Domain Admin** for the build scripts; the audit/health scripts are read-only
  and run fine as a Tier 1 admin.
- PowerShell 5.1+ (Windows). All scripts support `-WhatIf` where they make changes.

## Run order

| # | Script | What it does | Idempotent | Changes AD |
|---|--------|--------------|:---:|:---:|
| 1 | `CreateOUs.ps1` | Builds the tiered OU tree; blocks Tier 0 inheritance; redircmp/redirusr | ✅ | ✅ |
| 2 | `CreateGroups.ps1` | Creates `GG-*`/`DL-*` groups and AGDLP nesting | ✅ | ✅ |
| 3 | `CreateUsers.ps1` | Creates 27 users from `users.csv`, maps to role groups, sets managers, service accounts | ✅ | ✅ |
| 4 | `Deploy-GPOs.ps1` | Creates + links baseline GPOs; sets registry-backed policy | ✅ | ✅ |
| – | `HealthCheck.ps1` | DC/replication/SYSVOL/time/DNS/FSMO health → HTML | n/a | ❌ (read-only) |
| – | `AuditReport.ps1` | Security audit (priv groups, Kerberoast/AS-REP, stale, policy) → HTML | n/a | ❌ (read-only) |

```powershell
# Full build (from MGMT01, as a Domain Admin)
.\CreateOUs.ps1
.\CreateGroups.ps1
.\CreateUsers.ps1 -SeedWeaknesses      # -SeedWeaknesses adds the intentional attack-lab targets
.\Deploy-GPOs.ps1

# Operate
.\HealthCheck.ps1
.\AuditReport.ps1
```

## `users.csv`

27 users across Executives, Finance, HR, IT, Developers, and HelpDesk. Columns:
`FirstName,LastName,SamAccountName,Department,Title,OU,RoleGroup,Manager`. Edit this file to
change the population — `CreateUsers.ps1` is data-driven from it.

## `-SeedWeaknesses` (attack-lab targets)

`CreateUsers.ps1 -SeedWeaknesses` deliberately creates the misconfigurations the attack
simulations exploit. **Lab only.** Each is documented in
[`../Architecture/03-active-directory-design.md`](../Architecture/03-active-directory-design.md#7-intentional-weaknesses-so-simulations-are-realistic):

| Flag | Object | Weakness | Used by |
|---|---|---|---|
| W1 | `svc-sql` | Standard account + SPN + weak password | Kerberoasting (Sim 2) |
| W2 | `jlegacy` | Kerberos pre-auth disabled | AS-REP roasting (Sim 3) |
| W5 | `jsmith` | Weak, sprayable password | Password spraying (Sim 1) |

## Notes on `Deploy-GPOs.ps1`

Registry-backed settings (Admin Templates, SmartScreen, USB, RDP NLA, SMB signing, PowerShell
logging, WEF, Defender ASR) are set programmatically. Security-template settings (password policy,
user-rights "Deny logon", advanced audit policy, Restricted Groups, Windows LAPS) are applied via
the GPO editor / `LGPO.exe` / Security Compliance Toolkit and documented step-by-step in
[`../Documentation/gpo-implementation.md`](../Documentation/gpo-implementation.md). The script
prints exactly which `[MANUAL/SCT]` items remain.

## Scheduling

`Automation/Register-ScheduledAudits.ps1` registers `HealthCheck.ps1` and `AuditReport.ps1` as
scheduled tasks (weekly) on MGMT01 and emails/saves the HTML reports to `Reports/`.
