# 05 — RBAC Model (AGDLP)

## The strategy in one sentence

**Accounts** go into **Global** role groups, Global groups nest into **Domain Local** resource
groups, and **Permissions** are assigned only to the Domain Local groups — **A → G → DL → P**.

This is the Microsoft-recommended group strategy and the backbone of least privilege in AD.

## Why AGDLP (the interview answer)

- **Single point of change.** A resource's ACL lists exactly one Domain Local group. You never
  re-ACL a folder again — you change *membership*, not *permissions*.
- **Clean separation of "who" and "what."** Global groups answer *who someone is* (their role:
  Finance, HelpDesk). Domain Local groups answer *what may be accessed* (the Finance share, RW).
- **Scales across trusts.** Global groups can be added to Domain Local groups in trusting domains;
  the model survives growth into multiple domains without redesign.
- **Auditable.** "Who can write to the Finance share?" = expand one DL group. "What can Finance
  touch?" = look at where the Global group is nested.

**Anti-pattern this avoids:** assigning users (or even Global groups) directly to folder ACLs.
That spreads permissions across thousands of ACLs and makes both review and revocation impossible.

## Naming convention

| Prefix | Scope | Meaning | Example |
|---|---|---|---|
| `GG-` | Global | Role / department membership | `GG-Finance-Users` |
| `DL-` | Domain Local | Resource + access level | `DL-Finance-Share-RW` |
| `svc-` | — | Service account | `svc-sql` |
| `t0-/t1-/t2-` | — | Tiered privileged account | `t1-jsmith` |

> Universal groups are intentionally not used — they're a multi-domain construct and add GC
> replication weight with no benefit in a single domain. Noted to show I know *when* to use them.

## Global role groups (the "who")

| Global group | Members (examples) | Represents |
|---|---|---|
| `GG-Executives` | CEO, CFO, COO | Executive staff |
| `GG-Finance-Users` | Finance dept users | Finance role |
| `GG-HR-Users` | HR dept users | HR role |
| `GG-IT-Staff` | IT generalists | IT role |
| `GG-Developers` | Dev team | Developer role |
| `GG-HelpDesk` | Helpdesk technicians | Tier 2 support role |
| `GG-HelpDesk-PwReset` | Helpdesk (delegated) | Password-reset delegation holder |
| `GG-T1-ServerAdmins` | `t1-*` accounts | Tier 1 server administration |
| `GG-T2-WorkstationAdmins` | `t2-*` accounts | Tier 2 workstation administration |

## Domain Local resource groups (the "what")

| Domain Local group | Granted on | Access |
|---|---|---|
| `DL-Finance-Share-RW` | `\\FS01\Finance` (NTFS) | Modify |
| `DL-Finance-Share-RO` | `\\FS01\Finance` | Read |
| `DL-HR-Share-RW` | `\\FS01\HR` | Modify |
| `DL-Dept-Public-RW` | `\\FS01\Public` | Modify |
| `DL-Apps-Deploy-RO` | `\\FS01\Software` | Read |
| `DL-FS01-LocalAdmins` | `FS01` local Administrators | Server admin (via Restricted Groups) |
| `DL-WKS-LocalAdmins` | Workstation local Administrators | Workstation admin (via Restricted Groups) |
| `DL-RDP-Servers` | "Allow log on through RDS" on Tier 1 | Server RDP |

## Role → resource mapping (the nesting)

This is the AGDLP wiring — **Global nests into Domain Local**:

| Global (role) | Nested into Domain Local (resource) | Net effect |
|---|---|---|
| `GG-Finance-Users` | `DL-Finance-Share-RW`, `DL-Dept-Public-RW` | Finance users get Modify on Finance + Public |
| `GG-HR-Users` | `DL-HR-Share-RW`, `DL-Dept-Public-RW` | HR users get Modify on HR + Public |
| `GG-Executives` | `DL-Finance-Share-RO`, `DL-HR-Share-RO`, `DL-Dept-Public-RW` | Execs read Finance/HR, write Public |
| `GG-Developers` | `DL-Apps-Deploy-RO`, `DL-Dept-Public-RW` | Devs read Software, write Public |
| `GG-IT-Staff` | `DL-Dept-Public-RW` | IT baseline access |
| `GG-T1-ServerAdmins` | `DL-FS01-LocalAdmins`, `DL-RDP-Servers` | T1 admins administer Tier 1 servers |
| `GG-T2-WorkstationAdmins` | `DL-WKS-LocalAdmins` | T2 admins administer workstations |

> Users are **never** placed directly in a `DL-*` group, and `DL-*` groups are **never** placed in
> another domain's resources here (single domain). The only nesting direction is `GG-* → DL-*`.

## Built-in privileged groups (kept minimal)

| Group | Intended members | Notes |
|---|---|---|
| Enterprise Admins | (empty in steady state) | Populated only for forest-level changes, then emptied |
| Domain Admins | `t0-admin` (1–2 accounts) | Tier 0 only; never used on Tier 1/2 |
| Schema Admins | (empty in steady state) | Populated only for schema changes |
| Administrators (domain) | DA + EA by default | Not directly modified |

**Weakness-by-design (W3):** during initial build, `GG-HelpDesk` is mistakenly nested into
`GG-T1-ServerAdmins` (helpdesk → server admin). BloodHound (Sim 6) surfaces this as an attack path;
the RBAC remediation removes the nesting. This demonstrates both the *risk of bad nesting* and the
*detection/cleanup*.

## Validation

- `AuditReport.ps1` enumerates members of every privileged group and flags unexpected entries.
- For any resource: `Get-Acl` shows exactly one `DL-*` group per access level — no users, no `GG-*`.
- Automated build: [`../PowerShell/CreateGroups.ps1`](../PowerShell/CreateGroups.ps1) creates all
  `GG-*`/`DL-*` groups and performs the nesting above.
