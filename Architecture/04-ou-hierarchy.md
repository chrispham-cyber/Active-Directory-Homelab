# 04 — OU Hierarchy & GPO Link Strategy

## Design principles

OUs in this lab serve **two** jobs, and the structure is built around both:

1. **GPO targeting** — policy is linked to OUs, so the tree must group objects that should receive
   the same policy.
2. **Delegation** — admin rights are delegated at OU boundaries, so the tree must follow the
   Tier 0/1/2 trust model.

The default `Computers` and `Users` containers are **not** OUs and **cannot** have GPOs linked.
Every account and computer is therefore redirected/created into purpose-built OUs
(`redircmp` / `redirusr` set the default landing spots to staging OUs).

## Full OU tree

```
corp.local
│
├── OU=Domain Controllers          (built-in, Tier 0 — Default Domain Controllers Policy links here)
│
└── OU=CORP                         (top-level org container; block inheritance set selectively below)
    │
    ├── OU=Admin                    (Privileged Accounts — tiered)
    │   ├── OU=Tier0                (DA/EA companion admins: t0-*, T0 groups; inheritance BLOCKED)
    │   ├── OU=Tier1                (server admins: t1-*, T1 groups)
    │   └── OU=Tier2                (helpdesk/workstation admins: t2-*, T2 groups)
    │
    ├── OU=Users                    (standard, non-privileged identities by department)
    │   ├── OU=Executives
    │   ├── OU=Finance
    │   ├── OU=HR
    │   ├── OU=IT
    │   ├── OU=Developers
    │   └── OU=HelpDesk
    │
    ├── OU=Groups
    │   ├── OU=Roles                (GG-*  global, role/department groups)
    │   └── OU=Resources            (DL-*  domain local, resource/permission groups)
    │
    ├── OU=Servers                  (Tier 1 member servers: FS01, MGMT01)
    │
    ├── OU=Workstations             (Tier 2 endpoints: WKS01, WKS02)
    │
    ├── OU=ServiceAccounts          (svc-*, gMSAs; no interactive logon)
    │
    └── OU=Staging                  (redircmp/redirusr target; new objects quarantined here)
```

> Domain Controllers stay in the built-in `OU=Domain Controllers` because the **Default Domain
> Controllers Policy** and the DC-specific user-rights assignments expect them there. Moving DCs
> out is a classic mistake that breaks baseline DC hardening.

## Why this satisfies the required OUs

| Required OU (spec) | Where it lives here |
|---|---|
| Users | `OU=Users` (+ per-dept child OUs) |
| Groups | `OU=Groups` → `Roles` / `Resources` |
| Workstations | `OU=Workstations` |
| Servers | `OU=Servers` (+ `OU=Domain Controllers` for Tier 0) |
| Service Accounts | `OU=ServiceAccounts` |
| Privileged Accounts | `OU=Admin` → `Tier0/1/2` |

## GPO link map

GPOs are linked at the **narrowest** scope that achieves the intent. Detailed settings are in
[`../Documentation/gpo-implementation.md`](../Documentation/gpo-implementation.md).

| GPO | Linked to | Scope intent |
|---|---|---|
| `Default Domain Policy` | `corp.local` | Domain-wide account/password policy only (per Microsoft guidance — keep it minimal) |
| `Default Domain Controllers Policy` | `OU=Domain Controllers` | Baseline DC user-rights/audit |
| `BL-Tier0-DC-Hardening` | `OU=Domain Controllers` | CIS-aligned DC hardening, deny lower-tier logon |
| `BL-Tier0-Admin-Restrictions` | `OU=Admin/Tier0` | Protected Users behaviors, logon restrictions for T0 admins |
| `BL-Audit-Policy` | `OU=CORP` | Advanced Audit Policy applied org-wide |
| `BL-PowerShell-Logging` | `OU=CORP` | SBL / module logging / transcription |
| `BL-Server-Hardening` | `OU=Servers` | Tier 1 member-server hardening, RDP NLA |
| `BL-Workstation-Hardening` | `OU=Workstations` | Defender/ASR, SmartScreen, firewall, USB block |
| `BL-LAPS` | `OU=Servers`, `OU=Workstations` | Windows LAPS policy |
| `BL-Tier-LogonRestrictions` | `OU=Servers`, `OU=Workstations` | Deny T0/T1 admins from logging on down-tier |
| `BL-WEF-Subscription` | `OU=CORP` | Configure SubscriptionManager → WEC on MGMT01 |
| `BL-Sysmon` (if pushed via GPO) | `OU=CORP` | Deploy/maintain Sysmon service+config |

## Inheritance & precedence

- **Block Inheritance** is set on `OU=Admin/Tier0` so broad org policies can't accidentally weaken
  Tier 0 — Tier 0 gets only explicitly linked, hardened policy.
- **Enforced** is used sparingly (e.g., `BL-Audit-Policy`) so a downstream block can't disable
  auditing.
- LSDOU processing order (Local → Site → Domain → OU, child OU wins) is the model; link order and
  Enforced/Block resolve conflicts. This is explained for interviews in
  [`../Documentation/concepts-glossary.md`](../Documentation/concepts-glossary.md#group-policy-processing).

## Delegation (least privilege at the OU)

- **Help Desk** is delegated *only* "reset passwords / unlock accounts" on `OU=Users` — not on
  `OU=Admin`, not on servers. Done via the Delegation of Control Wizard → mapped to `GG-HelpDesk-PwReset`.
- **Tier 1 server admins** get local admin on `OU=Servers` machines (via Restricted Groups /
  LAPS-adjacent), not on DCs or workstations.
- No department user has any delegated rights over another OU.

## Build automation

This entire tree is created idempotently by
[`../PowerShell/CreateOUs.ps1`](../PowerShell/CreateOUs.ps1), which also sets `redircmp`/`redirusr`
to `OU=Staging` and applies the Tier 0 inheritance block.
