# 06 — Tiered Administration Model

## The problem tiering solves

The single most damaging pattern in AD is **credential theft + reuse**: an attacker lands on a
workstation, steals a cached/privileged credential, and replays it to a Domain Controller. The
fix isn't a single setting — it's an architecture that **prevents high-value credentials from ever
appearing on low-value systems**, and detects it when someone tries.

This is Microsoft's tiered administration model (the predecessor/companion to the Enterprise Access
Model and Privileged Access Workstations).

## The three tiers

| Tier | Assets | Example accounts | A compromise means |
|---|---|---|---|
| **Tier 0** | DCs, AD DS, ADCS, anything that can grant domain control | `t0-admin`, Domain/Enterprise Admins | Full forest compromise |
| **Tier 1** | Member servers, applications, data (FS01, MGMT01) | `t1-jsmith`, `GG-T1-ServerAdmins` | Server/data compromise |
| **Tier 2** | Workstations, standard users | `t2-areed`, `GG-T2-WorkstationAdmins` | Endpoint/user compromise |

## The rules (control plane)

1. **No cross-tier logon.** A Tier 0 credential is used only on Tier 0 systems. Same for Tier 1/2.
2. **Separate accounts per tier.** A human who administers servers and workstations has *two*
   admin accounts (`t1-` and `t2-`) plus their normal user account — three identities, never merged.
3. **Admin accounts never browse/email.** Privileged accounts have no mailbox and no internet; they
   exist only to administer their tier.
4. **Lower tiers can't control higher tiers.** Tier 2 admins have zero rights on Tier 0/1.

## How the rules are enforced (not just policy on paper)

| Control | Mechanism | Where |
|---|---|---|
| Tier 0 admins can't log on to Tier 1/2 | `Deny log on locally` + `Deny log on through RDS` + `Deny access from network` URA, scoped to `t0-*`/`GG-T0-*` | `BL-Tier-LogonRestrictions` on `OU=Servers`,`OU=Workstations` |
| Tier 1 admins can't log on to Tier 2 | Same `Deny logon` URA scoped to `t1-*` | `BL-Workstation-Hardening` |
| Workstations can't reach DCs for mgmt | pfSense deny RDP/WinRM 30→10 | Network design |
| Credential theft hardened | **Protected Users** group for all `t0-*`/`t1-*` (no NTLM, no delegation, no long-lived TGT, no DES/RC4) | `BL-Tier0-Admin-Restrictions` |
| Cached creds limited | `Interactive logon: Number of previous logons to cache = 0–1` on servers | hardening GPOs |
| Delegation abuse blocked | Tier 0 accounts marked **"Account is sensitive and cannot be delegated"** | account flags |

> **Protected Users** is a high-value, low-effort control worth calling out in interviews: members
> can't use NTLM, WDigest, CredSSP, or unconstrained delegation, and get a short (4-hour) TGT with
> AES only. It directly defeats pass-the-hash and over-broad delegation for your most sensitive
> accounts — at the cost of breaking anything that *relies* on those weak mechanisms (which is the
> point, but must be tested).

## Privileged Access Workstation (PAW) concept

- **Tier 0** administration is performed from the DC console or a dedicated, hardened PAW — never
  from a general-purpose workstation.
- **`MGMT01`** serves as the **Tier 1 admin host / jump server**: RSAT, the LAPS console, and the
  Windows Event Collector live here. Tier 1 admins RDP to `MGMT01`, then administer servers.
- The clean-source principle: you administer a system only from one of *equal or higher* trust.

## Account inventory (privileged)

| Account | Tier | Member of | Logon allowed on |
|---|---|---|---|
| `t0-admin` | 0 | Domain Admins (+ EA when needed) | DCs / PAW only |
| `t1-jsmith` | 1 | `GG-T1-ServerAdmins` | `MGMT01`, Tier 1 servers |
| `t2-areed` | 2 | `GG-T2-WorkstationAdmins`, `GG-HelpDesk-PwReset` | Workstations |
| `jsmith` / `areed` | (user) | dept role groups | normal workstation logon |
| `svc-*` / gMSA | — | `OU=ServiceAccounts` | service logon only (deny interactive) |

## Mapping to the rest of the lab

- **OUs** mirror tiers (`OU=Admin/Tier0/1/2`) so logon-restriction GPOs target cleanly — see
  [`04-ou-hierarchy.md`](04-ou-hierarchy.md).
- **Detections** watch for tier violations: a `t0-*` logon on a workstation (4624 on a Tier 2 host
  by a Tier 0 account) is a high-severity alert (DET-0017), and the *whole point* of the model is
  that such an event should be impossible-then-alerted.
- **BloodHound** (Sim 6) is used to *prove* there are no unintended cross-tier paths after the model
  is enforced — the before/after is the strongest single piece of evidence in the portfolio.

## Why this is the headline of the project

In the lessons-learned I note that tiering collapsed most attack paths. That's the real-world
truth: endpoint settings are valuable, but **credential containment is what stops a workstation
compromise from becoming a domain compromise.** Demonstrating that I designed, enforced, *and
validated* it is the difference between "I clicked through an AD install" and "I understand how AD
gets owned and how to stop it."
