# Active Directory Enterprise Security Homelab

> A portfolio-grade, attack-tested Active Directory environment that demonstrates enterprise
> identity engineering, Group Policy hardening, security monitoring, detection engineering, and
> incident response — built, broken, detected, and documented end-to-end.

![Platform](https://img.shields.io/badge/Platform-Windows%20Server%202022-0078D6?logo=windows)
![Endpoints](https://img.shields.io/badge/Endpoints-Windows%2011%20Enterprise-0078D6?logo=windows11)
![SIEM](https://img.shields.io/badge/SIEM-Wazuh%204.x-1A2B4A)
![Detections](https://img.shields.io/badge/Detections-18%20(Sigma)-success)
![ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-mapped-red)
![IaC](https://img.shields.io/badge/Automation-PowerShell-5391FE?logo=powershell&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)

---

## TL;DR for Reviewers

I designed and built a multi-tier Active Directory forest for a fictional 1,200-seat financial
services firm (**Meridian Group**, domain `corp.local`), hardened it against the most common
identity attacks, instrumented it with a full Windows telemetry pipeline into a Wazuh SIEM, then
**executed six real attack simulations against it and detected every one** with documented,
MITRE-mapped detection logic. Everything — the AD build, the GPO baseline, the SIEM, and the
detections — is reproducible from the **PowerShell automation** and configuration in this repo.

**What this proves I can do:** stand up and secure Windows/AD infrastructure, design RBAC with
least privilege, write and validate detections, run an attack→detect→investigate→remediate loop,
and document it to an enterprise standard.

---

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [Architecture](#2-architecture)
3. [Technologies Used](#3-technologies-used)
4. [Network Design](#4-network-design)
5. [Active Directory Design](#5-active-directory-design)
6. [Security Controls (GPO Baseline)](#6-security-controls-gpo-baseline)
7. [Monitoring Stack](#7-monitoring-stack)
8. [Attack Simulations](#8-attack-simulations)
9. [Detection Engineering](#9-detection-engineering)
10. [Automation](#10-automation)
11. [Repository Map](#11-repository-map)
12. [How to Reproduce](#12-how-to-reproduce-this-lab)
13. [Lessons Learned](#13-lessons-learned)
14. [Skills Demonstrated](#14-skills-demonstrated--role-mapping)

---

## 1. Project Overview

| | |
|---|---|
| **Scenario** | Meridian Group, a fictional mid-market financial services firm (~1,200 employees). |
| **Forest / Domain** | Single forest, single domain: `corp.local` (NetBIOS `CORP`). |
| **Functional level** | Windows Server 2016 (the highest forest/domain functional level Microsoft ships — there is no 2019/2022 FFL). |
| **Hypervisor** | Proxmox VE 8 (VMware vSphere/Workstation equivalent noted in docs). |
| **Endpoints** | 2 Domain Controllers, 1 file server, 1 management/jump server, 2 Windows 11 workstations, 1 Linux SIEM. |
| **SIEM** | Wazuh 4.x (Splunk path documented as the enterprise alternative). |
| **Detection format** | [Sigma](https://github.com/SigmaHQ/sigma) as the canonical, vendor-neutral source of truth, compiled to Splunk SPL and Wazuh rules. |
| **Attacker** | Kali Linux, modeled as an **assumed-breach** foothold on the workstation VLAN. |

### Goals

- Build a **realistic enterprise** identity environment, not a flat single-DC classroom lab.
- Enforce a **tiered administration model** (Tier 0/1/2) and **least privilege** via AGDLP.
- Apply a **measurable security baseline** through Group Policy and prove enforcement.
- Achieve **end-to-end visibility**: Sysmon → Windows Event Forwarding → Wazuh.
- Run **adversary simulations** and close the loop: *attack → detect → investigate → remediate*.
- Make every component **reproducible** with documented PowerShell automation.

### Design assumptions (documented so they're defensible)

- `*.local` is used for the AD DNS namespace to keep the lab fully isolated/air-gapped. In
  production I would use a delegated public subdomain (e.g. `corp.meridian.com`) to avoid the
  mDNS/RFC 6762 reserved-use conflict. This trade-off is called out in
  [`Architecture/03-active-directory-design.md`](Architecture/03-active-directory-design.md).
- The lab intentionally seeds a small number of **weaknesses** (a SPN-bearing service account with
  a weak password, a user with Kerberos pre-auth disabled, an over-privileged helpdesk nesting)
  so the attack simulations have something realistic to find. Each is flagged in the AD design and
  fixed in the corresponding remediation section.

---

## 2. Architecture

High-level enterprise architecture (rendered diagrams in [`Diagrams/`](Diagrams/)):

```
                          ┌──────────────────────────────────────────┐
                          │            corp.local  (Site: HQ-NYC)      │
                          └──────────────────────────────────────────┘

  TIER 0 — Identity (10.10.10.0/24)        TIER 1 — Servers (10.10.20.0/24)
  ┌───────────────┐  ┌───────────────┐     ┌───────────────┐  ┌───────────────┐
  │ DC01          │  │ DC02          │     │ FS01          │  │ MGMT01        │
  │ WS2022        │  │ WS2022        │     │ WS2022        │  │ WS2022        │
  │ PDCe·DNS·ADDS │  │ DC·DNS·GC     │     │ DFS·Shares    │  │ RSAT·WEC·LAPS │
  └───────┬───────┘  └───────┬───────┘     └───────┬───────┘  └───────┬───────┘
          │                  │                     │                  │
  ┌───────┴──────────────────┴─────────────────────┴──────────────────┴───────┐
  │                          pfSense firewall / inter-VLAN ACLs                 │
  └───────┬──────────────────────────────────────────────────────┬────────────┘
          │                                                        │
  TIER 2 — Endpoints (10.10.30.0/24)              SOC / Monitoring (10.10.40.0/24)
  ┌──────────────┐ ┌──────────────┐ ┌──────────┐  ┌────────────────────────────┐
  │ WKS01 Win11  │ │ WKS02 Win11  │ │ KALI01   │  │ SEC01  Ubuntu 22.04        │
  │ Finance      │ │ Helpdesk     │ │ attacker │  │ Wazuh mgr+indexer+kibana   │
  └──────┬───────┘ └──────┬───────┘ └──────────┘  └──────────────▲─────────────┘
         │                │                                       │
         └── Sysmon ──────┴── WEF (source-initiated) ── WEC(MGMT01) ──► Wazuh agent ─┘
```

**Telemetry flow:** every Windows host runs **Sysmon** (modular config) and forwards Security,
PowerShell, and Sysmon channels via **Windows Event Forwarding** (source-initiated, Kerberos) to a
**Windows Event Collector** role on `MGMT01`. A Wazuh agent on the collector (and on each endpoint)
ships events to the **Wazuh manager** on `SEC01`, where Sigma-derived rules generate alerts.

See:
[`Architecture/01-architecture-overview.md`](Architecture/01-architecture-overview.md) ·
[`Diagrams/architecture-diagram.md`](Diagrams/architecture-diagram.md)

---

## 3. Technologies Used

| Layer | Technology |
|---|---|
| Hypervisor | Proxmox VE 8 (VMware alternative documented) |
| Directory | Windows Server 2022 — AD DS, DNS, AD-integrated zones |
| Endpoints | Windows 11 Enterprise 23H2 |
| Policy | Group Policy, Security Compliance Toolkit / CIS-aligned baseline, **Windows LAPS** |
| File services | DFS Namespaces, NTFS/share ACLs via AGDLP |
| Endpoint telemetry | **Sysmon** (modular config), Windows Security/PowerShell logging |
| Log transport | **Windows Event Forwarding** (WEF/WEC), source-initiated subscriptions |
| SIEM | **Wazuh 4.x** (manager, indexer, dashboard); Splunk path documented |
| Detection | **Sigma** → Splunk SPL / Wazuh rules; MITRE ATT&CK mapping |
| Automation | **PowerShell** (AD DS, GroupPolicy, reporting modules) |
| Offensive (lab only) | Kali, NetExec, Impacket, Rubeus, Kerbrute, Hashcat, BloodHound/SharpHound |

---

## 4. Network Design

Isolated lab behind a pfSense firewall with **deny-by-default inter-VLAN rules** that mirror a real
tiered network. Full rule table and rationale in
[`Architecture/02-network-design.md`](Architecture/02-network-design.md).

| Host | Role | OS | VLAN / Subnet | IP | Tier |
|---|---|---|---|---|---|
| `DC01` | PDC emulator, DNS, AD DS | WS2022 | 10 / 10.10.10.0/24 | 10.10.10.10 | 0 |
| `DC02` | DC, DNS, Global Catalog | WS2022 | 10 / 10.10.10.0/24 | 10.10.10.11 | 0 |
| `FS01` | File server, DFS-N | WS2022 | 20 / 10.10.20.0/24 | 10.10.20.20 | 1 |
| `MGMT01` | Mgmt/jump, RSAT, **WEC**, LAPS console | WS2022 | 20 / 10.10.20.0/24 | 10.10.20.25 | 1 |
| `SEC01` | Wazuh SIEM | Ubuntu 22.04 | 40 / 10.10.40.0/24 | 10.10.40.40 | SOC |
| `WKS01` | Finance workstation | Win11 Ent | 30 / 10.10.30.0/24 | 10.10.30.30 | 2 |
| `WKS02` | Helpdesk workstation | Win11 Ent | 30 / 10.10.30.0/24 | 10.10.30.31 | 2 |
| `KALI01` | Attacker (assumed breach) | Kali | 30 / 10.10.30.0/24 | 10.10.30.66 | — |

---

## 5. Active Directory Design

- **One forest, one domain, one site** (`HQ-NYC`) — appropriately sized; multi-domain is a
  liability, not a flex, for an org this size (documented reasoning).
- **Tiered OU model** so policy and delegation follow the Tier 0/1/2 trust boundary.
- **25+ users** across Executives, Finance, HR, IT, Developers, and HelpDesk.
- **AGDLP** group strategy: accounts → **G**lobal role groups (`GG-*`) → **D**omain **L**ocal
  resource groups (`DL-*`) → permissions on resources. No user or role group is ever ACL'd directly.
- **Tiered privileged accounts** (`t0-`, `t1-`, `t2-` companion admin accounts) — admins never use
  a single account across tiers.

OU hierarchy (full version in [`Architecture/04-ou-hierarchy.md`](Architecture/04-ou-hierarchy.md)):

```
corp.local
└── OU=CORP
    ├── OU=Admin            # privileged accounts + tier groups
    │   ├── OU=Tier0        #   DA/EA companion admins, T0 groups
    │   ├── OU=Tier1        #   server admins, T1 groups
    │   └── OU=Tier2        #   helpdesk/workstation admins, T2 groups
    ├── OU=Users
    │   ├── OU=Executives   OU=Finance   OU=HR
    │   ├── OU=IT           OU=Developers  OU=HelpDesk
    ├── OU=Groups
    │   ├── OU=Roles        # GG-* global role groups
    │   └── OU=Resources    # DL-* domain local resource groups
    ├── OU=Servers          # Tier 1 member servers (DCs stay in Domain Controllers OU = Tier 0)
    ├── OU=Workstations
    ├── OU=ServiceAccounts
    └── OU=Staging          # new/disabled objects land here first
```

Design docs:
[`03-active-directory-design.md`](Architecture/03-active-directory-design.md) ·
[`04-ou-hierarchy.md`](Architecture/04-ou-hierarchy.md) ·
[`05-rbac-model.md`](Architecture/05-rbac-model.md) ·
[`06-tiered-admin-model.md`](Architecture/06-tiered-admin-model.md)

---

## 6. Security Controls (GPO Baseline)

Full settings, paths, and the screenshots that prove enforcement live in
[`Documentation/gpo-implementation.md`](Documentation/gpo-implementation.md) and
[`Documentation/security-baseline.md`](Documentation/security-baseline.md).

| Control area | What was enforced | Evidence |
|---|---|---|
| **Password & lockout** | 14-char min, complexity, 24 history, lockout 5/15 min; fine-grained PSO for admins/service accounts | `Screenshots/gpo-password-policy.png` |
| **Endpoint hardening** | Defender + ASR rules, SmartScreen, firewall on all profiles | `gpo-defender-asr.png` |
| **Audit logging** | Advanced Audit Policy: logon, account mgmt, object access, DS access, PowerShell SBL/module/transcription | `gpo-audit-policy.png` |
| **Admin controls** | Local admin rights stripped from users; **Restricted Groups**; **Windows LAPS** | `laps-password.png` |
| **System controls** | WSUS/Windows Update, RDP NLA + restricted users, USB storage blocked, SMBv1 off / signing required | `gpo-smb-hardening.png` |
| **Credential hygiene** | Deny Tier 0/1 admins from logging on to lower tiers (`Deny logon` URA), protected users group | `gpo-tier-logon-restrictions.png` |

> Screenshots are catalogued in [`Screenshots/README.md`](Screenshots/README.md) with the exact
> command/console used to produce each, so the evidence is reproducible, not decorative.

---

## 7. Monitoring Stack

- **Sysmon** on every Windows host using a modular, tuned configuration (process creation, network,
  image load, registry, WMI, named pipes, DNS). Config + rationale in
  [`Monitoring/sysmon/`](Monitoring/sysmon/).
- **Windows Event Forwarding** (source-initiated, Kerberos auth) collecting Security, PowerShell, and
  Sysmon channels to a **WEC** on `MGMT01`. Subscription XML and GPO in
  [`Monitoring/wef/`](Monitoring/wef/).
- **Wazuh 4.x** as SIEM (decoders/rules in [`Monitoring/wazuh/`](Monitoring/wazuh/)); a parallel
  **Splunk** ingest path (inputs/props) is documented in [`Monitoring/splunk/`](Monitoring/splunk/).

Data sources collected: authentication (4624/4625/4768/4769/4771), account & group management
(4720/4722/4724/4728/4732/4756), privileged use, PowerShell (4103/4104), and full Sysmon process
lineage. End-to-end guide: [`Documentation/monitoring-guide.md`](Documentation/monitoring-guide.md).

---

## 8. Attack Simulations

Each simulation follows the same rigor: **Objective → Methodology → Detection → Investigation →
Remediation**, with the exact commands run and the resulting telemetry.

| # | Simulation | Key ATT&CK techniques | Detected by |
|---|---|---|---|
| 1 | [Password Spraying](Attack-Simulations/01-password-spraying.md) | T1110.003 | DET-0001/0002 |
| 2 | [Kerberoasting](Attack-Simulations/02-kerberoasting.md) | T1558.003 | DET-0005 |
| 3 | [AS-REP Roasting](Attack-Simulations/03-asrep-roasting.md) | T1558.004 | DET-0006 |
| 4 | [Lateral Movement](Attack-Simulations/04-lateral-movement.md) | T1021.002, T1570, T1569.002 | DET-0009/0010/0011 |
| 5 | [Privilege Escalation](Attack-Simulations/05-privilege-escalation.md) | T1078.002, T1098, T1484.001 | DET-0012/0013/0014 |
| 6 | [BloodHound Attack-Path Analysis](Attack-Simulations/06-bloodhound-analysis.md) | T1087, T1069, T1482 | DET-0016 + design fixes |

---

## 9. Detection Engineering

**18 detections**, authored in Sigma and compiled to Splunk SPL and Wazuh rules. Each entry has a
name, ATT&CK mapping, data source, logic, an example alert, and an investigation workflow.

Full catalog: [`Detection-Rules/README.md`](Detection-Rules/README.md). Examples:

| ID | Detection | ATT&CK | Source |
|---|---|---|---|
| DET-0001 | Multiple failed logons (brute force) | T1110 | 4625 |
| DET-0002 | Password spraying (1 password → many accounts) | T1110.003 | 4625/4771 |
| DET-0005 | Kerberoasting — TGS RC4 for SPN accounts | T1558.003 | 4769 |
| DET-0006 | AS-REP roasting — preauth-disabled request | T1558.004 | 4768 |
| DET-0007 | New member added to a privileged group | T1098 | 4728/4732/4756 |
| DET-0008 | New domain admin created/elevated | T1078.002 | 4720+4728 |
| DET-0011 | Suspicious PowerShell (encoded/downloadcradle) | T1059.001 | 4104/Sysmon 1 |
| DET-0013 | Security/audit log cleared or Sysmon stopped | T1070.001/T1562.001 | 1102/Sysmon |
| DET-0015 | New GPO created or linked | T1484.001 | 5136/5137 |
| … | *(full list of 18 in the catalog)* | | |

---

## 10. Automation

Idempotent PowerShell that builds and audits the environment — run them in order to reproduce the lab.

| Script | Purpose |
|---|---|
| [`PowerShell/CreateOUs.ps1`](PowerShell/CreateOUs.ps1) | Builds the tiered OU tree |
| [`PowerShell/CreateGroups.ps1`](PowerShell/CreateGroups.ps1) | Creates AGDLP role/resource groups + nesting |
| [`PowerShell/CreateUsers.ps1`](PowerShell/CreateUsers.ps1) | Bulk-creates 25+ users from `users.csv`, places & group-maps them |
| [`PowerShell/Deploy-GPOs.ps1`](PowerShell/Deploy-GPOs.ps1) | Imports/creates and links the GPO baseline |
| [`PowerShell/HealthCheck.ps1`](PowerShell/HealthCheck.ps1) | DCDIAG/replication/SYSVOL/time/DNS health report |
| [`PowerShell/AuditReport.ps1`](PowerShell/AuditReport.ps1) | Security audit: stale accounts, privileged group members, SPN/preauth findings, password policy |
| [`Automation/`](Automation/) | Sysmon/LAPS/WEF deployment helpers + scheduled audit task |

---

## 11. Repository Map

```
.
├── README.md                  ← you are here
├── Architecture/              ← design docs (overview, network, AD, OUs, RBAC, tiering)
├── Diagrams/                  ← Mermaid diagrams (architecture, network, OU, attack paths)
├── Documentation/             ← baseline, GPO, monitoring, IR, interview concept guides
├── Detection-Rules/           ← Sigma (canonical) + Splunk + Wazuh, plus the catalog
├── Attack-Simulations/        ← 6 full attack→detect→remediate reports
├── PowerShell/                ← build + audit automation and users.csv
├── Monitoring/                ← Sysmon, WEF, Wazuh, Splunk configs
├── Screenshots/               ← evidence index (what to capture + how)
├── Reports/                   ← report templates + executive summary
├── Automation/                ← deployment helpers and scheduled tasks
└── Career/                    ← resume bullets, interview prep, 30-day roadmap
```

---

## 12. How to Reproduce This Lab

Condensed below. **Full copy-paste runbook (commands, validation, evidence capture, troubleshooting):
[`Documentation/lab-build-runbook.md`](Documentation/lab-build-runbook.md)**; week-by-week plan:
[`Career/30-day-roadmap.md`](Career/30-day-roadmap.md).

1. **Hypervisor & networking** — create the four VLANs and pfSense rules (`Architecture/02-network-design.md`).
2. **Promote AD** — install AD DS on `DC01`, create forest `corp.local`, add `DC02`.
3. **Build the directory** — run `CreateOUs.ps1` → `CreateGroups.ps1` → `CreateUsers.ps1` from `MGMT01`.
4. **Apply policy** — run `Deploy-GPOs.ps1`; validate with `gpresult` / RSoP (screenshots).
5. **Instrument** — deploy Sysmon + WEF (Automation/), stand up Wazuh on `SEC01`, enroll agents.
6. **Load detections** — import Wazuh rules from `Detection-Rules/wazuh/`.
7. **Attack & detect** — run each simulation, capture alerts, write up the investigation.
8. **Audit** — schedule `HealthCheck.ps1` and `AuditReport.ps1`.

> ⚠️ **Lab use only.** The offensive content targets systems I own in an isolated network. Never run
> it against infrastructure you are not explicitly authorized to test.

---

## 13. Lessons Learned

- **Tiering is the highest-leverage control.** Most of the BloodHound attack paths I found collapsed
  the moment Tier 0 logon restrictions and clean group nesting were enforced — far more impactful
  than any single endpoint setting.
- **Detections are only as good as the telemetry.** Half the early "misses" were logging gaps
  (PowerShell script-block logging off, Sysmon not tuned), not bad rules. Visibility first, logic second.
- **RC4 in Kerberos is a smell.** Forcing AES and watching for `0x17` ticket encryption turned
  Kerberoasting from invisible into a one-line query.
- **Least privilege beats detection.** The fastest "fix" for several attacks was deleting an
  unnecessary group membership — prevention I could prove, not just alert on.
- **Automation pays for itself.** Rebuilding the directory from scripts (vs. clicking) let me tear
  down and re-test detections repeatedly without drift.

---

## 14. Skills Demonstrated → Role Mapping

| Capability shown here | Relevant roles |
|---|---|
| AD DS, DNS, GPO, RBAC, LAPS, tiering | Jr Sysadmin · Windows Admin · IAM Analyst |
| Sysmon, WEF, Wazuh, log pipeline, triage | SOC Analyst · Blue Team · Security Analyst |
| Sigma authoring, ATT&CK mapping, tuning | Detection Engineer Intern |
| Attack simulation + remediation | Jr Penetration Tester · Security Engineer Intern |
| BloodHound, attack-path analysis, hardening | Security Analyst · Vulnerability Analyst |
| PowerShell automation & reporting | Sysadmin · Security Engineer |

See [`Career/`](Career/) for resume bullets, the 30-day roadmap, and interview prep:
- [`interview-practice.md`](Career/interview-practice.md) — behavioral / screening Q&A + mock round
- [`technical-interview-qa.md`](Career/technical-interview-qa.md) — technical Q&A (AD, Kerberos, GPO, SIEM, attacks, IR)
- [`interview-prep.md`](Career/interview-prep.md) — cheat-sheet + 60-second pitch ·
  [`../Documentation/concepts-glossary.md`](Documentation/concepts-glossary.md) — deep dives

---

### Author

Cybersecurity student building toward a SOC / blue-team / identity engineering role.
Contact details intentionally omitted from the public repo — see resume.

*Built in an isolated lab. All hostnames, users, and the “Meridian Group” organization are fictional.*
