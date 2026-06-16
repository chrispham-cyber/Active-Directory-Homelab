# 01 — Architecture Overview

## Purpose

This document explains *what* was built and *why* each major decision was made. It is the entry
point for the rest of the `Architecture/` folder:

- `02-network-design.md` — subnets, VLANs, firewall rules
- `03-active-directory-design.md` — forest/domain/site design, DNS, FSMO, weaknesses-by-design
- `04-ou-hierarchy.md` — OU tree and GPO link strategy
- `05-rbac-model.md` — AGDLP groups and role-to-resource mapping
- `06-tiered-admin-model.md` — Tier 0/1/2 administration and credential containment

## The organization (scenario)

**Meridian Group** is a fictional ~1,200-employee financial services firm with a single
headquarters (HQ-NYC). The lab is a representative *slice* of that enterprise: enough hosts and
identities to exercise real enterprise patterns (tiering, AGDLP, WEF, SIEM) without 1,200 VMs.

This framing matters in interviews: every design choice below is justified for a company of this
size and risk profile (financial data = high-value target, regulatory pressure, insider risk).

## Logical architecture

The environment is organized around a **three-tier administrative model** (Microsoft's
"Enterprise Access Model" lineage). The network, OUs, GPOs, and admin accounts all align to the
same Tier 0/1/2 boundaries, so a single mental model governs the whole build.

| Tier | Contains | Trust meaning |
|---|---|---|
| **Tier 0** | Domain Controllers, AD itself, PKI, anything that can control identity | Compromise = total forest compromise |
| **Tier 1** | Member servers, applications, file services | Compromise = server/data compromise |
| **Tier 2** | Workstations, standard users | Compromise = endpoint/user compromise |

The cardinal rule: **a higher-tier credential must never be exposed on a lower-tier system.** A
Domain Admin logging into a workstation to "fix a printer" hands their hash to any Tier 2 malware.
The entire design exists to make that rule enforceable and observable.

## Physical / virtual inventory

7 lab VMs + 1 attacker, on Proxmox VE 8 (any type-1 hypervisor works; VMware notes in the network doc).

| Host | OS | vCPU/RAM (lab min) | Role |
|---|---|---|---|
| `DC01` | Windows Server 2022 | 2 / 4 GB | Forest root DC, PDC emulator, DNS, primary |
| `DC02` | Windows Server 2022 | 2 / 4 GB | DC, DNS, Global Catalog (redundancy) |
| `FS01` | Windows Server 2022 | 2 / 4 GB | File server, DFS-N, departmental shares |
| `MGMT01` | Windows Server 2022 | 2 / 4 GB | Mgmt/jump host, RSAT, **Windows Event Collector**, LAPS console |
| `SEC01` | Ubuntu Server 22.04 | 4 / 8 GB | Wazuh manager + indexer + dashboard |
| `WKS01` | Windows 11 Enterprise | 2 / 4 GB | Finance user endpoint |
| `WKS02` | Windows 11 Enterprise | 2 / 4 GB | Helpdesk user endpoint |
| `KALI01` | Kali Linux | 2 / 4 GB | Attacker (assumed-breach foothold) |

> **Sizing note:** Wazuh's indexer (OpenSearch) is the only memory-hungry component; 8 GB is the
> realistic floor. Everything else runs comfortably at 4 GB for a lab.

## Why these specific components

| Decision | Rationale | Alternative considered |
|---|---|---|
| **Two DCs** | DC redundancy is table-stakes in enterprise; lets me demonstrate replication health checks and survive one DC down. | One DC (rejected — unrealistic, no failover story). |
| **Separate management server (`MGMT01`)** | Gives a clean Tier 1 admin host and the WEC role a home, and models a Privileged Access Workstation pattern. | Admin from DC console (rejected — encourages bad habits, no WEC home). |
| **Wazuh over Splunk (primary)** | Free, open-source, full XDR feature set, runs on the Linux box I already operate; lets the whole lab stay free and reproducible. | Splunk (documented in parallel — better name recognition, license cost). |
| **Sigma as detection source of truth** | Vendor-neutral, portable, the industry lingua franca for shareable detections; compiles to both Splunk and Wazuh. | Writing native Splunk/Wazuh only (rejected — not portable, weaker portfolio signal). |
| **Sysmon + WEF (not just agents)** | WEF is the Microsoft-native, agentless collection method every Windows shop expects you to know; pairing it with Wazuh shows both worlds. | Wazuh agent only (still used, but WEF demonstrates Windows-native skill). |
| **Assumed-breach attacker** | Mirrors how real intrusions are detected (post-foothold), and keeps the focus on *detection*, not initial access. | External-only attacker (rejected — most identity attacks are post-access). |

## Data flow (telemetry)

```
[ Windows endpoints/servers ]
   • Sysmon (modular config)         → Microsoft-Windows-Sysmon/Operational
   • Security auditing (Adv. Audit)  → Security
   • PowerShell logging              → Microsoft-Windows-PowerShell/Operational
        │
        │  Windows Event Forwarding (source-initiated, Kerberos, GPO-pushed)
        ▼
[ MGMT01 — Windows Event Collector ] → ForwardedEvents
        │
        │  Wazuh agent (reads ForwardedEvents + local channels)
        ▼
[ SEC01 — Wazuh manager/indexer ]    → decoders → rules → alerts → dashboard
```

Rationale for the collector-based design: endpoints push to a single hardened WEC, and one Wazuh
agent on the collector ships normalized events. Per-host Wazuh agents are *also* enrolled for
endpoint-local visibility (FIM, SCA), giving both the Windows-native pipeline and agent telemetry.

## Security control themes (detailed in `Documentation/`)

1. **Least privilege** — AGDLP, no direct ACLs, helpdesk can't touch servers.
2. **Credential containment** — tiered admin accounts + `Deny logon` restrictions + Protected Users.
3. **Hardening baseline** — CIS-aligned GPOs (password, Defender/ASR, SMB, RDP, USB, audit).
4. **Local-admin password management** — Windows LAPS, unique rotating passwords per host.
5. **Visibility** — Sysmon + WEF + Wazuh covering auth, account mgmt, PowerShell, process lineage.
6. **Detection & response** — 18 ATT&CK-mapped detections + IR playbook.

## What "done" looks like (acceptance criteria)

- [ ] `repadmin /replsummary` clean across both DCs; `dcdiag` passes.
- [ ] 25+ users in correct OUs, mapped to `GG-*` role groups; resources ACL'd only via `DL-*`.
- [ ] `gpresult`/RSoP confirms baseline applies to the right tiers.
- [ ] Wazuh shows live events from every host; ForwardedEvents populating on `MGMT01`.
- [ ] All 6 simulations produce the expected alert(s) and a written investigation.
- [ ] `HealthCheck.ps1` and `AuditReport.ps1` run clean on a schedule.
