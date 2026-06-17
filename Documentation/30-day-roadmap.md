# 30-Day Implementation Roadmap

A realistic, evenings-and-weekends plan to build the lab in this repo from scratch. Each day lists
the deliverable and the repo doc that guides it. Adjust pace to your schedule — the *order* is what
matters (you can't detect attacks before you have telemetry).

**Legend:** 🟢 build · 🔵 configure · 🔴 attack · 📝 document

## Week 1 — Foundation (infrastructure + AD)

| Day | Deliverable | Guide |
|---|---|---|
| 1 | 🟢 Hypervisor ready; create 4 VLANs + pfSense; firewall rules | `Architecture/02-network-design.md` |
| 2 | 🟢 Install Windows Server 2022 on DC01/DC02, FS01, MGMT01; static IPs | `Architecture/01-architecture-overview.md` |
| 3 | 🔵 Promote DC01 → forest `corp.local`; DNS zones, time (PDCe → NTP) | `Architecture/03-active-directory-design.md` |
| 4 | 🔵 Add DC02 (DC+GC+DNS); verify `repadmin /replsummary`, `dcdiag` | `PowerShell/HealthCheck.ps1` |
| 5 | 🟢 Run `CreateOUs.ps1` → tiered OU tree; set redircmp/redirusr | `Architecture/04-ou-hierarchy.md` |
| 6 | 🟢 Run `CreateGroups.ps1` (AGDLP) + `CreateUsers.ps1 -SeedWeaknesses` | `Architecture/05-rbac-model.md` |
| 7 | 🟢 Join FS01/MGMT01; install RSAT on MGMT01; build DFS shares + AGDLP ACLs | `Architecture/05-rbac-model.md` |

**Checkpoint:** forest healthy, 27 users in correct OUs mapped to role groups, shares ACL'd only via
`DL-*` groups.

## Week 2 — Hardening (Group Policy + endpoints)

| Day | Deliverable | Guide |
|---|---|---|
| 8 | 🟢 Build WKS01/WKS02 (Win11 Ent), domain-join, into `OU=Workstations` | — |
| 9 | 🔵 Import Microsoft SCT baselines (DC, member server, Win11); link to tier OUs | `Documentation/security-baseline.md` |
| 10 | 🔵 Run `Deploy-GPOs.ps1`; password/lockout policy + PSO | `Documentation/gpo-implementation.md` §1 |
| 11 | 🔵 Advanced Audit Policy + PowerShell logging GPOs; verify 4104/auditpol | `gpo-implementation.md` §2–3 |
| 12 | 🔵 Workstation/server hardening: Defender ASR, SmartScreen, SMB, RDP, USB | `gpo-implementation.md` §4–5 |
| 13 | 🔵 Deploy **Windows LAPS** (schema, GPO, delegation); verify `Get-LapsADPassword` | `gpo-implementation.md` §6 |
| 14 | 🔵 Tiering: Deny-logon URA + Protected Users + Restricted Groups; test cross-tier deny | `Architecture/06-tiered-admin-model.md` |

**Checkpoint:** `gpresult`/RSoP confirms each tier gets the right policy; a Tier 0 account is denied
logon to a workstation.

## Week 3 — Visibility (telemetry + SIEM)

| Day | Deliverable | Guide |
|---|---|---|
| 15 | 🔵 Stage + deploy **Sysmon** fleet-wide (GPO startup + `Deploy-Sysmon.ps1`) | `Monitoring/sysmon/` |
| 16 | 🔵 Stand up **WEC** on MGMT01; create subscription; point clients via GPO | `Monitoring/wef/` |
| 17 | 🔵 Verify `ForwardedEvents` populating; fix WinRM/Event Log Readers as needed | `Monitoring/wef/README.md` |
| 18 | 🟢 Build SEC01 (Ubuntu); install **Wazuh** (manager+indexer+dashboard) | `Monitoring/wazuh/` |
| 19 | 🔵 Enroll Wazuh agents (incl. MGMT01 reading ForwardedEvents); FIM + SCA | `Monitoring/wazuh/README.md` |
| 20 | 🔵 Load detections (`Detection-Rules/wazuh/local_rules.xml`); `wazuh-logtest` | `Detection-Rules/README.md` |
| 21 | 🔵 Validate pipeline: test bad logon → 4625 on host → ForwardedEvents → Wazuh alert | `Documentation/monitoring-guide.md` §7 |

**Checkpoint:** live events from every host in Wazuh; at least one DET-XXXX fires on a synthetic test.

## Week 4 — Adversary testing + polish

| Day | Deliverable | Guide |
|---|---|---|
| 22 | 🟢 Stand up KALI01; install NetExec, Impacket, Kerbrute, Hashcat, BloodHound | `Attack-Simulations/` |
| 23 | 🔴 Sim 1 Password Spraying → DET-0002/0003; investigate; remediate 📝 | `Attack-Simulations/01-*` |
| 24 | 🔴 Sim 2 Kerberoasting + Sim 3 AS-REP → DET-0005/0006; remediate 📝 | `Attack-Simulations/02-*`,`03-*` |
| 25 | 🔴 Sim 6 BloodHound collection; capture **before** path graph | `Attack-Simulations/06-*` |
| 26 | 🔴 Sim 4 Lateral Movement (LSASS, PtH, PsExec) → DET-0009/0010 📝 | `Attack-Simulations/04-*` |
| 27 | 🔴 Sim 5 Privilege Escalation → DET-0007/0008/0015; remediate nesting 📝 | `Attack-Simulations/05-*` |
| 28 | 🔵 Re-run BloodHound; capture **after** (no-path) graph; verify all fixes | `Attack-Simulations/06-*` |
| 29 | 🔵 Schedule audits (`Register-ScheduledAudits.ps1`); generate health + audit reports | `Automation/` |
| 30 | 📝 Finalize README, polish docs, **push to GitHub** | `README.md` |

**Checkpoint:** every simulation has a written report and remediation; the repo is public and the README renders cleanly.

## Pacing options

- **Aggressive (2 weeks):** double up (build + harden in week 1; monitor + attack in week 2). Doable
  if you have full days.
- **Relaxed (6–8 weeks):** one or two tasks per evening. Totally fine — depth beats speed.

## Definition of done

- [ ] All Week-1→4 checkpoints met.
- [ ] 6/6 simulations detected, investigated, remediated, and documented.
- [ ] `HealthCheck`/`AuditReport` run clean on a schedule.
- [ ] Repo pushed; README + diagrams render.
