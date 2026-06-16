# 02 — Network Design

## Goals

1. Mirror an enterprise **segmented network** where the admin tier model is enforced at L3.
2. Default-deny inter-VLAN traffic; only explicitly required flows are allowed.
3. Keep the lab **isolated** from the home/production LAN and the internet (except controlled updates).

## Addressing plan

Private space `10.10.0.0/16`, carved into per-tier /24s. The third octet encodes the tier, which
makes firewall rules and log triage instantly readable (`10.10.30.x` = a workstation).

| VLAN | Subnet | Purpose | Gateway | DHCP |
|---|---|---|---|---|
| 10 | `10.10.10.0/24` | **Tier 0** — Domain Controllers / identity | `10.10.10.1` | Static only |
| 20 | `10.10.20.0/24` | **Tier 1** — member servers | `10.10.20.1` | Static only |
| 30 | `10.10.30.0/24` | **Tier 2** — workstations | `10.10.30.1` | DHCP (DC-hosted) |
| 40 | `10.10.40.0/24` | **SOC** — monitoring | `10.10.40.1` | Static only |

### Host addresses

| Host | IP | Notes |
|---|---|---|
| pfSense | `.1` in each VLAN | Inter-VLAN router/firewall |
| `DC01` | `10.10.10.10` | DNS primary, PDCe |
| `DC02` | `10.10.10.11` | DNS secondary, GC |
| `FS01` | `10.10.20.20` | DFS-N, shares |
| `MGMT01` | `10.10.20.25` | RSAT, WEC, LAPS |
| `SEC01` | `10.10.40.40` | Wazuh |
| `WKS01` | `10.10.30.30` | DHCP reservation |
| `WKS02` | `10.10.30.31` | DHCP reservation |
| `KALI01` | `10.10.30.66` | Attacker (assumed breach on the user VLAN) |

## DNS & time

- **DNS:** AD-integrated zones on `DC01`/`DC02`. All domain members point *only* at `10.10.10.10`
  and `10.10.10.11`. No public resolvers on members (prevents DNS exfil bypass and keeps SRV
  records authoritative). pfSense forwards external lookups for the DCs only.
- **Time:** `DC01` (PDC emulator) is the authoritative time source, syncing from pfSense NTP /
  `pool.ntp.org`. All other hosts sync from the domain hierarchy. Correct time is non-negotiable —
  Kerberos fails outside a 5-minute skew (`KRB_AP_ERR_SKEW`), and log correlation depends on it.

## Firewall policy (pfSense) — default deny inter-VLAN

The intent below is what makes the tier model *real*. The headline rule: **workstations cannot
talk to Tier 0 except for the protocols required to be a domain member**, and **a workstation can
never RDP/SMB to a Domain Controller**.

| # | Source | Destination | Ports/Proto | Action | Why |
|---|---|---|---|---|---|
| 1 | Tier 2 (30) | DCs (10) | DNS 53, Kerberos 88, LDAP 389/636, GC 3268/3269, NTP 123, SMB 445, RPC 135 + ephemeral | **Allow** | Minimum to be a domain member & apply GPO/SYSVOL |
| 2 | Tier 1 (20) | DCs (10) | Same AD set as #1 | **Allow** | Servers are domain members too |
| 3 | Tier 2 (30) | Tier 1 FS01 (10.10.20.20) | SMB 445 | **Allow** | File shares (DFS) |
| 4 | Tier 2 (30) | Tier 1 (20) | RDP 3389 | **Deny** | Users don't RDP to servers |
| 5 | Any | SEC01 (10.10.40.40) | 1514/1515 (Wazuh agent), 443 (dashboard from MGMT only) | **Allow** (agent), **Allow MGMT→443** | Telemetry in; dashboard restricted |
| 6 | SEC01 (40) | Any | * | **Deny** (except updates) | SIEM should receive, not initiate |
| 7 | All endpoints (10/20/30) | MGMT01 (10.10.20.25) | 5985/5986 (WEF over WinRM) | **Allow** | Event forwarding to WEC |
| 8 | MGMT01 only | Tier 0/1/2 | RDP 3389, WinRM 5985 | **Allow** | Jump host administers down-tier |
| 9 | Tier 2 (30) | Tier 0 (10) | RDP 3389, WinRM | **Deny** | Workstations never manage DCs |
| 10 | Any | Internet | 80/443 via proxy/pfSense | **Allow (controlled)** | OS/Defender/Wazuh updates only |
| 11 | `KALI01` | Any | * | **Allow (lab toggle)** | Enabled only during simulations; disabled otherwise |
| 99 | Any | Any | * | **Deny + log** | Default deny; logged to pfSense → Wazuh |

> The `KALI01` rule is deliberately a toggle. In normal operation it's denied; for a simulation
> I enable east-west reachability so the attack is realistic, but the *detection* must still fire
> from host telemetry, not from the firewall knowing it's an attack.

## Trust-boundary diagram

See [`../Diagrams/network-diagram.md`](../Diagrams/network-diagram.md) for the rendered Mermaid
version. Conceptually:

```
Internet ──(controlled)── pfSense ──┬── VLAN10 Tier0 (DCs)      ◄── only AD protocols up from 20/30
                                    ├── VLAN20 Tier1 (servers)  ◄── MGMT01 jump host lives here
                                    ├── VLAN30 Tier2 (workstations + attacker)
                                    └── VLAN40 SOC (Wazuh)      ◄── receives from all, initiates to none
```

## VMware equivalent

If using VMware (vSphere/Workstation/ESXi) instead of Proxmox:

- VLANs → distributed/standard **port groups** with VLAN IDs 10/20/30/40, or isolated
  **host-only/LAN-segment** networks (Workstation).
- pfSense runs the same as a VM with one NIC per port group (or VLAN trunk + tagging).
- Everything else (IPs, rules, DNS, time) is identical.

## How this network supports the detections

- Segmentation makes **lateral movement** (Sim 4) cross observable choke points — east-west SMB/RDP
  between endpoints is abnormal and alertable.
- Centralizing **WEF to MGMT01** and **agents to SEC01** means there's a single, monitored telemetry
  path; an attacker disabling forwarding is itself a detection (DET-0013/0014).
- Default-deny + logged drops give a network-layer corroboration source alongside host telemetry.
