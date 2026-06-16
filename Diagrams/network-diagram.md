# Network Diagram

Segmented lab network with deny-by-default inter-VLAN routing on pfSense. Full rule table:
[`../Architecture/02-network-design.md`](../Architecture/02-network-design.md).

```mermaid
flowchart TB
    INET(("Internet<br/>controlled / updates only"))
    PF{{"pfSense firewall<br/>10.10.x.1 gateways<br/>default deny + log"}}
    INET --- PF

    subgraph V10["VLAN 10 · Tier 0 · 10.10.10.0/24"]
        DC01["DC01 .10"]
        DC02["DC02 .11"]
    end
    subgraph V20["VLAN 20 · Tier 1 · 10.10.20.0/24"]
        FS01["FS01 .20"]
        MGMT01["MGMT01 .25"]
    end
    subgraph V30["VLAN 30 · Tier 2 · 10.10.30.0/24"]
        WKS01["WKS01 .30"]
        WKS02["WKS02 .31"]
        KALI["KALI01 .66"]
    end
    subgraph V40["VLAN 40 · SOC · 10.10.40.0/24"]
        SEC01["SEC01 .40 Wazuh"]
    end

    PF --- V10
    PF --- V20
    PF --- V30
    PF --- V40

    %% allowed key flows
    V30 -- "AD protocols only<br/>(DNS/Kerberos/LDAP/SMB)" --> V10
    V20 -- "AD protocols" --> V10
    V30 -- "SMB to FS01" --> FS01
    MGMT01 -- "RDP/WinRM (jump)" --> V10
    MGMT01 -- "RDP/WinRM (jump)" --> V30
    V10 -- "Wazuh agent 1514/1515" --> SEC01
    V20 -- "Wazuh agent 1514/1515" --> SEC01
    V30 -- "Wazuh agent 1514/1515" --> SEC01

    %% explicitly denied
    V30 -. "❌ RDP/WinRM to DCs (deny)" .-x V10
    V30 -. "❌ RDP to servers (deny)" .-x V20
```

## Key rules illustrated

| Flow | Decision | Why |
|---|---|---|
| Tier 2 → Tier 0 | **Only** AD membership protocols | Workstations must join/apply GPO, nothing more |
| Tier 2 → Tier 0 RDP/WinRM | **Deny** | Workstations never manage DCs |
| Tier 2 → Tier 1 RDP | **Deny** | Users don't administer servers |
| `MGMT01` → down-tier | **Allow** RDP/WinRM | The jump host administers the estate |
| All → `SEC01` | Allow agent ports only | SIEM receives; it never initiates outbound |
| Any → Internet | Controlled (updates) | Patch/AV/Wazuh updates only |

The `❌` dotted lines are the choke points that make **lateral movement** (Sim 4) cross monitored
boundaries.
