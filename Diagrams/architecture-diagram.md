# Architecture Diagram

Enterprise architecture and telemetry flow for `corp.local`. Renders natively on GitHub.

```mermaid
flowchart TB
    subgraph T0["🟥 Tier 0 — Identity · 10.10.10.0/24"]
        DC01["DC01<br/>WS2022<br/>PDCe · DNS · ADDS"]
        DC02["DC02<br/>WS2022<br/>DC · DNS · GC"]
    end

    subgraph T1["🟧 Tier 1 — Servers · 10.10.20.0/24"]
        FS01["FS01<br/>WS2022<br/>DFS · Shares"]
        MGMT01["MGMT01<br/>WS2022<br/>RSAT · WEC · LAPS"]
    end

    subgraph T2["🟨 Tier 2 — Endpoints · 10.10.30.0/24"]
        WKS01["WKS01<br/>Win11<br/>Finance"]
        WKS02["WKS02<br/>Win11<br/>Helpdesk"]
        KALI["KALI01<br/>Attacker<br/>(assumed breach)"]
    end

    subgraph SOC["🟦 SOC · 10.10.40.0/24"]
        SEC01["SEC01<br/>Ubuntu 22.04<br/>Wazuh mgr+indexer+dashboard"]
    end

    FW{{"pfSense<br/>deny-by-default<br/>inter-VLAN ACLs"}}

    T0 --- FW
    T1 --- FW
    T2 --- FW
    SOC --- FW

    %% telemetry pipeline
    WKS01 -. "Sysmon + WEF" .-> MGMT01
    WKS02 -. "Sysmon + WEF" .-> MGMT01
    FS01  -. "Sysmon + WEF" .-> MGMT01
    DC01  -. "Sysmon + WEF" .-> MGMT01
    DC02  -. "Sysmon + WEF" .-> MGMT01
    MGMT01 == "ForwardedEvents<br/>via Wazuh agent" ==> SEC01
    KALI -. "simulated attacks" .-> DC01

    classDef t0 fill:#ffd6d6,stroke:#c00,color:#000
    classDef t1 fill:#ffe9cc,stroke:#d80,color:#000
    classDef t2 fill:#fff7cc,stroke:#bb0,color:#000
    classDef soc fill:#d6e4ff,stroke:#06c,color:#000
    class DC01,DC02 t0
    class FS01,MGMT01 t1
    class WKS01,WKS02,KALI t2
    class SEC01 soc
```

## Reading the diagram

- **Tiers are colour-coded** (red/orange/yellow = Tier 0/1/2) and map to subnets and the admin model.
- **Solid lines** = network adjacency through the pfSense firewall (deny-by-default; only required
  flows allowed — see [`network-diagram.md`](network-diagram.md)).
- **Dotted lines** = telemetry: every Windows host runs Sysmon and forwards events (WEF) to the WEC
  on `MGMT01`; a Wazuh agent ships `ForwardedEvents` to `SEC01`.
- **`KALI01`** sits in Tier 2 (assumed breach) and drives the attack simulations.

Source-of-truth detail: [`../Architecture/01-architecture-overview.md`](../Architecture/01-architecture-overview.md).
