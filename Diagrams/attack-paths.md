# Attack Paths & Kill Chain

How the simulations chain together, the BloodHound path that mattered, and where each detection
fires. Reports in [`../Attack-Simulations/`](../Attack-Simulations/).

## End-to-end attack chain (assumed breach → domain dominance)

```mermaid
flowchart LR
    F["Foothold<br/>KALI01 on Tier 2"] --> S1["Sim 1<br/>Password Spray<br/>→ jsmith"]
    S1 --> R["Sim 6<br/>BloodHound recon"]
    R --> S2["Sim 2<br/>Kerberoast svc-sql"]
    R --> S3["Sim 3<br/>AS-REP jlegacy"]
    R --> S5["Sim 5<br/>PrivEsc via<br/>helpdesk nesting"]
    S2 --> S4["Sim 4<br/>Lateral Move<br/>WKS01 → FS01"]
    S5 --> DA["💀 Tier 0<br/>Domain Admin"]
    S4 --> DA

    D1{{"DET-0002/0003"}} -.detect.- S1
    D16{{"DET-0016"}} -.detect.- R
    D5{{"DET-0005"}} -.detect.- S2
    D6{{"DET-0006"}} -.detect.- S3
    D9{{"DET-0009/0010"}} -.detect.- S4
    D7{{"DET-0007/0008/0017"}} -.detect.- S5

    classDef atk fill:#ffe0e0,stroke:#c00,color:#000
    classDef det fill:#e0ffe0,stroke:#0a0,color:#000
    class F,S1,R,S2,S3,S4,S5,DA atk
    class D1,D16,D5,D6,D9,D7 det
```

Every attack stage has a detection watching it — defense in depth across the kill chain, not a single
chokepoint.

## The BloodHound path that mattered (F1)

```mermaid
flowchart LR
    AREED["👤 areed<br/>(helpdesk user)"] -->|MemberOf| GGHD["GG-HelpDesk"]
    GGHD -->|"❌ MemberOf<br/>(W3 misconfig)"| GGT1["GG-T1-ServerAdmins"]
    GGT1 -->|AdminTo| MGMT01["🖥️ MGMT01<br/>(Tier 1 admin host)"]
    MGMT01 -->|"harvest T1 creds"| T1ADMIN["t1-* credentials"]
    T1ADMIN -->|"short hop"| DA["💀 Domain Admin"]

    classDef bad fill:#ffd6d6,stroke:#c00,color:#000
    class AREED,GGHD,GGT1,MGMT01,T1ADMIN,DA bad
```

**Before remediation:** a helpdesk user reaches Tier 1 admin in two hops because `GG-HelpDesk` was
nested into `GG-T1-ServerAdmins`. **After** removing the nesting (Sim 5) + LAPS + tiering, the same
BloodHound query returns **no path** — the proof-of-fix screenshot pair is the portfolio's strongest
single artifact.

## Mapping to MITRE ATT&CK tactics

```mermaid
flowchart LR
    IA["Initial Access<br/>(assumed)"] --> CA["Credential Access<br/>T1110 · T1558 · T1003"]
    CA --> DISC["Discovery<br/>T1087 · T1069 · T1482"]
    DISC --> PE["Priv Esc<br/>T1078 · T1098 · T1484"]
    PE --> LM["Lateral Movement<br/>T1021 · T1550"]
    LM --> DE["Defense Evasion<br/>T1070 · T1562"]
    DE --> IMP["Impact / Domain Control"]
```

Full technique-to-detection mapping: [`../Detection-Rules/README.md`](../Detection-Rules/README.md).
