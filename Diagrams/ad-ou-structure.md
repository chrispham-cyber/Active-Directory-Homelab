# Active Directory OU Structure

OU hierarchy for `corp.local`. Full link/delegation strategy:
[`../Architecture/04-ou-hierarchy.md`](../Architecture/04-ou-hierarchy.md).

```mermaid
flowchart TB
    ROOT["corp.local"]
    DCOU["OU=Domain Controllers<br/>(Tier 0, built-in)"]
    CORP["OU=CORP"]

    ROOT --> DCOU
    ROOT --> CORP

    CORP --> ADMIN["OU=Admin<br/>(Privileged Accounts)"]
    CORP --> USERS["OU=Users"]
    CORP --> GROUPS["OU=Groups"]
    CORP --> SERVERS["OU=Servers<br/>(Tier 1)"]
    CORP --> WKSTN["OU=Workstations<br/>(Tier 2)"]
    CORP --> SVC["OU=ServiceAccounts"]
    CORP --> STAGE["OU=Staging<br/>(redircmp/redirusr)"]

    ADMIN --> T0["OU=Tier0<br/>🚫 inheritance blocked"]
    ADMIN --> T1["OU=Tier1"]
    ADMIN --> T2["OU=Tier2"]

    USERS --> EXEC["OU=Executives"]
    USERS --> FIN["OU=Finance"]
    USERS --> HR["OU=HR"]
    USERS --> IT["OU=IT"]
    USERS --> DEV["OU=Developers"]
    USERS --> HD["OU=HelpDesk"]

    GROUPS --> ROLES["OU=Roles<br/>(GG-* global)"]
    GROUPS --> RES["OU=Resources<br/>(DL-* domain local)"]

    classDef tier0 fill:#ffd6d6,stroke:#c00,color:#000
    classDef tier1 fill:#ffe9cc,stroke:#d80,color:#000
    classDef tier2 fill:#fff7cc,stroke:#bb0,color:#000
    class DCOU,T0 tier0
    class SERVERS,T1 tier1
    class WKSTN,T2 tier2
```

## AGDLP flow (how access is granted)

```mermaid
flowchart LR
    A["👤 Account<br/>jsmith"] --> G["GG-Finance-Users<br/>(Global / role)"]
    G --> DL["DL-Finance-Share-RW<br/>(Domain Local / resource)"]
    DL --> P["📁 \\FS01\\Finance<br/>NTFS: Modify"]

    classDef a fill:#e8f0ff,stroke:#06c
    classDef g fill:#e8ffe8,stroke:#0a0
    classDef d fill:#fff0e8,stroke:#d80
    classDef p fill:#f0e8ff,stroke:#80c
    class A a
    class G g
    class DL d
    class P p
```

**A → G → DL → P:** accounts join Global role groups, which nest into Domain Local resource groups,
which hold the permission. Resources are ACL'd to exactly one `DL-*` group — never to users or role
groups. Detail: [`../Architecture/05-rbac-model.md`](../Architecture/05-rbac-model.md).
