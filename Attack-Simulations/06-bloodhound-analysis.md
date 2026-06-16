# Attack Simulation 06 — BloodHound Attack-Path Analysis

> ⚠️ **Authorized lab only.** `corp.local` is an isolated lab I own.

| | |
|---|---|
| **ATT&CK** | T1087 (Account Discovery), T1069 (Permission Groups Discovery), T1482 (Domain Trust Discovery) |
| **Attacker / analyst** | `KALI01` as `jsmith` (any domain user can collect) |
| **Tooling** | SharpHound (collector) → BloodHound (analysis, Cypher) |
| **Detections** | DET-0016 |
| **Purpose** | Identify attack paths, excessive permissions, and privilege exposure — then *prove* they're gone after remediation |

## 1. Objective

Use the same graph tooling attackers use to **find the shortest path to Domain Admin**, document the
findings, and use the **before/after graph** as the single strongest piece of evidence that the
tiering + RBAC remediations actually closed the paths.

## 2. Methodology

### 2.1 Collect (any authenticated user)
```bash
# Python collector (cross-platform), LDAP + SMB sessions + ACLs
bloodhound-python -u jsmith -p 'Password123!' -d corp.local -ns 10.10.10.10 -c All --zip
# (SharpHound.exe -c All is the Windows equivalent)
```

### 2.2 Analyze (BloodHound CE / Cypher)
Load the zip into BloodHound and run path queries:
```cypher
// Shortest paths from any owned/low-priv principal to Domain Admins
MATCH p=shortestPath((u:User {name:"JSMITH@CORP.LOCAL"})-[*1..]->(g:Group {name:"DOMAIN ADMINS@CORP.LOCAL"}))
RETURN p

// Who can reach Domain Admins at all?
MATCH (g:Group {name:"DOMAIN ADMINS@CORP.LOCAL"})
MATCH p=shortestPath((n)-[*1..]->(g)) RETURN p

// Dangerous ACL edges (GenericAll/WriteDacl/etc.) onto high-value targets
MATCH p=(n)-[:GenericAll|GenericWrite|WriteDacl|WriteOwner|AddMember|ForceChangePassword]->(m {highvalue:true})
RETURN p

// Kerberoastable / AS-REP-roastable principals
MATCH (u:User {hasspn:true}) RETURN u.name
MATCH (u:User {dontreqpreauth:true}) RETURN u.name
```

## 3. Findings (pre-remediation)

| # | Finding | Edge / cause | Severity | Fix (sim) |
|---|---|---|---|---|
| F1 | **Helpdesk → Tier 1 server admin** | `GG-HelpDesk` `MemberOf` `GG-T1-ServerAdmins` (W3) | **Critical** | Sim 5 / RBAC cleanup |
| F2 | **Kerberoastable service account** | `svc-sql` `hasspn:true`, RC4, weak pw (W1) | High | Sim 2 (gMSA/AES) |
| F3 | **AS-REP roastable user** | `jlegacy` `dontreqpreauth:true` (W2) | High | Sim 3 (enable preauth) |
| F4 | **Shared local admin** | `DL-WKS-LocalAdmins` admin on all WKS pre-LAPS (W4) | High | Sim 4 (LAPS) |
| F5 | **Excessive Domain Admins** | more than 2 members / nested groups | Medium | trim membership |

**The headline path (F1):** `areed` → `GG-HelpDesk` → `GG-T1-ServerAdmins` → `AdminTo` `FS01`/`MGMT01`.
Because `MGMT01` is where Tier 1 admins operate, compromising it yields Tier 1 admin creds → a short
hop toward Tier 0. A single bad nesting collapses the Tier 2→Tier 1 boundary.

> Capture `Screenshots/sim06-before-path.png` showing the red F1 path graph — this is the most
> persuasive artifact in the whole portfolio.

## 4. Detection

| Signal | Event | Detection |
|---|---|---|
| SharpHound collection (loud) | burst of 4662/4769, LDAP volume | **DET-0016** |
| Recon commands | `nltest`, `net group "Domain Admins"` | DET-0016 (cmdline) |

**Example Wazuh alert (DET-0016):**
```
Rule 100017 (level 10) - DET-0016 AD reconnaissance command on WKS01
  MITRE: T1087.002, T1069.002, T1482
```
> SharpHound's `-c All` is *noisy* — it queries huge numbers of objects fast. Volume-based detection
> (DET-0016 second rule: >200 × 4662 by one principal in 5m) is the reliable signal; the command-line
> rule catches the convenience wrappers.

## 5. Remediation & re-test (the proof)

1. Apply the fixes: remove F1 nesting (Sim 5), gMSA+AES `svc-sql` (Sim 2), enable preauth `jlegacy`
   (Sim 3), LAPS (Sim 4), trim Domain Admins.
2. **Re-collect and re-run the same Cypher queries.**
3. **Result:**
   - F1 path query returns **no path** from `areed`/`jsmith` to Domain Admins.
   - `hasspn`/`dontreqpreauth` queries return the remediated accounts as safe (AES / preauth on).
   - `AdminTo` from workstation principals is now unique-per-host (LAPS).
   - Capture `Screenshots/sim06-after-nopath.png`.

The before/after pair *demonstrably* proves the controls work — not "I configured it," but "the
attack graph shows the path is gone."

## 6. Interview soundbite

> "BloodHound turns AD into a graph and finds the shortest path to Domain Admin — and defenders
> should run it first. In my lab the killer path was a helpdesk group nested into a server-admin
> group: two clicks from Tier 2 to Tier 1. I fixed the nesting and LAPS'd the local admins, re-ran
> the collection, and the path was gone. The before/after graph is how I *prove* a hardening change
> actually reduced risk instead of just asserting it."
