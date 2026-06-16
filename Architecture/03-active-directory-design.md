# 03 — Active Directory Design

## 1. Forest & domain model

**Decision: single forest, single domain — `corp.local` (NetBIOS `CORP`).**

For a single-site, ~1,200-user org, one domain is correct. Additional domains add replication,
trust, and administrative complexity without a security benefit — and a **forest**, not a domain,
is the real security boundary in AD. Splitting into multiple domains to "separate" business units
is a classic misconception; an OU + delegation model achieves that inside one domain.

| Property | Value |
|---|---|
| Forest root domain | `corp.local` |
| NetBIOS name | `CORP` |
| Forest functional level | **Windows Server 2016** (highest Microsoft ships) |
| Domain functional level | **Windows Server 2016** |
| Domain controllers | `DC01` (2022), `DC02` (2022) |
| Sites | `HQ-NYC` (renamed `Default-First-Site-Name`) |
| AD Recycle Bin | **Enabled** (irreversible once on; enables object restore) |

> **Why DFL/FFL 2016 on 2022 DCs?** There is no 2019 or 2022 functional level — Microsoft stopped
> incrementing after 2016. Running 2022 DCs at the 2016 level is fully supported and expected.
> Knowing this is a common interview "gotcha."

### `.local` namespace — the deliberate trade-off

`.local` is used so the lab is fully self-contained and air-gapped. In production I would **avoid
`.local`** because it collides with multicast DNS (mDNS / RFC 6762) and can break on macOS/Linux
and modern resolvers, and because you can't get a public CA cert for it. The production-correct
choice is a delegated subdomain of a domain you own — e.g. `corp.meridian.com`. This is documented
here precisely because an interviewer will ask "why `.local`?" — the answer is *isolation for the
lab, and I know the production alternative.*

## 2. DNS design

- **AD-integrated primary zones** for `corp.local` on both DCs (multi-master, replicates with AD,
  supports secure dynamic updates only).
- `_msdcs.corp.local` delegated/replicated forest-wide (locator records for DCs, GC, Kerberos).
- **Reverse lookup zones** for each subnet (`10.10.10.in-addr.arpa`, etc.) so tooling and logs
  resolve names.
- **Scavenging** enabled (7-day no-refresh / refresh) to keep stale records out.
- Members use only `10.10.10.10` + `10.10.10.11` for DNS. **Secure dynamic updates only**
  (prevents spoofed/unauthenticated record injection).

## 3. FSMO role placement

Five Flexible Single Master Operation roles. In a two-DC domain, a common, defensible layout:

| Role | Scope | Holder | Rationale |
|---|---|---|---|
| Schema Master | Forest | `DC01` | Rare use; keep with PDCe in small forest |
| Domain Naming Master | Forest | `DC01` | Rare use |
| PDC Emulator | Domain | `DC01` | Time source, password chaining, GPO editing anchor, lockout processing |
| RID Master | Domain | `DC01` | Hands out RID pools |
| Infrastructure Master | Domain | `DC02` | Best practice to separate from a GC *in multi-domain*; single-domain it's benign — placed on DC02 to demonstrate awareness |

Both DCs are **Global Catalog** servers (correct for single domain — IM/GC conflict is a
multi-domain concern). Documented `netdom query fsmo` output belongs in `Screenshots/`.

## 4. Sites & replication

- One site, `HQ-NYC`; both DCs in it → intrasite replication (fast, change-notification based).
- Subnets `10.10.10.0/24`–`10.10.40.0/24` associated to `HQ-NYC` so clients find a local DC.
- `repadmin /replsummary` and `repadmin /showrepl` are part of `HealthCheck.ps1`.

## 5. Domain controller hardening (highlights)

- DCs are **Tier 0**; administered only from the DC console or a dedicated PAW, never from a
  workstation. Enforced by `Deny logon` URA in the tiered GPOs (see `06-tiered-admin-model.md`).
- **No web browsing / no extra roles** on DCs. DNS only.
- LDAP **channel binding + signing** required; SMB signing required; SMBv1 removed.
- DSRM password documented in the offline vault; `DSRMAdminLogonBehavior` controlled.
- **KRBTGT** password rotation is part of operational hygiene (rotate twice, 10+ hours apart) and
  is the remediation for any suspected Golden Ticket (see IR playbook).

## 6. Service accounts strategy

| Type | Use | Example |
|---|---|---|
| **gMSA** (group Managed Service Account) | Preferred for services that support it — 240-bit auto-rotated password, no human knows it | `svc-wef$`, `svc-backup$` |
| Standard service account | Only where gMSA unsupported; long random password, PSO-enforced, no interactive logon | `svc-sql`, `svc-iis` |

> **Weakness by design (for Sim 2 — Kerberoasting):** `svc-sql` is created as a *standard* account
> with a **registered SPN** and an intentionally weak, crackable password. This is the realistic
> mistake Kerberoasting exploits. The remediation section migrates it to a gMSA / 25+ char password
> and the detection (DET-0005) flags the RC4 TGS request that precedes cracking.

## 7. Intentional weaknesses (so simulations are realistic)

These are **documented, scoped, and remediated** — seeding realistic misconfigurations is what
makes the attack/detect/remediate loop credible. Each maps to a simulation and a fix.

| ID | Weakness | Enables | Fixed in |
|---|---|---|---|
| W1 | `svc-sql` standard account + SPN + weak password | Kerberoasting (Sim 2) | Sim 2 remediation (gMSA, AES, long pw) |
| W2 | `jlegacy` user has *"Do not require Kerberos preauth"* set | AS-REP roasting (Sim 3) | Sim 3 remediation (clear flag, strong pw) |
| W3 | Helpdesk role group nested into a Tier 1 admin group | Privilege escalation / lateral (Sim 4/5) | Sim 5 + RBAC cleanup |
| W4 | One workstation local-admin set before LAPS | Local-admin reuse / lateral movement | LAPS rollout |
| W5 | A user with weak password in a sprayable range | Password spraying (Sim 1) | Password policy + PSO |

## 8. Backup & recovery

- AD Recycle Bin enabled (single-object/OU restore).
- System State backups of one DC (Windows Server Backup) on a schedule; documented restore test.
- Authoritative vs. non-authoritative restore understood and noted in the IR playbook.

## 9. Validation checklist

- [ ] `Get-ADForest` / `Get-ADDomain` show 2016 FFL/DFL, correct names.
- [ ] `netdom query fsmo` matches the table above.
- [ ] `repadmin /replsummary` shows 0 failures.
- [ ] `dcdiag /v` passes DNS, replication, services, advertising tests on both DCs.
- [ ] `Get-ADOptionalFeature 'Recycle Bin Feature'` shows enabled.
- [ ] DNS scavenging + secure updates confirmed; reverse zones present.

## Related

- OU layout & GPO links → [`04-ou-hierarchy.md`](04-ou-hierarchy.md)
- Group/RBAC strategy → [`05-rbac-model.md`](05-rbac-model.md)
- Tiering & credential containment → [`06-tiered-admin-model.md`](06-tiered-admin-model.md)
- Kerberos/NTLM deep dives (interview) → [`../Documentation/concepts-glossary.md`](../Documentation/concepts-glossary.md)
