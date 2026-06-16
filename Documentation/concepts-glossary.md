# Concepts & Interview Deep-Dives

Concise, accurate explanations of every technology in this lab — written the way I'd answer them in
an interview. Each entry: **what it is → how it works → how I configured it here → security
implication.**

**Jump to:** [Kerberos](#kerberos-authentication) · [NTLM](#ntlm-authentication) ·
[Group Policy processing](#group-policy-processing) · [AGDLP](#agdlp) · [RBAC](#rbac) ·
[Least privilege](#least-privilege--tiering) · [LAPS](#laps) · [Sysmon](#sysmon) ·
[WEF](#windows-event-forwarding-wef) · [Kerberoasting](#kerberoasting) ·
[AS-REP roasting](#as-rep-roasting) · [Password spraying](#password-spraying) ·
[Pass-the-Hash](#pass-the-hash--credential-theft) · [Golden/Silver tickets](#golden--silver-tickets) ·
[How I detected the attacks](#how-i-detected-the-attacks)

---

## Kerberos authentication

**What:** The default authentication protocol in AD — ticket-based, mutual, time-sensitive.

**How it works (the three exchanges):**
1. **AS-REQ / AS-REP (authentication):** the client encrypts a timestamp with its password hash
   (*pre-authentication*) and sends it to the KDC (a DC). The KDC validates and returns a
   **Ticket Granting Ticket (TGT)**, encrypted with the **krbtgt** account's key.
2. **TGS-REQ / TGS-REP (authorization):** to use a service, the client presents the TGT and asks for
   a **service ticket (TGS)** for that service's SPN. The KDC returns a TGS encrypted with the
   **service account's** key.
3. **AP-REQ (access):** the client presents the TGS to the service, which decrypts it with its own
   key — no DC round-trip needed.

**Why time matters:** timestamps prevent replay, so clients/DCs must be within **5 minutes**
(`KRB_AP_ERR_SKEW`). The lab makes `DC01` (PDCe) the authoritative time source.

**Configured here:** AD-integrated, AES enforced where possible, RC4 minimized, `krbtgt` rotation in
the IR playbook. **Implication:** the design (krbtgt key, service-key-encrypted tickets) is exactly
what Kerberoasting (TGS), AS-REP roasting (no pre-auth), and Golden Tickets (krbtgt) abuse — see
those entries.

## NTLM authentication

**What:** The legacy challenge-response protocol, still present for backward compatibility (local
logons, IP-based connections, non-domain scenarios).

**How it works:** server sends a challenge; client returns a response computed from its NT hash;
server (or DC via Netlogon, event **4776**) validates. The password isn't sent, but **the NT hash is
password-equivalent** — possessing it is enough to authenticate.

**Configured here:** NTLM restricted for privileged accounts via **Protected Users** (which can't use
NTLM at all); SMB signing required; auditing of 4776. **Implication:** NTLM enables **pass-the-hash**
— you don't need to crack the hash, just replay it. That's why LAPS (unique local-admin hashes) and
Protected Users matter.

## Group Policy processing

**What:** The mechanism that applies centralized configuration to users/computers.

**How it works:**
- **Order — LSDOU:** **L**ocal → **S**ite → **D**omain → **O**U (nested OUs process parent-to-child).
  Later overrides earlier, so the **closest OU wins** by default.
- **Computer** settings apply at boot + every ~90 min (random offset); **User** settings at logon +
  refresh. Loopback processing can force user settings based on the computer (e.g., kiosks/servers).
- **Conflict resolution:** **Enforced** links win over everything below; **Block Inheritance** stops
  inheritance from above (but can't stop Enforced); link order resolves ties within a container.
- **Filtering:** Security filtering (ACL) + WMI filters scope *who* a GPO applies to.

**Configured here:** policy linked at the narrowest scope; `OU=Tier0` has **Block Inheritance**;
`BL-Audit-Policy` is **Enforced** so auditing can't be turned off downstream. **Implication:**
attackers abuse GPO (T1484.001) to push code fleet-wide — hence DET-0015 and Tier-0-only GPO editing.

## AGDLP

**What:** Microsoft's group nesting strategy: **A**ccounts → **G**lobal groups → **D**omain **L**ocal
groups → **P**ermissions.

**How/why:** users go into **Global** role groups (the "who": `GG-Finance-Users`); Global groups nest
into **Domain Local** resource groups (the "what": `DL-Finance-Share-RW`); permissions are assigned
**only** to the Domain Local group. A resource's ACL then lists exactly one group, and access is
managed by changing *membership*, never re-ACLing.

**Configured here:** full model in [`../Architecture/05-rbac-model.md`](../Architecture/05-rbac-model.md);
built by `CreateGroups.ps1`. **Implication:** auditable least privilege; the lab's escalation
(Sim 5) was a *violation* of clean AGDLP (helpdesk group nested into a server-admin group).

## RBAC

**What:** Role-Based Access Control — permissions attach to **roles**, and users get permissions by
holding a role, not by individual grants.

**How here:** the role is the `GG-*` Global group (job function); resources map to `DL-*` groups;
AGDLP is the implementation of RBAC in AD. Delegation (helpdesk password reset) is role-scoped to an
OU. **Implication:** onboarding/offboarding = add/remove from one role group; access reviews = list a
group. It's how you make least privilege operable at scale.

## Least privilege & tiering

**What:** Every identity gets the minimum access needed — and the most powerful identities are
*contained* so they can't be stolen from low-value systems.

**How here:** no standing local admin for users (Restricted Groups); AGDLP; **tiered admin model**
(Tier 0/1/2) with Deny-logon URA and Protected Users so a Domain Admin credential never lands on a
workstation. Detail: [`../Architecture/06-tiered-admin-model.md`](../Architecture/06-tiered-admin-model.md).
**Implication:** this was the highest-impact control in the lab — most BloodHound paths died when
tiering was enforced.

## LAPS

**What:** **Windows Local Administrator Password Solution** — automatically sets a **unique, random,
rotating** local Administrator password on every machine and stores it securely in AD.

**How it works:** a GPO/CSP tells each machine to generate a complex password, rotate it (e.g., every
30 days), and write it to a protected AD attribute readable only by delegated admins. Windows LAPS
(modern) can also encrypt the password and store history.

**Configured here:** `BL-LAPS` GPO, AD backend, 20-char/30-day, read delegated to `GG-T1-ServerAdmins`
(see [`gpo-implementation.md`](gpo-implementation.md#6-windows-laps--bl-laps-ouservers-ouworkstations--sctmanual)).
**Implication:** kills **pass-the-hash reuse** — a local-admin hash dumped from one host no longer
unlocks the rest of the fleet. Directly defeats Sim 4.

## Sysmon

**What:** A Sysinternals service+driver that logs high-fidelity endpoint telemetry to
`Microsoft-Windows-Sysmon/Operational`.

**How/why:** native Windows logs lack process lineage and credential-access visibility. Sysmon adds
process creation **with command line, parent, and hashes** (Event 1), **LSASS access** (10), **named
pipes** (17/18), **DNS** (22), registry (12/13), and more — with correlatable GUIDs.

**Configured here:** tuned modular config in
[`../Monitoring/sysmon/`](../Monitoring/sysmon/sysmon-config.xml). **Implication:** it's the source
for DET-0009/0010/0011/0014/0016 — without it, LSASS dumping and PsExec are largely invisible.

## Windows Event Forwarding (WEF)

**What:** Microsoft's native, **agentless** log collection — source hosts push selected events over
WinRM to a **Windows Event Collector (WEC)**.

**How/why:** **source-initiated** subscriptions mean one GPO points all clients at the WEC; new
domain-joined machines forward automatically; events are filtered at the source (XPath) to control
volume; the WEC's `ForwardedEvents` log is then shipped to the SIEM.

**Configured here:** WEC = `MGMT01`, subscription + GPO in
[`../Monitoring/wef/`](../Monitoring/wef/README.md), Wazuh agent reads `ForwardedEvents`.
**Implication:** central, tamper-resistant collection — if an attacker clears a host's logs
(DET-0013), the forwarded copy survives on the SIEM.

## Kerberoasting

**What:** T1558.003 — any authenticated user requests a **service ticket (TGS)** for an SPN account;
the ticket is encrypted with that account's key; if **RC4** and the password is weak, it's cracked
offline.

**Detection/fix here:** DET-0005 (RC4 TGS for a user-SPN account); fix = gMSA/AES/25-char password.
Full report: [`../Attack-Simulations/02-kerberoasting.md`](../Attack-Simulations/02-kerberoasting.md).
**Implication:** the request is normal Kerberos — you detect the **RC4 encryption choice**, and you
*prevent* by making the key uncrackable.

## AS-REP roasting

**What:** T1558.004 — for accounts with **pre-authentication disabled**, the KDC returns an AS-REP
with a password-hash-encrypted blob to anyone, **no credentials needed** — crack offline.

**Detection/fix here:** DET-0006 (4768 PreAuthType 0) + `AuditReport.ps1` inventory; fix = enable
pre-auth + strong password. Report:
[`../Attack-Simulations/03-asrep-roasting.md`](../Attack-Simulations/03-asrep-roasting.md).

## Password spraying

**What:** T1110.003 — one common password tried against **many** accounts to stay under lockout
thresholds (broad and shallow).

**Detection/fix here:** DET-0002 (one source → many distinct failed accounts); fix = length +
banned-password list + MFA. Report:
[`../Attack-Simulations/01-password-spraying.md`](../Attack-Simulations/01-password-spraying.md).
**Implication:** detection must aggregate by **source**, not per-account failure count.

## Pass-the-Hash & credential theft

**What:** T1550.002 — authenticate with an NT **hash** (no plaintext needed), typically after dumping
**LSASS** (T1003.001). Enables lateral movement when local-admin passwords are shared.

**Detection/fix here:** DET-0010 (LSASS access), DET-0009 (remote exec); fix = **LAPS** + Protected
Users + Credential Guard + tiering. Report:
[`../Attack-Simulations/04-lateral-movement.md`](../Attack-Simulations/04-lateral-movement.md).

## Golden & Silver tickets

**What:** **Golden** (T1558.001) — forge a TGT using the stolen **krbtgt** key → impersonate anyone,
domain-wide, until krbtgt rotates. **Silver** (T1558.002) — forge a TGS using a stolen **service**
key → access one service without touching a DC.

**Fix here:** protect Tier 0 (no DA on workstations), **rotate krbtgt twice** on suspected
compromise (IR playbook), AES, minimize who can DCSync. **Implication:** Golden Ticket = full forest
compromise; it's *why* Tier 0 protection is the crown-jewel control.

---

## How I detected the attacks

The end-to-end story tying it together (the question behind every other question):

1. **Generate** the right telemetry — Advanced Audit Policy (logon, Kerberos, account/group mgmt),
   PowerShell script-block logging, and Sysmon on every host. *You can't detect what you don't log.*
2. **Centralize** it — WEF (source-initiated) to a WEC on `MGMT01`, then Wazuh agents to the manager
   on `SEC01`. Central + tamper-resistant.
3. **Detect** with behaviour-based, ATT&CK-mapped rules — authored in Sigma, compiled to Wazuh/Splunk
   ([`../Detection-Rules/README.md`](../Detection-Rules/README.md)). I detect the *technique* (RC4
   tickets, LSASS handles, one-source-many-accounts), not a tool name.
4. **Tune** — threshold the noisy ones, exclude known-good precisely, document blind spots.
5. **Validate** — every detection was proven by running the matching attack simulation and capturing
   the alert. A detection isn't real until an attack lights it up.
6. **Investigate & respond** — each alert has a written triage workflow and feeds the IR playbook
   ([`incident-response-playbook.md`](incident-response-playbook.md)).

> The one-liner: *visibility first, behaviour-based detections second, validate by attacking my own
> lab, then write the investigation down so the next analyst is faster.*
