# Attack Simulation 01 — Password Spraying

> ⚠️ **Authorized lab only.** Executed against `corp.local`, a fully isolated lab I own. Never run
> against systems you are not explicitly authorized to test.

| | |
|---|---|
| **ATT&CK** | T1110.003 — Brute Force: Password Spraying |
| **Attacker** | `KALI01` (10.10.30.66), assumed-breach foothold on the user VLAN |
| **Target** | `corp.local` domain accounts via `DC01` (Kerberos / SMB) |
| **Detections** | DET-0001, DET-0002, DET-0003, DET-0004 |
| **Seeded weakness** | W5 — `jsmith` set to the common password `Password123!` |

## 1. Objective

Demonstrate how an attacker with no credentials but a list of valid usernames can obtain a foothold
by trying **one common password against many accounts** — staying under the per-account lockout
threshold — and prove the lab detects it before/at the point of compromise.

## 2. Methodology

### 2.1 Username enumeration (precursor)
Spraying needs valid usernames. In an assumed-breach scenario these come from OSINT (email format),
a null/guest SMB session, or Kerberos user enumeration:

```bash
# Kerberbrute - validate usernames via Kerberos pre-auth (no logon, low noise)
kerbrute userenum -d corp.local --dc 10.10.10.10 usernames.txt
```

### 2.2 The spray (lockout-aware)
The domain lockout policy is **5 attempts / 15-minute window** (see `gpo-implementation.md`), so the
attack uses **one** password per account per window — "low and slow":

```bash
# NetExec (formerly CrackMapExec) - spray a single password across the account list
nxc smb 10.10.10.10 -u users.txt -p 'Password123!' --continue-on-success

# Kerberos-based spray (touches 4768/4771, avoids some SMB logging)
kerbrute passwordspray -d corp.local --dc 10.10.10.10 users.txt 'Password123!'
```

### 2.3 Result
`jsmith:Password123!` validates. The attacker now has a valid domain user — enough to enumerate AD
(Sim 6), Kerberoast (Sim 2), and AS-REP roast (Sim 3).

## 3. Detection

The spray lights up multiple detections in sequence — the telemetry path is
endpoint/DC → WEF → Wazuh.

| Signal | Event | Detection |
|---|---|---|
| Many failures, one source, many accounts | 4625 / 4771 | **DET-0002** (primary) |
| ≥10 failures per single account (if not low-and-slow) | 4625 | DET-0001 |
| A success right after a failure burst | 4625 → 4624 | **DET-0003** (the compromise moment) |
| Accounts hitting the lockout threshold | 4740 | DET-0004 |

**Example Wazuh alert (DET-0002):**
```
Rule 100002 (level 12) - DET-0002 Password spraying: 10+ accounts failed from 10.10.30.66 in 15m
  MITRE: T1110.003   src_ip: 10.10.30.66   distinct_accounts: 22
```

**Why it's catchable even "low and slow":** a single source authenticating (and failing) against
*many distinct accounts* is the invariant — DET-0002 aggregates by source IP + distinct
`TargetUserName`, so spreading attempts over time still trips the distinct-account threshold.

## 4. Investigation (analyst workflow)

1. **Triage the DET-0002 alert.** Confirm one `src_ip` (10.10.30.66) against many accounts. Is the
   source a legit host (NAT/kiosk/scanner) or unexpected? Here it's a workstation-VLAN host with no
   business reason to auth as 22 users → malicious.
2. **Check for success.** Pivot: `EventCode=4624 src_ip=10.10.30.66` in the window. **DET-0003**
   already flags `jsmith` succeeding after failures → treat `jsmith` as compromised.
3. **Scope the source.** What else has 10.10.30.66 done? Process creation (Sysmon 1), outbound
   connections, any lateral attempts. Identify the foothold.
4. **Scope the account.** What did `jsmith` access after the success? Enumerate logons, Kerberos
   tickets (precursor to Sim 2/3), file access.
5. **Timeline.** Build first-failure → success → post-exploitation timeline for the report.

## 5. Remediation

| Control | Action | Where |
|---|---|---|
| **Eliminate weak/common passwords** | Reset `jsmith`; deploy a banned-password list (Azure AD Password Protection or equivalent) blocking `Password123!`, seasons, company name | identity |
| **Length over rotation** | Enforce 14-char minimum (already in baseline) + passphrases; longer beats forced rotation | `Default Domain Policy` |
| **Tighter lockout where safe** | Lockout 5/15m domain-wide; consider smart lockout / risk-based | password policy |
| **MFA** | Add MFA on any externally reachable auth and for privileged accounts | identity |
| **Reduce auth surface** | Don't expose SMB/RDP/OWA broadly; segment (already done) | network |
| **Detect + respond** | Keep DET-0001/2/3/4; auto-disable source on DET-0003 (SOAR) | SIEM |

### Verification
Re-run the spray after remediation: `jsmith` no longer validates (strong password), DET-0002 fires,
and `AuditReport.ps1` no longer lists `jsmith` as weak. Evidence: `Screenshots/sim01-*`.

## 6. Lessons / interview soundbite

> "Password spraying beats lockout policy by going wide instead of deep. The detection can't rely on
> per-account failure counts — it has to aggregate by *source* across *many accounts*. The real fix
> is preventing weak passwords (banned-password lists + length) and MFA; the detection is the
> backstop that tells you someone is trying."
