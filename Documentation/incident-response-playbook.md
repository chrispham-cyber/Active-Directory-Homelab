# Incident Response Playbook

Practical IR procedures for the `corp.local` environment, organized around the **NIST SP 800-61 /
SANS PICERL** lifecycle: **P**reparation → **I**dentification → **C**ontainment → **E**radication →
**R**ecovery → **L**essons learned. Each alert in the [detection catalog](../Detection-Rules/README.md)
links to one of the scenario playbooks below.

## 0. Preparation (already in place)

- Centralized, tamper-resistant logging (WEF → Wazuh) so evidence survives local log clearing.
- Asset/identity inventory (OUs, tier tags) for fast scoping.
- AD Recycle Bin enabled; System State backup of a DC.
- This playbook + the investigation template (§7) + contact/escalation list (org-specific).
- Break-glass Tier 0 account stored offline; DSRM password vaulted.

## 1. Identification (triage any alert)

For every alert, answer in order:
1. **What fired and why?** Rule ID, severity, ATT&CK technique.
2. **Who/what/where?** Account, source host/IP, target, timestamp.
3. **True positive?** Compare to known-good baseline / change tickets.
4. **Scope so far?** One host or many? One account or many?
5. **Stage?** Recon → access → escalation → action-on-objective. Earlier = more time.

Record everything in the investigation template (§7) from the first minute.

## 2. Severity & escalation

| Severity | Examples | Response time | Escalate to |
|---|---|---|---|
| **Critical** | DET-0010 (LSASS), DET-0008 (new DA), DET-0017 (tier violation), suspected Golden Ticket | Immediate | IR lead + management |
| **High** | DET-0002/0003 (spray success), DET-0005/0006 (roasting), DET-0007 (priv group), DET-0009 (lateral) | < 1 hour | IR lead |
| **Medium** | DET-0001/0004 (brute/lockout), DET-0014/0016 (persistence/recon) | Same day | Analyst |

---

## 3. Playbook A — Compromised user account
*Triggers: DET-0002/0003 (spray success), DET-0006 (AS-REP), suspicious logon.*

- **Contain:** disable the account (or force-reset + revoke sessions/tickets); block the source IP.
- **Eradicate:** identify how it was compromised (weak password, roastable flag) and fix the root
  cause; reset the password to strong; clear the misconfiguration (e.g., re-enable pre-auth).
- **Recover:** re-enable after verification; monitor for re-use.
- **Hunt:** what did the account access/do post-compromise? Tickets requested (Kerberoast precursor),
  files touched, lateral attempts. Pivot on `LogonId`.

## 4. Playbook B — Endpoint compromise & lateral movement
*Triggers: DET-0010 (LSASS), DET-0011 (PowerShell), DET-0009 (PsExec).*

- **Contain:** network-isolate the host (keep it powered for memory/forensics if feasible); disable
  any credentials that were logged on to it (assume all are stolen).
- **Eradicate:** find initial access (phishing? reused cred?); remove malware/persistence
  (DET-0014); the host may need reimaging.
- **Recover:** rebuild from known-good; rotate every credential exposed on the host; restore data
  from clean backup.
- **Hunt:** where did the stolen local-admin hash work (pre-LAPS = everywhere)? Map lateral targets
  via DET-0009 timeline; check each for the same persistence artifact.

## 5. Playbook C — Domain / Tier 0 compromise
*Triggers: DET-0008 (new DA), DET-0017 (tier violation), DCSync, suspected Golden Ticket.*

This is the highest-severity scenario — treat AD as fully compromised until proven otherwise.

1. **Contain:** lock down Tier 0 — disable rogue admin accounts, restrict DC logons, consider
   isolating affected DCs (carefully, to preserve replication/evidence).
2. **Rotate KRBTGT — twice.** A Golden Ticket forged from a stolen krbtgt key is valid until the key
   changes. Rotate, wait **> max ticket lifetime (10+ hours)** for replication + ticket expiry, then
   rotate **again** (the key keeps the previous version; two rotations invalidates all existing
   tickets). Use Microsoft's `Reset-KrbtgtKeyInteractive` / the AD krbtgt reset script.
3. **Eradicate:** remove all attacker accounts/persistence/GPO changes (DET-0015); audit replication
   rights (who can DCSync) and privileged group membership (`AuditReport.ps1`).
4. **Recover:** reset all Tier 0 + service account passwords, the DSRM password, and any trust
   passwords; verify DC integrity (`dcdiag`, file integrity). Authoritative restore only if the
   directory itself is corrupted.
5. **Assume credential theft is total** — plan a domain-wide password reset campaign.

## 6. Playbook D — Defense evasion / anti-forensics
*Triggers: DET-0012 (Defender), DET-0013 (log cleared).*

- Log clearing/AV tampering is rarely legitimate → treat as an active intrusion indicator.
- **Pivot to the SIEM copy** — the forwarded events on Wazuh survive local clearing; reconstruct the
  timeline from there.
- Determine what the attacker was hiding (what happened just before the gap) and proceed with the
  relevant playbook above.

---

## 7. Investigation template (copy per incident)

```
INCIDENT ID:        IR-YYYYMMDD-NN
DATE/ANALYST:
DETECTION:          DET-XXXX (rule id, severity, ATT&CK Txxxx)
SUMMARY:            one-paragraph what happened

TIMELINE (UTC):
  HH:MM  first observed activity ...
  HH:MM  detection fired ...
  HH:MM  containment action ...

AFFECTED:
  Accounts:         
  Hosts/IPs:        
  Data/resources:   

ROOT CAUSE:         (weak pw / misconfig / missing control ...)
SCOPE/BLAST RADIUS: 
EVIDENCE:           (event IDs, Sysmon records, screenshots, exports)

ACTIONS:
  Contained:        
  Eradicated:       
  Recovered:        

REMEDIATION / FOLLOW-UP:
  - control gap ->  owner / due date
DETECTION IMPROVEMENT:
  - new/tuned rule -> 
```

## 8. Lessons learned (close every incident)

- What worked / what was slow? Update this playbook.
- Was the detection timely and clear? Tune the rule; add a new detection for any gap.
- Was there a preventive control that would have stopped it? Prioritize it.
- Update the [security baseline](security-baseline.md) and re-run the relevant
  [attack simulation](../Attack-Simulations/) to confirm the fix holds.

> The loop is the point: every incident makes prevention stronger *and* detection sharper. That's the
> difference between firefighting and a maturing security program.
