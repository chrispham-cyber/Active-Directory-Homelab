# Security Baseline — Decisions & Rationale

The *why* behind the hardening. Exact settings/paths are in
[`gpo-implementation.md`](gpo-implementation.md); this document records the decisions, the standards
they map to, and the trade-offs — the part an interviewer probes with "why did you choose that?"

## Standards alignment

The baseline is built on recognized references rather than invented from scratch:

- **CIS Benchmarks** (Windows Server 2022, Windows 11 Enterprise) — Level 1 as the floor, selected
  Level 2 items where they don't break lab function.
- **Microsoft Security Compliance Toolkit (SCT)** — the official baseline GPO backups, imported and
  then tuned (rather than hand-built), which is how real shops do it.
- **Microsoft Enterprise Access Model / tiered administration** — the architectural backbone.
- **NIST SP 800-63B** — password guidance (length + screening over forced rotation/complexity theater).
- **MITRE ATT&CK** — every detection maps to a technique so coverage gaps are visible.

> Saying "CIS L1 + Microsoft SCT, tuned" is a stronger interview answer than listing individual
> registry keys — it shows you start from a vetted baseline and customize, the professional pattern.

## Design principles (in priority order)

1. **Least privilege** — no standing local admin for users; AGDLP; delegation scoped to OUs.
2. **Credential containment** — tiering + Deny-logon URA + Protected Users; LAPS for local admins.
3. **Reduce attack surface** — SMBv1 off, RC4 minimized, USB blocked, RDP restricted + NLA, no extra
   roles on DCs.
4. **Assume breach / maximize visibility** — rich auditing + Sysmon + central forwarding so an
   attacker who gets in is seen.
5. **Defense in depth** — prevention (hardening) + detection (SIEM) + response (IR playbook); no
   single control is load-bearing.

## Key decisions & trade-offs

| Decision | Rationale | Trade-off accepted |
|---|---|---|
| **14-char min, long max-age, banned-password list** | NIST: length + screening beats rotation; defeats spraying | Users need help adopting passphrases |
| **Lockout 5 / 15 min** | Slows online guessing without enabling easy lockout-DoS | Aggressive sprays may lock a few accounts (detected by DET-0004) |
| **LAPS (unique local-admin pw per host)** | Kills pass-the-hash reuse across machines | Requires schema extension + delegation discipline |
| **Tiered admin + Deny-logon URA** | Stops high-value creds appearing on low-value hosts | Admins manage 2–3 accounts; some workflow friction (by design) |
| **Protected Users for admins** | Removes NTLM/WDigest/unconstrained delegation for sensitive accounts | Breaks anything relying on those weak mechanisms (must test) |
| **PowerShell SBL + transcription** | Highest-value modern logging; sees through obfuscation | Volume; transcripts need a secured share |
| **USB mass-storage blocked** | Removes a common exfil/malware vector for a finance org | Legit USB use needs an exception process |
| **AES-only / minimize RC4** | Removes Kerberoast/AS-REP crackability | Legacy apps that only speak RC4 must be remediated first |
| **Defender ASR in Block (6 rules)** | Stops Office→child-process, LSASS theft, script-launched exes | Possible app breakage → piloted before enforce |

## Control-to-threat mapping (defense in depth)

| Threat | Preventive control | Detective control |
|---|---|---|
| Password spraying | Length + banned list + lockout + MFA | DET-0001/0002/0003/0004 |
| Kerberoasting | gMSA/AES, 25+char svc pw | DET-0005 |
| AS-REP roasting | No preauth-disabled accounts | DET-0006 |
| Credential theft (LSASS) | Credential Guard, RunAsPPL, Protected Users, ASR | DET-0010 |
| Lateral movement (PtH) | **LAPS**, tiering, SMB signing, segmentation | DET-0009/0017 |
| Privilege escalation | Clean RBAC, restricted GPO editing, replication-rights audit | DET-0007/0008/0015 |
| Persistence | Restricted Groups, app control | DET-0014 |
| Defense evasion | Tamper protection, **central forwarding** | DET-0012/0013 |
| Recon | Segmentation, least privilege | DET-0016 |

## Baseline lifecycle

1. **Import** SCT baselines for DC, member server, and Win11.
2. **Tune** to the lab (link to tier OUs, add the lab-specific GPOs in `gpo-implementation.md`).
3. **Pilot** Block-mode controls (ASR, USB) on one host before fleet enforcement.
4. **Validate** with `gpresult`/RSoP + the attack simulations (a control isn't "on" until an attack
   proves it).
5. **Audit** continuously with `AuditReport.ps1` and Wazuh SCA (CIS assessment per host).
6. **Review** quarterly; re-baseline against new CIS/SCT releases.

## What's intentionally *not* hardened (scoping honesty)

The lab seeds a few **documented weaknesses** (W1–W5 in
[`../Architecture/03-active-directory-design.md`](../Architecture/03-active-directory-design.md#7-intentional-weaknesses-so-simulations-are-realistic))
so the attack simulations are realistic. Each is remediated in its simulation's report. Calling these
out — rather than pretending the lab is perfect — is itself part of the security mindset: know your
exposure, prioritize it, and prove the fix.
