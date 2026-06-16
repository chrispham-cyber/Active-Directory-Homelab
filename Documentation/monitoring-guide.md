# Monitoring Guide

How visibility works in this lab, end to end — from the audit settings that *generate* events, to
the pipeline that *moves* them, to the SIEM that *alerts* on them. This is the "how it was
monitored" story for reviewers.

## 1. The pipeline

```
            GENERATE                         MOVE                          ALERT
 ┌────────────────────────────┐   ┌────────────────────────┐   ┌────────────────────────┐
 │ Advanced Audit Policy (GPO)│   │ WEF source-initiated    │   │ Wazuh manager (SEC01)  │
 │ PowerShell logging  (GPO)  │──►│   → WEC = MGMT01        │──►│  decoders → rules      │
 │ Sysmon (driver+service)    │   │   → ForwardedEvents     │   │  → alerts → dashboard  │
 └────────────────────────────┘   │ Wazuh agents (per host) │   │  → MITRE ATT&CK map    │
                                   └────────────────────────┘   └────────────────────────┘
```

Two complementary transports:
- **WEF → WEC (MGMT01)**: Windows-native, agentless, whole-estate `ForwardedEvents`.
- **Wazuh agent (per host)**: adds FIM and CIS (SCA) and local-channel redundancy.

## 2. What we audit and which Event IDs result

Set via the **`BL-Audit-Policy`** GPO using **Advanced Audit Policy Configuration** (not the legacy
nine categories — the advanced subcategories are the modern, granular control, and "Force audit
policy subcategory settings" is enabled so they win).

| Audit subcategory | Setting | Key Event IDs |
|---|---|---|
| Logon | Success+Failure | 4624, 4625, 4648 |
| Logoff | Success | 4634, 4647 |
| Account Lockout | Success | 4740 |
| Special Logon | Success | 4672 (admin logon) |
| Kerberos Authentication Service | Success+Failure | 4768 (TGT), 4771 (pre-auth fail) |
| Kerberos Service Ticket Ops | Success+Failure | 4769 (TGS) |
| Credential Validation | Success+Failure | 4776 (NTLM) |
| User Account Management | Success+Failure | 4720/4722/4723/4724/4725/4726/4738/4767 |
| Security Group Management | Success+Failure | 4727/4728/4729/4731/4732/4733/4756/4757 |
| Computer Account Management | Success | 4741/4742 |
| Directory Service Changes | Success | 5136/5137/5141 |
| Audit Policy Change | Success | 4719 |
| Other System Events / log mgmt | Success | 1102 (Security log cleared) |
| Process Creation | Success | 4688 (+ `Include command line` enabled) |
| PowerShell | (separate GPO) | 4103 (module/pipeline), 4104 (script block) |

> **4688 vs Sysmon 1:** both log process creation. 4688 is native (enable *Include command line in
> process creation events*); Sysmon 1 adds parent process, hashes, and correlatable GUIDs. The lab
> runs both — 4688 as a safety net, Sysmon as the rich source.

## 3. PowerShell logging (the `BL-PowerShell-Logging` GPO)

| Feature | Event | Why |
|---|---|---|
| **Script Block Logging** | 4104 | Logs the *actual code executed*, de-obfuscated — defeats most encoding tricks (T1059.001) |
| **Module Logging** | 4103 | Pipeline/cmdlet invocation detail |
| **Transcription** | file | Full input/output transcript to `\\FS01\PSTranscripts$` (write-only share) |

This is the single highest-value logging upgrade for detecting modern attacks — most tradecraft is
PowerShell/.NET, and 4104 sees through `-EncodedCommand`.

## 4. Collection (WEF) and the collector

`MGMT01` runs the **Windows Event Collector**. Clients are pointed at it by the
`BL-WEF-Subscription` GPO; the subscription (`Monitoring/wef/corp-security-subscription.xml`)
filters to the channels in the table above. Setup, validation, and the source/collector-initiated
explanation are in [`../Monitoring/wef/README.md`](../Monitoring/wef/README.md).

## 5. SIEM (Wazuh) and detections

The Wazuh manager on `SEC01` decodes the Windows events and runs the rules. Detections are authored
in **Sigma** (vendor-neutral) and compiled to Wazuh XML + Splunk SPL. Catalog and logic:
[`../Detection-Rules/README.md`](../Detection-Rules/README.md). Wazuh/Splunk setup:
[`../Monitoring/wazuh/README.md`](../Monitoring/wazuh/README.md) ·
[`../Monitoring/splunk/README.md`](../Monitoring/splunk/README.md).

## 6. Tuning methodology (false-positive reduction)

A detection isn't done when it fires on the attack — it's done when it *doesn't* fire on normal
business. The lab's tuning loop:

1. **Baseline** — run the rule in monitor-only against 1–2 weeks of normal activity.
2. **Triage hits** — every alert is either a true positive or a tuning input.
3. **Exclude precisely** — exclude by *specific* attribute (signed binary + known path + expected
   parent), never broad (whole host/user) which creates blind spots.
4. **Threshold** — convert noisy single-event rules to frequency/aggregation (e.g., spraying =
   *N accounts in T minutes*, not one 4625).
5. **Document** — record each exclusion + rationale so the next analyst understands the blind spot.

This loop is why several Sysmon excludes exist (e.g., Defender reading LSASS) and why
spraying/brute-force detections are thresholded, not per-event.

## 7. Validation checklist

- [ ] `gpresult /h` on a client shows `BL-Audit-Policy` + `BL-PowerShell-Logging` applied.
- [ ] A test bad logon produces 4625 on the host **and** in `ForwardedEvents` on `MGMT01`
      **and** as an event in Wazuh.
- [ ] `Get-WinEvent Microsoft-Windows-PowerShell/Operational` shows 4104 with full script text.
- [ ] Sysmon service running on every host; Event 1 has command line + hashes.
- [ ] Each `DET-XXXX` fires when its simulation runs (the attack reports capture the alert).
