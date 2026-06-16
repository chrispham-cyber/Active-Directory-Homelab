# Attack Simulation Report — <TITLE>

> ⚠️ Authorized lab only. Reusable template — copy for each new simulation. See the completed
> examples in [`../Attack-Simulations/`](../Attack-Simulations/).

| | |
|---|---|
| **ATT&CK** | T#### — <technique name> |
| **Date / operator** | |
| **Attacker host** | |
| **Target(s)** | |
| **Detections exercised** | DET-#### |
| **Related weakness** | W# (if any) |

## 1. Objective
*What this simulation proves and why it matters to the business.*

## 2. Methodology
*Exact, reproducible steps. Commands in fenced blocks. Note the privilege level required.*
```bash
# command(s)
```
*Result: what the attacker obtained.*

## 3. Detection
*Which telemetry caught it and the rule that fired.*

| Signal | Event ID / source | Detection |
|---|---|---|
| | | DET-#### |

**Example alert:**
```
<paste the SIEM alert>
```
*Detection insight: what is the durable signal (technique, not tool)?*

## 4. Investigation
*Analyst workflow, in order: triage → scope → correlate → assess → decide. Pivot fields, timeline.*

## 5. Remediation
| Control | Action | Type (prevent/detect) |
|---|---|---|
| | | |

**Verification:** *re-run the attack post-fix and show it fails / is contained. Evidence filename(s).*

## 6. Lessons / interview soundbite
> *One quotable paragraph: the mechanism, the fix, and the detection signal.*
