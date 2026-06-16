# Automation & Deployment Helpers

Deployment/orchestration scripts that sit above the core build scripts in
[`../PowerShell/`](../PowerShell/).

| Script | Purpose | Run as / where |
|---|---|---|
| [`Install-Lab.ps1`](Install-Lab.ps1) | One-command orchestrator: OUs → Groups → Users → GPOs (idempotent) | Domain Admin on MGMT01 |
| [`Deploy-Sysmon.ps1`](Deploy-Sysmon.ps1) | Install/update Sysmon from the share; runs as a GPO **startup script** | SYSTEM (GPO) on every host |
| [`Register-ScheduledAudits.ps1`](Register-ScheduledAudits.ps1) | Weekly scheduled `HealthCheck.ps1` + `AuditReport.ps1` → `../Reports/` | Admin on MGMT01 |

## Typical bring-up

```powershell
# 1. Build the directory (one command)
.\Install-Lab.ps1 -SeedWeaknesses

# 2. Make Sysmon fleet-wide: stage \\FS01\Software\Sysmon\, then link Deploy-Sysmon.ps1
#    as a Computer Startup script in the BL-Sysmon GPO. Hosts self-install on next boot.

# 3. Stand up monitoring: see ../Monitoring/wef and ../Monitoring/wazuh READMEs.

# 4. Schedule ongoing audits
.\Register-ScheduledAudits.ps1 -RunAsUser 'CORP\svc-audit$'
```

## Design notes

- **Idempotent everywhere** — every script is safe to re-run; the lab can be torn down and rebuilt
  for repeated detection testing without drift.
- **Separation of duties** — *build* scripts (change AD) live in `PowerShell/`; *deploy/operate*
  scripts live here. Build = Domain Admin; the scheduled audits run read-only under a least-privilege
  (g)MSA.
- **GPO over per-host** — Sysmon and the WEF subscription propagate via GPO, so config changes are a
  one-file edit, not a fleet touch.
