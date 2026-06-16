# Reports

- [`executive-summary.md`](executive-summary.md) — one-page summary for managers/recruiters: what was
  built, before/after risk posture, headline finding, metrics, self-scoring.
- [`attack-report-template.md`](attack-report-template.md) — reusable template for new attack
  simulations (the completed ones live in [`../Attack-Simulations/`](../Attack-Simulations/)).

**Generated reports** also land here at runtime:
- `HealthCheck-<date>.html` — from [`../PowerShell/HealthCheck.ps1`](../PowerShell/HealthCheck.ps1)
  (DC/replication/SYSVOL/time/DNS/FSMO).
- `SecurityAudit-<date>.html` — from [`../PowerShell/AuditReport.ps1`](../PowerShell/AuditReport.ps1)
  (privileged groups, Kerberoast/AS-REP, stale accounts, password policy, krbtgt age).

These are scheduled weekly by [`../Automation/Register-ScheduledAudits.ps1`](../Automation/Register-ScheduledAudits.ps1).
