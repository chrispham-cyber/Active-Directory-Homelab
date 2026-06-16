# Sysmon Deployment

[System Monitor (Sysmon)](https://learn.microsoft.com/sysinternals/downloads/sysmon) is a Windows
system service + driver that logs high-fidelity endpoint telemetry to
`Microsoft-Windows-Sysmon/Operational` — process creation **with full command line, parent process,
and hashes**, network connections, image loads, LSASS access, named pipes, DNS, registry, and WMI.
The native Windows Security log alone doesn't give you process lineage; Sysmon does.

## Why Sysmon (interview answer)

| Native Windows | Sysmon adds |
|---|---|
| 4688 process creation (if audited) | Parent process, hashes (SHA256/IMPHASH), GUIDs that correlate child↔parent across events |
| — | LSASS access (Event 10) → credential-theft visibility (Mimikatz) |
| — | Named pipes (17/18) → PsExec / Cobalt Strike lateral movement |
| — | DNS queries (22) tied to the originating process |
| — | Consistent, parseable schema independent of audit-policy gaps |

## Install / update

```powershell
# Install (run once per host; -accepteula required)
.\sysmon64.exe -accepteula -i sysmon-config.xml

# Update the running config after edits (no reinstall needed)
.\sysmon64.exe -c sysmon-config.xml

# Verify
Get-Service Sysmon64
Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' | Select RecordCount
```

Mass-deploy via GPO (startup script) or the Wazuh agent / your config-management tool. The
`BL-Sysmon` GPO (see `../../Documentation/gpo-implementation.md`) copies the binary + config from
`\\FS01\Software\Sysmon\` and runs the install/update at startup, so config changes propagate by
editing one file on the share.

## About this config

`sysmon-config.xml` is a tuned, **include-by-default-deny** baseline: it logs known attacker
behaviours and excludes high-volume known-good noise (e.g., Defender reading LSASS). It deliberately
covers the techniques exercised in the attack simulations:

| Sysmon Event | Technique surfaced | Detection |
|---|---|---|
| 1 ProcessCreate | Encoded/download-cradle PowerShell, LOLBins, Office→shell | DET-0011 |
| 10 ProcessAccess (LSASS) | Credential dumping (T1003.001) | DET-0010 |
| 17/18 PipeEvent | PsExec / CS lateral movement (T1021/T1570) | DET-0009 |
| 3 NetworkConnect | C2 beaconing from interpreters | DET-0011 |
| 12/13 RegistryEvent | Run-key / service persistence, Defender tamper | DET-0014 |
| 22 DnsQuery | Tooling resolving C2 domains | supporting |

> The config is a **starting baseline**, not a finished product. In a real deployment you tune
> excludes against 1–2 weeks of your own data to cut false positives — that tuning process is
> itself a documented skill (see `../../Documentation/monitoring-guide.md`).
