# Windows Event Forwarding (WEF)

**WEF** is Microsoft's native, **agentless** log-collection mechanism. Source hosts forward
selected events over WinRM to a **Windows Event Collector (WEC)**, where they land in the
`ForwardedEvents` log. In this lab the WEC is **`MGMT01`**, and a Wazuh agent on `MGMT01` ships
`ForwardedEvents` onward to the Wazuh manager on `SEC01`.

## Why WEF (interview answer)

- **Agentless** — no third-party software on endpoints; uses WinRM (built in) + Kerberos. Every
  Windows shop expects you to know it.
- **Source-initiated** — clients are told *where* to report via GPO and push to the collector. New
  domain-joined machines start forwarding automatically; nothing to deploy per host.
- **Filtered at the source** — XPath queries mean you forward only the events you want, saving
  bandwidth and SIEM license/volume.
- **Resilient** — if the collector is down, clients queue and retry.

### Source-initiated vs collector-initiated

| | Source-initiated (used here) | Collector-initiated |
|---|---|---|
| Who starts | Client pushes to collector | Collector pulls from each client |
| Config | One GPO points all clients at the WEC | Collector needs each client listed |
| Scale | Excellent (zero per-host config) | Poor (manual client list) |
| Firewall | Client → collector 5985 | Collector → each client 5985 |

## Setup

### 1. Collector (`MGMT01`)
```cmd
:: Enable the collector service
wecutil qc /q

:: Create the subscription from the XML in this folder
wecutil cs corp-security-subscription.xml

:: Verify
wecutil gs CORP-Security-Telemetry
wecutil gr CORP-Security-Telemetry      :: runtime status / per-source health
```

### 2. Clients (via GPO `BL-WEF-Subscription`)
Set by `../../PowerShell/Deploy-GPOs.ps1`:
```
Computer > Policies > Admin Templates > Windows Components > Event Forwarding >
  Configure target Subscription Manager =
  Server=http://MGMT01.corp.local:5985/wsman/SubscriptionManager/WEC,Refresh=60
```
Also add the **Network Service** account to the **Event Log Readers** group on clients (GPO
Restricted Groups) so WinRM can read the Security log, and ensure **WinRM** is running
(`Enable-PSRemoting` / GPO `Allow remote server management through WinRM`).

### 3. Validate
```powershell
# On MGMT01 - are events arriving?
Get-WinEvent -LogName ForwardedEvents -MaxEvents 20

# On a client - is the subscription active?
Get-WinEvent -LogName Microsoft-Windows-Eventlog-ForwardingPlugin/Operational -MaxEvents 10
```

## What gets forwarded

The subscription (`corp-security-subscription.xml`) collects, with targeted XPath filters:

| Channel | Key Event IDs | Feeds detections |
|---|---|---|
| Security — auth | 4624/4625/4634/4647/4648/4672/4768/4769/4771/4776 | DET-0001/0002/0003/0005/0006/0017 |
| Security — account/group mgmt | 4720/4722/4724/4725/4726/4728/4732/4756/4738/4740/4767 | DET-0007/0008/0018 |
| Security — scheduled tasks | 4698/4699 | DET-0009 (persistence) |
| Security — DS changes | 5136/5137/5141 | DET-0015 (GPO/object change) |
| Security — log cleared | 1102 | DET-0013 |
| PowerShell/Operational | 4103/4104 | DET-0011 |
| Sysmon/Operational | all | DET-0009/0010/0011/0014 |
| Defender/Operational | 1116/1117/5001/5010 | DET-0012 |
| System | 7045 (new service), 104 (log cleared) | DET-0009/0013 |

> **Sizing note:** `ContentFormat = RenderedText` makes events self-describing on the collector
> (no publisher manifest needed downstream) at a small size cost — the right trade-off when a
> non-Windows SIEM (Wazuh) parses them. Use `Events` (binary) if bandwidth is tight.
