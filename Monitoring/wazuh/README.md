# Wazuh SIEM

[Wazuh](https://wazuh.com) 4.x is the lab's SIEM/XDR: a manager (analysis engine + rules), an
indexer (OpenSearch), and a dashboard. It ingests Windows events (decoded via the `eventchannel`
format), runs the detection rules, and raises alerts. Free, open-source, and runs on the Linux box
the lab already operates — which is why it's the primary choice (Splunk path documented in
`../splunk/`).

## Topology

```
Windows hosts ──(Sysmon + WEF)──► MGMT01 (WEC, ForwardedEvents)
   │  Wazuh agent on each host (local Security/Sysmon/PS + FIM + SCA)
   └────────────────────────────────► SEC01  Wazuh manager + indexer + dashboard (10.10.40.40)
```

## Manager install (SEC01 — Ubuntu 22.04)

```bash
# Quick single-node install (manager + indexer + dashboard)
curl -sO https://packages.wazuh.com/4.x/wazuh-install.sh
sudo bash ./wazuh-install.sh -a

# Dashboard: https://10.10.40.40  (admin password printed by the installer)
sudo tar -xf wazuh-install-files.tar    # contains generated credentials
```

Open only what's needed (see network design): agents 1514/1515 from all VLANs, dashboard 443 from
`MGMT01` only.

## Enroll a Windows agent

```powershell
# On each Windows host (installer from the Wazuh repo)
msiexec /i wazuh-agent.msi /q WAZUH_MANAGER="10.10.40.40" WAZUH_AGENT_GROUP="windows"
# Merge the localfile/syscheck/sca blocks from agent-ossec.conf into C:\Program Files (x86)\ossec-agent\ossec.conf
NET START Wazuh
```

Then on the manager:
```bash
sudo /var/ossec/bin/agent_control -l        # list agents / connection state
```

## Detection rules

Custom rules live in `/var/ossec/etc/rules/local_rules.xml`. The lab's detections are maintained as
source-of-truth Sigma in `../../Detection-Rules/sigma/` and compiled to Wazuh XML in
`../../Detection-Rules/wazuh/`. To load them:

```bash
sudo cp ../../Detection-Rules/wazuh/local_rules.xml /var/ossec/etc/rules/
sudo systemctl restart wazuh-manager
# Test a rule against a sample log without going live:
/var/ossec/bin/wazuh-logtest
```

Rule-ID convention: lab rules use the **100000–100099** custom range, one block per `DET-XXXX`
(mapping table in `../../Detection-Rules/README.md`).

## Useful Wazuh built-ins already mapped

Wazuh ships Windows/Sysmon decoders and many rules out of the box (e.g., rule group `windows`,
`sysmon`, `authentication_failed`). The lab's custom rules *extend/override* those for the specific
attack scenarios and add MITRE technique IDs so alerts pivot in the ATT&CK dashboard.

## Validation

- Dashboard → *Security events*: live events from every host.
- Trigger a test (e.g., 5 bad logons) and confirm the corresponding `DET-XXXX` alert.
- *Mitre ATT&CK* module populates technique IDs from the rule `<mitre>` tags.
