# Splunk (alternative SIEM path)

The lab runs on **Wazuh**, but the same telemetry maps cleanly to **Splunk**, and the detections
are written in Sigma so they compile to SPL. This folder documents the Splunk ingest path so the
project demonstrates fluency in the most common enterprise SIEM as well.

## Ingest

- Install the **Splunk Universal Forwarder** on the WEC (`MGMT01`) — and optionally each host — and
  deploy `inputs.conf` (in this folder). Shipping `ForwardedEvents` from the WEC gives whole-estate
  coverage with one forwarder.
- Install the **Splunk Add-on for Microsoft Windows** (TA-windows) and **Splunk Add-on for Sysmon**
  for CIM-compliant field extraction (`Authentication`, `Endpoint.Processes`, `Network_Traffic`
  data models). CIM compliance is what lets the SPL detections in `../../Detection-Rules/splunk/`
  use normalized field names.

## Why document both Wazuh and Splunk

- **Wazuh** = free, open, runs on the lab's Linux host; great for a self-funded portfolio.
- **Splunk** = the SIEM most enterprises actually run; SPL is a named requirement on many SOC job
  postings.

Showing that detections are authored once (Sigma) and deployed to either backend is exactly the
detection-engineering maturity hiring managers look for — see
[`../../Detection-Rules/README.md`](../../Detection-Rules/README.md).

## Validate

```spl
index=win | stats count by sourcetype, host        | sort -count
index=win EventCode=4625 | timechart span=5m count  by Account_Name
```
If both queries return data, the pipeline is healthy.
