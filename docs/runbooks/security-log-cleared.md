# Runbook: Windows event log cleared

| | |
| --- | --- |
| Rule | [`detections/endpoint/security-log-cleared.yaml`](../../detections/endpoint/security-log-cleared.yaml) |
| Rule id | `16d48792-7000-4d99-bf28-33fe9d14cc36` |
| Severity | Medium |
| ATT&CK | T1070.001 Indicator Removal: Clear Windows Event Logs |
| Data | `SecurityEvent` (event 1102), `DeviceProcessEvents` |

## What it detects

Security log cleared (event 1102), or a command that clears logs: `wevtutil cl` / `clear-log`, `Clear-EventLog`, `Remove-EventLog`, or `EventLogSession.ClearLog(`. `Method` says which source fired.

## False positives

- **Gold-image preparation** or sysprep scripts that clear logs before capture.
- **Lab and test machines.**

Not covered: log tampering that does not clear (stopping the EventLog service, disabling audit policy with `auditpol`, deleting `.evtx` files with the service stopped), and clearing logs other than Security when Defender for Endpoint is not on the host.

## Triage

1. Was this a production server or user device? Clearing logs on production is rarely legitimate.
2. What happened just before the clear (first pivot)? Attackers clear logs after lateral movement or credential dumping.
3. Use other sources for the cleared period: Defender for Endpoint telemetry and anything already forwarded to Sentinel before the clear are intact.

## KQL pivots

Activity on the host in the hour before the clear:

```kql
let host = "srv-file-01.contoso.local";
let clearedAt = ago(30m);
DeviceProcessEvents
| where TimeGenerated between ((clearedAt - 1h) .. clearedAt)
| where DeviceName == host
| project TimeGenerated, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
| order by TimeGenerated asc
```

Security events already forwarded from the host before the clear:

```kql
let host = "srv-file-01.contoso.local";
SecurityEvent
| where TimeGenerated > ago(1d)
| where Computer == host
| summarize Events = count() by EventID, Activity
| order by Events desc
```

## Containment

- If unexplained, isolate the host and investigate as a likely compromise.
- Reset credentials of the account that cleared the log.
- Make sure all servers forward security events to Sentinel promptly, so local clearing loses nothing.

## Close criteria

- **True positive:** unexplained clear. Close after host investigation, or escalate.
- **Benign positive:** imaging or lab activity with a ticket.
- **False positive:** a command-line match that does not clear logs; raise a tuning change.
