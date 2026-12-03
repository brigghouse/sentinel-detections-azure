# Runbook: LSASS memory access or dump attempt

| | |
| --- | --- |
| Rule | [`detections/endpoint/lsass-credential-dumping.yaml`](../../detections/endpoint/lsass-credential-dumping.yaml) |
| Rule id | `0c8e7c20-5ad7-46d3-b6b1-dd11712380e5` |
| Severity | High |
| ATT&CK | T1003.001 OS Credential Dumping: LSASS Memory |
| Data | `DeviceProcessEvents`, `DeviceEvents` (Defender XDR connector) |

## What it detects

Either a known LSASS dumping command line (comsvcs.dll MiniDump, ProcDump `-ma` on lsass, `Out-Minidump`, Mimikatz `sekurlsa::`/`lsadump::`) or an `OpenProcessApiCall` on lsass.exe by a process that is not a listed system or Defender binary in its expected folder. `DetectionSource` says which.

## False positives

- **Support engineers** taking an LSASS dump for Microsoft support. This should be rare and pre-arranged.
- **Third-party security agents** (EDR, DLP, password filters) not in the expected list. Add them with their full folder path, never by file name alone.

Not covered: dumping via direct syscalls or kernel drivers that Defender does not surface as `OpenProcessApiCall`, renamed `rundll32.exe` copies, and `MiniDumpWriteDump` from custom tools without a recognisable command line. Defender for Endpoint's own LSASS alerts complement this rule.

## Triage

1. Treat as a likely compromise until shown otherwise; credential theft usually follows initial access within hours.
2. Identify how the actor process started (first pivot: the process tree).
3. Look for the dump file (second pivot) and whether it was copied off the machine.
4. List accounts that logged on to the device recently; their credentials may now be exposed.

## KQL pivots

Process tree around the actor:

```kql
let device = "ws-hr-07.contoso.local";
DeviceProcessEvents
| where TimeGenerated > ago(1d)
| where DeviceName == device
| project TimeGenerated, InitiatingProcessFileName, FileName, ProcessCommandLine, AccountName, ProcessId, InitiatingProcessId
| order by TimeGenerated asc
```

Dump files written on the device:

```kql
let device = "ws-hr-07.contoso.local";
DeviceFileEvents
| where TimeGenerated > ago(1d)
| where DeviceName == device
| where FileName endswith ".dmp" or FolderPath has "Temp"
| project TimeGenerated, ActionType, FolderPath, FileName, InitiatingProcessFileName, InitiatingProcessAccountName
```

Accounts that logged on to the device in the last week (credentials at risk):

```kql
let device = "ws-hr-07.contoso.local";
DeviceLogonEvents
| where TimeGenerated > ago(7d)
| where DeviceName == device and ActionType == "LogonSuccess"
| summarize LastLogon = max(TimeGenerated) by AccountDomain, AccountName, LogonType
```

## Containment

- Isolate the device.
- Reset passwords for every account that had a session on the device, starting with privileged accounts. If a domain admin logged on, consider krbtgt reset planning.
- Enable LSA protection (RunAsPPL) and Credential Guard, and the ASR rule "Block credential stealing from the Windows local security authority subsystem".

## Close criteria

- **True positive:** credential dumping. Close after isolation, credential resets and scoping of lateral movement.
- **Benign positive:** sanctioned support dump with ticket and engineer name.
- **False positive:** legitimate security tool; add it with its full path to `expectedLsassOpeners` through a reviewed change.
