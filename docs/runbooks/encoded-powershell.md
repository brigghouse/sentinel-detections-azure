# Runbook: PowerShell launched with an encoded command

| | |
| --- | --- |
| Rule | [`detections/endpoint/encoded-powershell.yaml`](../../detections/endpoint/encoded-powershell.yaml) |
| Rule id | `3d5bc1dc-0713-4aec-94d6-99e956815879` |
| Severity | Medium, High when the decoded command has download or in-memory execution keywords |
| ATT&CK | T1059.001 PowerShell, T1027.010 Command Obfuscation |
| Data | `DeviceProcessEvents` (Defender XDR connector), watchlist `EncodedCommandAllowlist` (SearchKey = SHA-256 of the Base64 text) |

## What it detects

PowerShell started with `-EncodedCommand` or any prefix of it, using `-`, `/` or a Unicode dash, followed by a Base64 payload of 16+ characters. `DecodedCommand` shows the decoded text (ASCII characters only).

## False positives

- **Management tools** (RMM agents, SCCM scripts, some installers) that pass scripts encoded to avoid quoting problems. Allowlist the exact payload: add `PayloadSha256` from the alert to `EncodedCommandAllowlist` with the tool owner in the item. Do not allowlist by parent process: attackers launch from the same parents.
- **Admins** who prefer `-enc` for one-liners.

Not covered: obfuscation with caret escaping (`-^e^n^c`), payloads passed through environment variables or stdin, and PowerShell hosted in other processes (no powershell.exe).

## Triage

1. Read `DecodedCommand`. Download cradles, `IEX`, reflection or AMSI bypass strings mean treat as malicious.
2. Look at the parent (`InitiatingProcessFileName`). Office apps, browsers, `wscript.exe` or `mshta.exe` launching encoded PowerShell is a phishing chain.
3. Check network connections by the PowerShell process (first pivot) and files it wrote (second pivot).
4. Check if the same payload ran on other devices (third pivot).

## KQL pivots

Network connections from the PowerShell process:

```kql
let device = "ws-fin-01.contoso.local";
let pid = 4412;
DeviceNetworkEvents
| where TimeGenerated > ago(1d)
| where DeviceName == device and InitiatingProcessId == pid
| project TimeGenerated, RemoteIP, RemotePort, RemoteUrl, ActionType
```

Files written by the process:

```kql
let device = "ws-fin-01.contoso.local";
let pid = 4412;
DeviceFileEvents
| where TimeGenerated > ago(1d)
| where DeviceName == device and InitiatingProcessId == pid
| project TimeGenerated, ActionType, FolderPath, FileName, SHA256
```

The same encoded payload elsewhere in the estate:

```kql
let payloadFragment = "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA";
DeviceProcessEvents
| where TimeGenerated > ago(7d)
| where ProcessCommandLine has payloadFragment
| summarize Runs = count(), FirstSeen = min(TimeGenerated) by DeviceName, AccountName, InitiatingProcessFileName
```

## Containment

- Isolate the device in Defender for Endpoint if the decoded command is malicious.
- Block contacted URLs/IPs as Defender custom indicators.
- Reset the account's password if credential theft tooling is involved.

## Close criteria

- **True positive:** malicious script. Close after isolation, investigation of the chain and removal of persistence.
- **Benign positive:** known tooling; add `PayloadSha256` to `EncodedCommandAllowlist` with owner and reason.
- **False positive:** regex match on something that is not `-EncodedCommand`; raise a tuning change with the command line.
