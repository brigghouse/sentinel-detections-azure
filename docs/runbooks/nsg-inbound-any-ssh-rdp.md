# Runbook: NSG rule opened SSH or RDP to the internet

| | |
| --- | --- |
| Rule | [`detections/azure/nsg-inbound-any-ssh-rdp.yaml`](../../detections/azure/nsg-inbound-any-ssh-rdp.yaml) |
| Rule id | `cec186ca-8ac5-4c97-9590-090286cb9223` |
| Severity | High |
| ATT&CK | T1562.007 Disable or Modify Cloud Firewall, T1133 External Remote Services |
| Data | `AzureActivity` |

## What it detects

A successful NSG write whose request body allows inbound traffic from any source (`*`, `0.0.0.0/0`, `::/0`, `Internet`, `Any`) to a port range containing 22 or 3389. It reads both single-rule writes (`.../SECURITYRULES/WRITE`) and whole-NSG writes with inline rules. One alert per rule per change.

## False positives

- **"Temporary" admin access** opened by an engineer to debug a VM. This is still a real exposure (internet-wide RDP scanning finds new hosts in minutes) and should be replaced with Azure Bastion or Just-In-Time access.
- **Honeypots** deliberately exposed by the security team.

Not covered: rules exposing other admin ports (WinRM 5985/5986, SQL 1433), and exposure through Azure Firewall DNAT or public load balancer rules rather than NSGs.

## Triage

1. Identify the VM(s) behind the NSG (subnet or NIC association) and whether they have public IPs. An NSG rule only exposes hosts that are reachable.
2. Check the caller and their history of NSG changes (first pivot). A service principal from a pipeline is different from a user in the portal.
3. Check for successful logons to the exposed VMs since the change (second pivot, needs Defender for Endpoint or SecurityEvent from the VM).
4. Ask the caller why. If "temporary", agree a removal time now.

## KQL pivots

NSG changes by the same caller over 7 days:

```kql
let caller = "bella@contoso.co.uk";
AzureActivity
| where TimeGenerated > ago(7d)
| where Caller =~ caller
| where OperationNameValue has "NETWORKSECURITYGROUPS"
| where ActivityStatusValue in~ ("Success", "Succeeded")
| project TimeGenerated, OperationNameValue, _ResourceId, CallerIpAddress
```

Inbound remote logons on exposed devices since the change:

```kql
let exposedHosts = dynamic(["vm-web-01"]);
DeviceLogonEvents
| where TimeGenerated > ago(1d)
| where DeviceName has_any (exposedHosts)
| where LogonType in ("RemoteInteractive", "Network")
| where not(ipv4_is_private(RemoteIP))
| summarize Attempts = count(), Successes = countif(ActionType == "LogonSuccess") by DeviceName, RemoteIP, AccountName
```

## Containment

- Delete the rule or restrict the source to known admin IPs. Prefer Azure Bastion or Defender for Cloud Just-In-Time VM access.
- If successful external logons occurred, isolate the VM (Defender for Endpoint device isolation) and treat it as compromised.
- Consider an Azure Policy deny effect for inbound any-source rules on management ports.

## Close criteria

- **True positive:** unapproved exposure. Close when the rule is removed and no external logons succeeded (or a separate incident is opened if they did).
- **Benign positive:** approved honeypot or test, documented.
- **False positive:** not expected for this logic; if a source prefix such as a specific service tag is misread, raise a tuning change.
