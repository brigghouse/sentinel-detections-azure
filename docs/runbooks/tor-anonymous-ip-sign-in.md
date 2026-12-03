# Runbook: Entra ID sign-in from a Tor exit node or anonymising IP

| | |
| --- | --- |
| Rule | [`detections/entra-id/tor-anonymous-ip-sign-in.yaml`](../../detections/entra-id/tor-anonymous-ip-sign-in.yaml) |
| Rule id | `f8400e7b-068a-41c9-b0be-21b329796c36` |
| Severity | Medium, High when any attempt succeeded |
| ATT&CK | T1078.004 Cloud Accounts, T1090.003 Multi-hop Proxy |
| Data | `SigninLogs`, watchlist `TorExitNodes` |

## What it detects

Sign-in attempts from an IP on the `TorExitNodes` watchlist, or tagged `anonymizedIPAddress` by Entra ID Protection. `MatchSource` says which.

### Keeping the watchlist fresh

The Tor Project publishes current exit nodes at `https://check.torproject.org/torbulkexitlist`. The list changes daily. Refresh the watchlist on a schedule (a Logic App or an Azure Automation runbook that downloads the list and replaces the watchlist items). A stale list causes false negatives, and an IP that has stopped being an exit node can cause false positives.

## False positives

- **Privacy-conscious staff** using Tor Browser or a consumer VPN that Entra ID classifies as anonymous.
- **Security staff** testing from Tor.
- **Stale watchlist entries** (see above).

## Triage

1. Check `Successes`. Failures only, against several users, are usually spraying through Tor; a success means a valid credential.
2. Check the other users the IP has tried (first pivot).
3. Ask the user if they use Tor or a VPN. Many organisations' acceptable-use policy forbids it, which is a separate HR matter.
4. For successes, check post-sign-in activity as in the new-country runbook.

## KQL pivots

Everything from the IP in the last 7 days:

```kql
let ip = "185.220.101.1";
SigninLogs
| where TimeGenerated > ago(7d)
| where IPAddress == ip
| summarize Attempts = count(), Successes = countif(ResultType == "0"), Apps = make_set(AppDisplayName, 10) by UserPrincipalName
```

Is the IP still on the watchlist, and when was it added:

```kql
let ip = "185.220.101.1";
_GetWatchlist('TorExitNodes')
| where SearchKey == ip
```

## Containment

- For successes: revoke sessions and reset the password.
- Block anonymous IPs with a Conditional Access sign-in risk policy (needs Entra ID P2) or a named location built from the Tor list.

## Close criteria

- **True positive:** an attacker used Tor; close after containment.
- **Benign positive:** approved security testing or a documented user exception.
- **False positive:** IP no longer a Tor exit node. Fix the watchlist refresh.
