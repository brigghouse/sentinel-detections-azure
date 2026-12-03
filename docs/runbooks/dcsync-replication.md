# Runbook: DCSync - directory replication requested by a non-DC account

| | |
| --- | --- |
| Rule | [`detections/endpoint/dcsync-replication.yaml`](../../detections/endpoint/dcsync-replication.yaml) |
| Rule id | `81690e29-66c2-4e0b-8d85-497bcd8aa11e` |
| Severity | High |
| ATT&CK | T1003.006 OS Credential Dumping: DCSync |
| Data | `SecurityEvent` event 4662 from domain controllers, watchlist `AllowedReplicationAccounts` (SearchKey = SID) |

## What it detects

Event 4662 with access mask 0x100 (control access) and one of the three directory replication extended-right GUIDs, by an account that is not a computer account and not on the SID allowlist. Needs "Audit Directory Service Access" and a SACL on the domain object for the replication rights (Microsoft Defender for Identity guidance sets this up).

## False positives

- **Entra Connect (Azure AD Connect) sync account** (`MSOL_...`) and similar sync tools. Add their **SID** to `AllowedReplicationAccounts`.
- **Backup or identity products** that read password hashes by design.

Not covered: DCSync from a compromised domain controller computer account, DCShadow, and environments where 4662 auditing is not configured (the rule then sees nothing; check event volume).

## Triage

1. Treat as critical. DCSync means the actor already has replication rights, typically Domain Admin-equivalent, and can now forge golden tickets with the krbtgt hash.
2. Find where the account logged on from (first pivot) and the source host of the replication (4624 with the same `SubjectLogonId` on the DC).
3. Check how the account got replication rights: recent ACL changes on the domain object (event 5136) or group membership changes.

## KQL pivots

Logon events for the account on the DC around the same time:

```kql
let account = "helpdesk.tmp";
SecurityEvent
| where TimeGenerated > ago(1d)
| where EventID == 4624 and TargetUserName =~ account
| project TimeGenerated, Computer, IpAddress, TargetUserName, Activity
```

Recent changes to group membership involving the account:

```kql
let account = "helpdesk.tmp";
SecurityEvent
| where TimeGenerated > ago(7d)
| where EventID in (4728, 4732, 4756)
| where Account has account or TargetUserName has account
| project TimeGenerated, EventID, Activity, Account, TargetUserName, Computer
```

## Containment

- Disable the account and reset its password twice.
- Plan a **double krbtgt password reset** (with the AD replication interval between resets) if the krbtgt hash may have been replicated.
- Remove any replication rights or group memberships granted to the account.
- Escalate to incident response: this is a domain compromise.

## Close criteria

- **True positive:** close only after domain-level recovery actions are complete and tracked under an IR case.
- **Benign positive:** a sync account missing from the allowlist; add its SID and record the owner.
- **False positive:** not expected for this logic.
