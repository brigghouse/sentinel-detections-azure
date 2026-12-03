# Runbook: Azure resource lock removed

| | |
| --- | --- |
| Rule | [`detections/azure/resource-lock-removed.yaml`](../../detections/azure/resource-lock-removed.yaml) |
| Rule id | `7cb57e6a-10ca-4218-a541-7e92cbed6943` |
| Severity | Medium |
| ATT&CK | T1485 Data Destruction, T1562 Impair Defenses |
| Data | `AzureActivity` |

## What it detects

A successful `MICROSOFT.AUTHORIZATION/LOCKS/DELETE`. `LockedScope` is the resource, resource group or subscription that lost its lock. Callers listed in the query's `approvedCallers` are excluded.

## False positives

- **Planned maintenance** that needs a lock lifted (deleting a resource inside a locked group).
- **Release pipelines** that remove and re-add locks. Put their object IDs in `approvedCallers` rather than ignoring the alert.

## Triage

1. What was protected? Locks on backup vaults, the Sentinel workspace, or production databases matter most.
2. Was the lock re-added (first pivot)? Removal without re-adding is the concerning case.
3. What did the caller do after removing it (second pivot)? Deletes on the same scope within minutes are the pattern before ransomware-style destruction in cloud estates.

## KQL pivots

Lock and delete operations on the scope:

```kql
let scope = "/subscriptions/0000/resourcegroups/rg-sentinel";
AzureActivity
| where TimeGenerated > ago(1d)
| where _ResourceId startswith scope
| where OperationNameValue has_any ("LOCKS", "/DELETE")
| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, _ResourceId
| order by TimeGenerated asc
```

The caller's other changes:

```kql
let caller = "dan@contoso.co.uk";
AzureActivity
| where TimeGenerated > ago(1d)
| where Caller =~ caller
| where ActivityStatusValue in~ ("Success", "Succeeded")
| summarize Operations = count() by OperationNameValue
| order by Operations desc
```

## Containment

- Re-apply the lock.
- If deletes followed, check soft-delete and backups for the affected resources straight away (Key Vault, Storage, Recovery Services vault soft-delete windows are limited).
- Restrict `Microsoft.Authorization/locks/delete` to a small group with PIM.

## Close criteria

- **True positive:** unauthorised removal. Close after the lock is restored and no destructive follow-up occurred, or after a separate incident is raised if it did.
- **Benign positive:** planned work with a ticket, lock restored afterwards.
- **False positive:** not expected for this logic.
