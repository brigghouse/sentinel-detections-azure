# Runbook: Azure diagnostic setting deleted

| | |
| --- | --- |
| Rule | [`detections/azure/diagnostic-setting-deleted.yaml`](../../detections/azure/diagnostic-setting-deleted.yaml) |
| Rule id | `c62384e9-5c32-4ce2-ad24-71d5f579f1ea` |
| Severity | Medium |
| ATT&CK | T1562.008 Disable or Modify Cloud Logs |
| Data | `AzureActivity` |

## What it detects

A successful `MICROSOFT.INSIGHTS/DIAGNOSTICSETTINGS/DELETE` on any resource or subscription. `MonitoredResourceId` is the resource that stopped sending logs.

## False positives

- **Resource decommissioning**: deleting a resource group removes its diagnostic settings.
- **IaC re-deployment** that deletes and recreates settings with a new name. A WRITE for the same resource shortly after the DELETE indicates this.

Not covered: diagnostic settings edited to drop log categories (a WRITE, not a DELETE), the Entra ID tenant diagnostic setting (logged in `AuditLogs`, not `AzureActivity`), and changes to Data Collection Rules.

## Triage

1. What lost logging? A Key Vault, the Sentinel workspace itself, a subscription's Activity Log export, or a firewall is serious; a dev resource is less so.
2. Was the setting recreated (first pivot)? A delete followed by a WRITE from the same pipeline is normal IaC churn.
3. Who did it and from where? A user in the portal at an odd hour is different from a deployment pipeline.
4. Check for activity on the monitored resource after the delete, while it was not logging (second pivot).

## KQL pivots

Diagnostic setting writes and deletes on the same resource:

```kql
let resource = "/subscriptions/0000/resourcegroups/rg-sec/providers/microsoft.keyvault/vaults/kv-soc";
AzureActivity
| where TimeGenerated > ago(2d)
| where OperationNameValue has "DIAGNOSTICSETTINGS"
| where _ResourceId startswith resource
| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress
| order by TimeGenerated asc
```

Control-plane activity by the caller after the delete:

```kql
let caller = "carl@contoso.co.uk";
AzureActivity
| where TimeGenerated > ago(1d)
| where Caller =~ caller
| where ActivityStatusValue in~ ("Success", "Succeeded")
| project TimeGenerated, OperationNameValue, _ResourceId
| order by TimeGenerated asc
```

## Containment

- Recreate the diagnostic setting (re-run the Bicep deployment or Azure Policy remediation task).
- Enforce settings with Azure Policy `DeployIfNotExists` so deletion is reverted automatically, and restrict `Microsoft.Insights/diagnosticSettings/delete` to the platform team.

## Close criteria

- **True positive:** unauthorised removal. Close after the setting is restored and the logging gap is reviewed for activity.
- **Benign positive:** decommissioning or IaC churn with a matching change; confirm the setting was recreated where needed.
- **False positive:** not expected for this logic.
