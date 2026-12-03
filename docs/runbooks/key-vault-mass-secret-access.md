# Runbook: Key Vault mass secret retrieval by one identity

| | |
| --- | --- |
| Rule | [`detections/azure/key-vault-mass-secret-access.yaml`](../../detections/azure/key-vault-mass-secret-access.yaml) |
| Rule id | `492afd55-4d1a-478c-b2a3-f66610aa2825` |
| Severity | High |
| ATT&CK | T1555.006 Cloud Secrets Management Stores |
| Data | `AzureDiagnostics` (Key Vault AuditEvent via diagnostic settings) |

## What it detects

One identity (UPN, app ID or object ID) read 10 or more distinct secrets in an hour, and that is more than double its highest hourly count over the previous 7 days. Identities with no history at all also alert.

### Why AzureDiagnostics and not AzureActivity

Secret reads are data-plane operations. `AzureActivity` only records control-plane changes (creating a vault, changing access policies). Without the vault's diagnostic setting sending `AuditEvent` to the workspace, this rule sees nothing. The Bicep in `infra/` creates that setting for the vault it deploys; other vaults need it too (Azure Policy "Deploy diagnostic settings for Key Vault to Log Analytics" does it at scale).

## False positives

- **New application or new deployment** reading its full configuration for the first time (no baseline yet).
- **Secret migration or rotation scripts** run by the platform team.
- **Backup tools** that enumerate secrets.

## Triage

1. Identify the caller. A UPN means a person; a GUID is an app ID or object ID, look it up in Entra ID enterprise applications.
2. Check `CallerIPs` and `ClientInfo`. A person using Azure PowerShell or az CLI from an unfamiliar IP is more suspicious than an app from an Azure VNet address.
3. Check which secrets (`SecretNames`): database connection strings, storage keys and service principal secrets are what attackers want.
4. Check how the identity got access: a recent role assignment (Key Vault Secrets User/Officer) or access-policy change right before the reads is a strong signal (second pivot).

## KQL pivots

The caller's Key Vault activity over 7 days:

```kql
let caller = "yusuf@contoso.co.uk";
AzureDiagnostics
| where TimeGenerated > ago(7d)
| where ResourceProvider == "MICROSOFT.KEYVAULT"
| where identity_claim_http_schemas_xmlsoap_org_ws_2005_05_identity_claims_upn_s =~ caller
| summarize Operations = count(), Vaults = make_set(Resource, 10) by OperationName, CallerIPAddress, bin(TimeGenerated, 1d)
```

Recent permission changes on Key Vaults:

```kql
AzureActivity
| where TimeGenerated > ago(7d)
| where OperationNameValue in~ ("MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE", "MICROSOFT.KEYVAULT/VAULTS/ACCESSPOLICIES/WRITE")
| where ActivityStatusValue in~ ("Success", "Succeeded")
| where _ResourceId has "microsoft.keyvault"
| project TimeGenerated, Caller, CallerIpAddress, OperationNameValue, _ResourceId
```

The caller's sign-ins, if it is a user:

```kql
let caller = "yusuf@contoso.co.uk";
SigninLogs
| where TimeGenerated > ago(1d)
| where UserPrincipalName =~ caller
| project TimeGenerated, IPAddress, Location, AppDisplayName, ResultType
```

## Containment

- Remove the identity's data-plane role on the vault (or disable the service principal).
- **Rotate every secret in `SecretNames`.** Removing access does not un-read a secret; rotation is the containment.
- If the vault has public network access, restrict it to private endpoints or selected networks.

## Close criteria

- **True positive:** unauthorised reads. Close only after all read secrets are rotated and access is removed.
- **Benign positive:** new app deployment or rotation job; confirm with the owner. It will self-baseline after one run.
- **False positive:** not expected for this logic.
