# Runbook: Break-glass account sign-in attempt

| | |
| --- | --- |
| Rule | [`detections/entra-id/break-glass-account-used.yaml`](../../detections/entra-id/break-glass-account-used.yaml) |
| Rule id | `1fd4cc75-5b17-4638-bc08-3741c97b4193` |
| Severity | High |
| ATT&CK | T1078.004 Valid Accounts: Cloud Accounts |
| Data | `SigninLogs`, watchlist `BreakGlassAccounts` (SearchKey = UPN) |

## What it detects

Any sign-in attempt, successful or failed, by an account on the `BreakGlassAccounts` watchlist. Runs every 10 minutes on events ingested in the last 10 minutes.

## False positives

- **Planned break-glass test.** Microsoft recommends testing emergency accounts regularly; the test should have a ticket and a named person.
- **A real emergency** (Conditional Access lock-out, federation outage). Still needs a record.

There is no "false positive" for this rule if the watchlist is correct: any use needs an explanation.

## Triage

1. Call the account's custodians (the people who hold the sealed credentials). Is anyone using it right now?
2. If no one claims it, treat as an incident immediately: the account bypasses Conditional Access and MFA by design.
3. Check the IP and location against your offices.
4. Review every action taken by the account (second pivot).

## KQL pivots

All break-glass sign-ins in the last 14 days, to see whether tests happen as scheduled:

```kql
let breakGlass = toscalar(_GetWatchlist('BreakGlassAccounts') | summarize make_set(tolower(tostring(SearchKey))));
SigninLogs
| where TimeGenerated > ago(14d)
| where set_has_element(breakGlass, tolower(UserPrincipalName))
| project TimeGenerated, UserPrincipalName, IPAddress, Location, ResultType, AppDisplayName
```

Everything the account changed:

```kql
let upn = "bg-admin1@contoso.onmicrosoft.com";
AuditLogs
| where TimeGenerated > ago(1d)
| where tostring(InitiatedBy.user.userPrincipalName) =~ upn
| project TimeGenerated, OperationName, Category, Result, Target = tostring(TargetResources[0].displayName)
```

## Containment

- If unexplained: reset the break-glass password (new sealed credential), revoke sessions, and review and reverse any changes it made.
- Rotate the second break-glass account as well: if one was exposed, assume the storage of both may be.

## Close criteria

- **True positive:** unauthorised use. Close after credential rotation and review of all changes.
- **Benign positive:** documented test or emergency; attach the ticket and custodian name.

## Testing note

The behaviour tests cover the watchlist match, case-insensitive UPN matching and deleted watchlist items. They cannot test the `ingestion_time()` window, because every sample row is ingested at test time; that part is checked by reading the query.
