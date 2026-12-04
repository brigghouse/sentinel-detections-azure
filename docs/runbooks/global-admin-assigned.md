# Runbook: Global Administrator role assigned to a user, group or service principal

| | |
| --- | --- |
| Rule | [`detections/entra-id/global-admin-assigned.yaml`](../../detections/entra-id/global-admin-assigned.yaml) |
| Rule id | `f4ca0e8c-43ff-41e6-9769-05f2d832489a` |
| Severity | High |
| ATT&CK | T1098.003 Additional Cloud Roles |
| Data | `AuditLogs` (Category RoleManagement) |

## What it detects

A new direct or PIM (eligible or permanent) Global Administrator assignment. PIM activations of existing eligible assignments are excluded. The assignee is `TargetName` (user UPN, group or service principal name), the actor is `Initiator`.

## False positives

- **Planned admin onboarding** with a change ticket.
- **Break-glass account maintenance.**

A Global Admin assignment should be rare enough that every one is checked against a change record. If they are not rare, that is itself a finding for the identity team.

## Triage

1. Find the change ticket. No ticket means treat as malicious until shown otherwise.
2. Check the initiator: was it a person who normally does this (first pivot), from a usual IP? An initiator that is an app or service principal is unusual and serious.
3. If the target is a service principal, check its credentials: an attacker adds a secret to an app and then makes it GA.
4. Check what the new admin did afterwards (second pivot).

## KQL pivots

Role management actions by the initiator in the last 30 days:

```kql
let initiator = "it.admin@contoso.co.uk";
AuditLogs
| where TimeGenerated > ago(30d)
| where Category == "RoleManagement"
| where tostring(InitiatedBy.user.userPrincipalName) =~ initiator
| project TimeGenerated, OperationName, Result, Target = tostring(TargetResources[0].userPrincipalName),
    IP = tostring(InitiatedBy.user.ipAddress)
```

What the new Global Admin did:

```kql
let newAdmin = "backdoor@contoso.co.uk";
AuditLogs
| where TimeGenerated > ago(1d)
| where tostring(InitiatedBy.user.userPrincipalName) =~ newAdmin
| project TimeGenerated, OperationName, Category, Result, Target = tostring(TargetResources[0].displayName)
| order by TimeGenerated asc
```

The initiator's sign-ins around the change:

```kql
let initiator = "it.admin@contoso.co.uk";
SigninLogs
| where TimeGenerated > ago(1d)
| where UserPrincipalName =~ initiator
| project TimeGenerated, IPAddress, Location, AppDisplayName, ResultType, AuthenticationRequirement
```

## Containment

- Remove the assignment immediately if no change ticket exists; this is reversible and cheap.
- Revoke sessions for the target and the initiator, and reset the initiator's credentials if their account is suspected.
- If the target is a service principal, remove any credentials added recently.

## Close criteria

- **True positive:** unauthorised assignment. Close after removal, initiator investigation, and review of all actions by the new admin.
- **Benign positive:** matches an approved change; record the ticket number.
- **False positive:** not expected for this logic.

## Worked exercise

For a fixture-based case narrative with evidence for/against, disposition and handover, see [Global Administrator assignment case study](../case-studies/global-admin-assignment.md). It uses synthetic emulator rows and is not a real incident.
