# Runbook: OAuth consent granted to an application for high-risk permissions

| | |
| --- | --- |
| Rule | [`detections/entra-id/risky-oauth-consent.yaml`](../../detections/entra-id/risky-oauth-consent.yaml) |
| Rule id | `13c2c9d2-a15f-404e-bc96-4eb1dfde0745` |
| Severity | Medium for user consent, High for admin consent |
| ATT&CK | T1528 Steal Application Access Token, T1098.003 Additional Cloud Roles |
| Data | `AuditLogs` (operation "Consent to application") |

## What it detects

A successful consent where the granted scopes include one on the rule's risky list (mail read/send, all files, directory or app write, role management). `RiskyScopesGranted` lists the matches. Illicit consent grants give an attacker a refresh token that survives password resets and MFA changes.

## False positives

- **Legitimate SaaS tools** that need mail or file access (CRM, e-signature, backup). These should normally be pre-approved through the admin consent workflow; a user consenting directly means user consent is enabled more widely than it should be.
- **Developers testing their own app registrations.**

## Triage

1. Look up the app: publisher, whether it is verified, when the service principal was created, and the reply URLs (Entra admin centre > Enterprise applications, using `ServicePrincipalId`). Unverified publisher + new app + mail scopes is the classic illicit consent pattern.
2. Check how many users consented to the same app (first pivot). Phishing campaigns produce several consents within hours.
3. Ask the consenting user how they reached the consent page. A link in an email is a phishing lure.
4. Check whether the app has used the grant (second pivot, service principal sign-ins).

## KQL pivots

All consents to the same app:

```kql
let app = "PDF Viewer Pro";
AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName == "Consent to application"
| where tostring(TargetResources[0].displayName) == app
| project TimeGenerated, User = tostring(InitiatedBy.user.userPrincipalName), IP = tostring(InitiatedBy.user.ipAddress), Result
```

Sign-ins by the app's service principal since the consent:

```kql
let spId = "sp-0001";
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(7d)
| where ServicePrincipalId == spId
| summarize SignIns = count(), IPs = make_set(IPAddress, 20) by ResourceDisplayName, ResultType
```

Mail access through the app, if mailbox auditing is on:

```kql
let upn = "quinn@contoso.co.uk";
OfficeActivity
| where TimeGenerated > ago(7d)
| where MailboxOwnerUPN =~ upn and Operation == "MailItemsAccessed"
| summarize Accesses = count() by ClientIP, bin(TimeGenerated, 1h)
```

## Containment

- Revoke the grant: remove the OAuth2PermissionGrant for the user (or all users) and, if malicious, disable the service principal (`Update-MgServicePrincipal -AccountEnabled:$false`).
- Revoke the user's refresh tokens.
- Restrict user consent to verified publishers and low-risk permissions, and enable the admin consent workflow.

## Close criteria

- **True positive:** malicious app. Close after the service principal is disabled, grants removed, affected mailboxes reviewed for data access.
- **Benign positive:** approved business app; record the approval and add it to the pre-approved list.
- **False positive:** scope list match is wrong (raise a tuning change to the `riskyScopes` list).
