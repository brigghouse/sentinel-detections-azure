# Runbook: Successful Entra ID sign-in using legacy authentication

| | |
| --- | --- |
| Rule | [`detections/entra-id/legacy-auth-sign-in.yaml`](../../detections/entra-id/legacy-auth-sign-in.yaml) |
| Rule id | `ef9a5b81-a855-4708-ae73-164485913e3a` |
| Severity | Low |
| ATT&CK | T1078.004 Valid Accounts: Cloud Accounts |
| Data | `SigninLogs`, watchlist `LegacyAuthExceptions` (SearchKey = UPN) |

## What it detects

Successful sign-ins in the last day over a legacy client (`ClientAppUsed` such as IMAP4, POP3, Authenticated SMTP, Exchange ActiveSync, Other clients). One alert per user, protocol and IP. Legacy protocols cannot do MFA, so a success shows the password alone was enough.

## False positives

- **Devices that only speak SMTP AUTH** (printers, scanners, line-of-business apps). Move them to a connector or OAuth; until then, put the account on `LegacyAuthExceptions` with an owner and an expiry date in the watchlist item.
- **Old mobile mail clients** on Exchange ActiveSync basic auth.

## Triage

1. Is the IP the user's normal location, or overseas hosting? Legacy-auth success from hosting providers is typical of credential stuffing.
2. Is there a Conditional Access policy that should block legacy auth for this user? If so, find out why it did not apply (excluded group, report-only mode).
3. Check mailbox activity from the IP (first pivot).

## KQL pivots

The user's legacy-auth use over two weeks:

```kql
let upn = "wendy@contoso.co.uk";
SigninLogs
| where TimeGenerated > ago(14d)
| where UserPrincipalName =~ upn
| summarize SignIns = count(), Successes = countif(ResultType == "0") by ClientAppUsed, IPAddress, Location, ConditionalAccessStatus
```

Mailbox activity from the legacy-auth IP:

```kql
let upn = "wendy@contoso.co.uk";
let ip = "45.155.205.10";
OfficeActivity
| where TimeGenerated > ago(2d)
| where UserId =~ upn and ClientIP startswith ip
| summarize Operations = count() by Operation
```

## Containment

- If the IP is unknown: reset the password and revoke sessions.
- Block legacy authentication tenant-wide with Conditional Access; Microsoft has already disabled basic auth for most Exchange Online protocols, so remaining successes are usually SMTP AUTH or exceptions.

## Close criteria

- **True positive:** unknown IP used legacy auth successfully; close after reset and a mailbox review.
- **Benign positive:** known device or app; add to `LegacyAuthExceptions` with an owner and a migration date.
- **False positive:** not expected for this logic.
