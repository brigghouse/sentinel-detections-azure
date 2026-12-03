# Runbook: Entra ID password spray from a single IP address

| | |
| --- | --- |
| Rule | [`detections/entra-id/password-spray.yaml`](../../detections/entra-id/password-spray.yaml) |
| Rule id | `830e26ea-99c9-445f-81e5-d99099845532` |
| Severity | Medium, raised to High when a sprayed user then signs in from the same IP |
| ATT&CK | T1110.003 Password Spraying |
| Data | `SigninLogs` (Entra ID diagnostic setting) |

## What it detects

One IP failed to sign in as 10 or more distinct users in an hour (result codes 50126, 50053, 50055), averaging 5 or fewer failures per user. If any of those users signed in successfully from that IP in the same hour, `SprayedUserSucceeded` is true and the alert is High.

## False positives

- **Corporate egress or VPN concentrator.** After a forced password change, many users mistype from the same NAT IP. Check whether the IP is your own (step 2). If it keeps happening, add the egress IPs to a watchlist and exclude them, rather than raising the threshold for everyone.
- **Misconfigured service or app.** A script with a stale credential list fails for many accounts. The user agent is usually a fixed script or library string and the targets are service accounts.
- **Penetration test.** Confirm with the test's scope document and the tester's source IPs.

Not covered (false negatives): sprays spread over many IPs (residential proxies), sprays slower than 10 users per hour, and sprays against non-interactive sign-ins in `AADNonInteractiveUserSignInLogs`.

## Triage

1. Read `SprayedUserSucceeded`. If true, treat as a likely account compromise and start containment for those users in parallel with triage.
2. Decide whether the IP is yours: check it against your egress ranges and VPN pools, and run the first pivot to see whether the same IP has a long history of normal successful sign-ins.
3. Look at `UserAgents` and `Apps`. Script user agents (python-requests, Go-http-client, empty) against Exchange Online or legacy protocols point to tooling.
4. Check whether the targeted users share something (same department, a leaked list, all from the GAL).
5. For every user in `SuccessfulUsers`, run the second pivot: what did they do after signing in, and were any MFA methods or inbox rules added?

## KQL pivots

History of the IP over 14 days, to tell a known corporate IP from a new one:

```kql
let ip = "203.0.113.50";
SigninLogs
| where TimeGenerated > ago(14d)
| where IPAddress == ip
| summarize Attempts = count(), Successes = countif(ResultType == "0"), Users = dcount(UserPrincipalName),
    FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) by bin(TimeGenerated, 1d)
| order by TimeGenerated asc
```

What a sprayed user did after the successful sign-in:

```kql
let upn = "user7@contoso.co.uk";
let since = ago(1d);
union
    (AuditLogs
     | where TimeGenerated > since
     | where tostring(InitiatedBy.user.userPrincipalName) =~ upn
     | project TimeGenerated, Source = "AuditLogs", Action = OperationName, Detail = tostring(TargetResources[0].displayName)),
    (OfficeActivity
     | where TimeGenerated > since
     | where UserId =~ upn
     | where Operation in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules", "Set-Mailbox", "MailItemsAccessed")
     | project TimeGenerated, Source = "OfficeActivity", Action = Operation, Detail = Parameters)
| order by TimeGenerated asc
```

Non-interactive sign-ins from the same IP, which this rule does not cover:

```kql
let ip = "203.0.113.50";
AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(1d)
| where IPAddress == ip
| summarize Attempts = count(), Users = dcount(UserPrincipalName), Results = make_set(ResultType) by AppDisplayName
```

## Containment

- Block the IP in a Conditional Access named location (block policy) or at the perimeter, if it is not yours.
- For any user who signed in successfully: revoke sessions (`Revoke-MgUserSignInSession`), reset the password, and review and remove any MFA methods registered in the last 24 hours.
- If several accounts lack MFA, raise it with the identity team: spray success almost always means an account without MFA or with legacy auth allowed.

## Close criteria

- **True positive:** spray from external infrastructure. Close after the IP is blocked and any successful accounts are reset, sessions revoked and checked for persistence (MFA methods, inbox rules, app consents).
- **Benign positive:** authorised penetration test, documented with ticket reference.
- **False positive:** corporate egress IP after a password change event. Record the IP, and raise a tuning change to exclude it through a watchlist.
