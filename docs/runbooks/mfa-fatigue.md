# Runbook: MFA fatigue - repeated MFA denials followed by a successful MFA sign-in

| | |
| --- | --- |
| Rule | [`detections/entra-id/mfa-fatigue.yaml`](../../detections/entra-id/mfa-fatigue.yaml) |
| Rule id | `dba1ce50-751a-4afc-8b19-a38a8f5ff041` |
| Severity | High |
| ATT&CK | T1621 Multi-Factor Authentication Request Generation |
| Data | `SigninLogs` |

## What it detects

Three or more MFA failures with result 500121 for a user in an hour, followed by a successful sign-in that satisfied MFA. The attacker already has the password; the user gave in and approved a prompt.

## False positives

- **User fumbling the Authenticator app** (wrong number, timeouts on a slow phone) then approving their own sign-in. The denial IPs and success IP will be the user's usual IP.
- **Phone change.** A user setting up a new phone can produce several failures.

Not covered: fatigue attempts that the user never approved (no success), which are still worth a lower-severity alert or user notification; and attacks where the attacker phishes the session token instead.

## Triage

1. Compare `DenialIPs` and `SuccessIP` with the user's usual IPs (first pivot). Prompts triggered from an unfamiliar or foreign IP are the key indicator.
2. Check `DenialDetails`: "user declined" repeatedly then approval is classic fatigue. "user did not respond" may be a phone issue.
3. Contact the user immediately and ask whether they approved a prompt they did not start.
4. Check what happened after the success: new MFA method registration is the usual next step for the attacker.

## KQL pivots

All sign-in attempts for the user in the window, in order:

```kql
let upn = "heidi@contoso.co.uk";
SigninLogs
| where TimeGenerated > ago(2h)
| where UserPrincipalName =~ upn
| project TimeGenerated, ResultType, Detail = tostring(Status.additionalDetails), IPAddress, Location, AppDisplayName,
    AuthenticationRequirement, UserAgent
| order by TimeGenerated asc
```

MFA method changes after the alert:

```kql
let upn = "heidi@contoso.co.uk";
AuditLogs
| where TimeGenerated > ago(1d)
| where Category == "UserManagement"
| where OperationName has "security info"
| where tostring(TargetResources[0].userPrincipalName) =~ upn or tostring(InitiatedBy.user.userPrincipalName) =~ upn
| project TimeGenerated, OperationName, Result, InitiatedBy = tostring(InitiatedBy.user.userPrincipalName)
```

## Containment

- Revoke sessions and reset the password: the password is known to the attacker.
- Remove MFA methods registered after the first denial.
- Move the user to number matching / phishing-resistant MFA if not already enforced (number matching is default for Authenticator push but not for every method).

## Close criteria

- **True positive:** user approved a prompt they did not start. Close after password reset, session revoke, MFA method review.
- **Benign positive:** the user confirms all prompts were their own and the IPs match their device.
- **False positive:** n/a for this logic; if denials are system-generated, document the cause.
