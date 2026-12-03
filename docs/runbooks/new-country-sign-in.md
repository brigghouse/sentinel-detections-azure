# Runbook: Successful Entra ID sign-in from a country new for the user

| | |
| --- | --- |
| Rule | [`detections/entra-id/new-country-sign-in.yaml`](../../detections/entra-id/new-country-sign-in.yaml) |
| Rule id | `8dd54df5-6c5d-4fa3-b876-f898be4846c4` |
| Severity | Medium |
| ATT&CK | T1078.004 Valid Accounts: Cloud Accounts |
| Data | `SigninLogs` |

## What it detects

A successful sign-in in the last hour from a country (`Location`) that is not in the user's successful sign-ins for the previous 14 days. Users with fewer than 5 baseline sign-ins are skipped.

## False positives

- **Travel.** The most common cause. HR or the user's manager can confirm; a travel calendar or booking system is better if you have one.
- **Mobile carrier or consumer VPN geolocation.** Mobile IPs and VPNs often geolocate to a neighbouring country.
- **Cloud-hosted desktops or proxies** (Citrix, Windows 365 in another region, Zscaler nodes abroad).

Not covered: attackers using a residential proxy in the user's own country, which is now common, and sign-ins with a stolen token replayed from the same country.

## Triage

1. Look at `AuthenticationRequirement`. `singleFactorAuthentication` from a new country is more worrying than an MFA-satisfied sign-in, though MFA can be phished by adversary-in-the-middle kits.
2. Check `UserAgent` and the device: compare with the user's normal device in the first pivot. A new OS or browser plus a new country is a stronger signal than either alone.
3. Check whether the same IP signed in as other users (second pivot). One IP serving several of your users from abroad is usually attacker infrastructure.
4. Contact the user through a channel that does not depend on the account (phone, Teams from a colleague) and ask whether they are travelling.
5. If not explained, look for post-compromise activity: inbox rules, MFA method changes, OAuth consents.

## KQL pivots

The user's normal countries, IPs and devices for 14 days:

```kql
let upn = "alice@contoso.co.uk";
SigninLogs
| where TimeGenerated > ago(14d)
| where UserPrincipalName =~ upn and ResultType == "0"
| extend OS = tostring(DeviceDetail.operatingSystem), Browser = tostring(DeviceDetail.browser)
| summarize SignIns = count(), LastSeen = max(TimeGenerated) by Location, IPAddress, OS, Browser
| order by LastSeen desc
```

Other users seen from the same IP:

```kql
let ip = "102.89.1.20";
SigninLogs
| where TimeGenerated > ago(7d)
| where IPAddress == ip
| summarize SignIns = count(), Successes = countif(ResultType == "0") by UserPrincipalName
```

Changes the user made after the sign-in:

```kql
let upn = "alice@contoso.co.uk";
AuditLogs
| where TimeGenerated > ago(1d)
| where tostring(InitiatedBy.user.userPrincipalName) =~ upn
| where OperationName has_any ("security info", "Consent to application", "Update user", "Add app role assignment")
| project TimeGenerated, OperationName, Result, Target = tostring(TargetResources[0].displayName)
```

## Containment

- If the user did not travel: revoke sessions, reset the password, remove any MFA methods added since the alert time, and block the IP in Conditional Access.
- If token theft is suspected (MFA satisfied but user denies it), revoking sessions matters more than the password reset.

## Close criteria

- **True positive:** user did not sign in from that country. Close after containment and a check for persistence.
- **Benign positive:** confirmed travel or a known remote desktop region. Note who confirmed it.
- **False positive:** geolocation error for a carrier or VPN IP. If it repeats, record the IP range for a tuning exclusion.
