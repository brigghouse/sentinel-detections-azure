# Runbook: Impossible travel between two successful Entra ID sign-ins

| | |
| --- | --- |
| Rule | [`detections/entra-id/impossible-travel.yaml`](../../detections/entra-id/impossible-travel.yaml) |
| Rule id | `e07118f7-a8eb-4297-8536-502b99d813e5` |
| Severity | Medium |
| ATT&CK | T1078.004 Valid Accounts: Cloud Accounts |
| Data | `SigninLogs` (uses `LocationDetails.geoCoordinates`) |

## What it detects

Two consecutive successful sign-ins for one user, at least 500 km apart, with an implied speed above 900 km/h. Only pairs whose second sign-in is in the last hour alert. `DistanceKm`, `SpeedKmh`, `PrevCountry` and `Country` are in the alert's custom details.

## False positives

- **VPN switching.** A user drops off the corporate VPN (London egress) and connects from home abroad, or the reverse. Check whether one of the two IPs belongs to your VPN or proxy.
- **Geolocation errors** on mobile networks and satellite links.
- **Cloud services signing in on the user's behalf** from a data-centre region.

Not covered: attackers in the same region as the user, and travel spread over more than 24 hours.

## Triage

1. Check whether either IP is corporate (VPN, proxy, Citrix). If one is, this is usually benign.
2. Compare devices and user agents for the two sign-ins (first pivot). Same device fingerprint on both sides suggests VPN; different OS or browser suggests a second party.
3. Look at what each session accessed: an attacker session often goes straight to Exchange Online or SharePoint.
4. Ask the user, out of band.

## KQL pivots

Both sides of the hop with device details:

```kql
let upn = "carol@contoso.co.uk";
SigninLogs
| where TimeGenerated > ago(1d)
| where UserPrincipalName =~ upn and ResultType == "0"
| project TimeGenerated, IPAddress, Country = tostring(LocationDetails.countryOrRegion), City = tostring(LocationDetails.city),
    OS = tostring(DeviceDetail.operatingSystem), Browser = tostring(DeviceDetail.browser), AppDisplayName, AuthenticationRequirement
| order by TimeGenerated asc
```

Mailbox and file activity from the new IP:

```kql
let upn = "carol@contoso.co.uk";
let ip = "1.120.0.10";
OfficeActivity
| where TimeGenerated > ago(1d)
| where UserId =~ upn and ClientIP startswith ip
| summarize Actions = count() by Operation, OfficeWorkload
| order by Actions desc
```

## Containment

- Revoke the user's sessions and reset the password if the second location is not explained.
- Block the unexplained IP with a Conditional Access named location.

## Close criteria

- **True positive:** one side of the hop is not the user. Close after containment and persistence checks.
- **Benign positive:** VPN or proxy switch, or confirmed travel with a corporate device.
- **False positive:** geolocation error. Record the IP range if it repeats.
