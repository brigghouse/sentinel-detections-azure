# Runbook: Possible Kerberoasting - RC4 service tickets for many SPNs

| | |
| --- | --- |
| Rule | [`detections/endpoint/kerberoasting-rc4.yaml`](../../detections/endpoint/kerberoasting-rc4.yaml) |
| Rule id | `cd84a6b2-fecb-403e-aae7-491a2ee8696b` |
| Severity | Medium |
| ATT&CK | T1558.003 Steal or Forge Kerberos Tickets: Kerberoasting |
| Data | `SecurityEvent` event 4769 from domain controllers (AMA + DCR in `infra/`) |

## What it detects

One account received successful RC4 (0x17/0x18) service tickets for three or more user-account services within an hour. Needs "Audit Kerberos Service Ticket Operations" enabled on domain controllers.

## False positives

- **Legacy applications** that only support RC4, accessed by a user who touches several of them. The services list will be the same each day; check the history (first pivot).
- **Vulnerability scanners** that enumerate SPNs with authenticated scans.

Not covered: kerberoasting that requests AES tickets (slower to crack, used by careful attackers), roasting spread over hours, and AS-REP roasting (event 4768 with pre-auth disabled).

## Triage

1. Is the requester an admin or scanner account that does this routinely? Compare with its history.
2. What host did the requests come from (`ClientIP`)? A workstation with no reason to touch those services is suspicious.
3. Which service accounts were targeted? Those with old passwords and high privileges matter most: check whether any are in privileged groups.
4. Check for logons by the targeted service accounts from new hosts afterwards (cracked passwords in use).

## KQL pivots

The requester's RC4 ticket history:

```kql
let account = "jdoe";
SecurityEvent
| where TimeGenerated > ago(14d)
| where EventID == 4769 and TicketEncryptionType in ("0x17", "0x18")
| where TargetUserName startswith account
| summarize Services = make_set(ServiceName, 50), Requests = count() by bin(TimeGenerated, 1d)
```

What else happened on the client host:

```kql
let clientIp = "10.10.5.23";
DeviceNetworkEvents
| where TimeGenerated > ago(1d)
| where LocalIP == clientIp and RemotePort == 88
| summarize Connections = count() by DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine
```

## Containment

- Reset the passwords of the targeted service accounts to long random values (25+ characters), or move them to group Managed Service Accounts.
- Set `msDS-SupportedEncryptionTypes` to AES only on service accounts and disable RC4 where possible.
- Investigate the client host for the tool that made the requests.

## Close criteria

- **True positive:** unexplained multi-SPN RC4 requests. Close after service account passwords are rotated and the client host is investigated.
- **Benign positive:** documented scanner or legacy app pattern; consider a tuning exclusion by requester and host, not by service.
- **False positive:** not expected for this logic.
