# Case study: MFA fatigue sequence under review

> **Evidence class: synthetic emulator fixtures.** The identity, sign-ins, IP address and relative times below are test data. This is not an Entra tenant alert, real user activity, or a response action.

## Detection under review

| Field | Value |
|---|---|
| Rule | [MFA fatigue detection](../../detections/entra-id/mfa-fatigue.yaml) |
| Rule ID | `dba1ce50-751a-4afc-8b19-a38a8f5ff041` |
| Scheduled rule severity | High |
| ATT&CK | T1621 — Multi-Factor Authentication Request Generation |
| Source | `SigninLogs` |
| Investigation steps | [Rule runbook](../runbooks/mfa-fatigue.md) |
| Fixture | [`tp.json`](../../tests/samples/mfa-fatigue/tp.json) and [`fp.json`](../../tests/samples/mfa-fatigue/fp.json) |

The fixture harness expands repeated relative timestamps at runtime. In the positive fixture, five denials occur at T-35 through T-31 minutes and the successful MFA sign-in occurs at T-25 minutes. These are exercise offsets, not UTC event times. The fixture contains no runtime Sentinel alert ID or immutable provider event IDs.

## Exercise ticket

| Field | Exercise value |
|---|---|
| Queue / case | `Q-SYN-MFA-01` / `CASE-SYN-MFA-01` |
| Alert identifier | None; rule output is exercised from an offline fixture |
| Priority | High for this exercise; apply the organisation's own impact/SLA policy in a real SOC |
| Status | Investigating |
| Disposition | Undetermined |
| Owner | Assigned analyst (exercise placeholder) |
| Next action | Validate the source records and contact the user through a trusted channel; review sign-ins and MFA-method changes after the successful event |

## Evidence in the positive fixture

- Five `SigninLogs` rows for `heidi@contoso.co.uk` have result `500121` before an MFA-required successful sign-in.
- Each denial and the success use fixture IP `185.220.101.4`.
- The denial detail says the user declined the authentication; the success is recorded as satisfying MFA.
- The rule's sequence is present in the normalized sample. The harness checks the query against the sample; that proves behavior on this fixture only.

## What remains unknown

- Whether Heidi initiated the sign-in, recognised the application, or declined prompts she did not request.
- Whether the address is usual for this user, device, VPN, or shared egress. The fixture supplies no user baseline, device identifier, or independent IP attribution.
- Whether the success created a session controlled by an attacker.
- Whether an MFA method or credential changed afterward; the positive fixture contains no `AuditLogs` rows.
- Whether any event came from a tenant export. All rows are synthetic fixtures.

Same-address denials and success are useful correlation context, but the detection does not require them to share an IP. Neither that match nor a High rule severity establishes malicious intent. Keep the case Undetermined until corroborating evidence is reviewed.

## Near misses in the paired fixture

The false-positive fixture groups several controls. It includes five denials with no subsequent MFA success (Ivan), a success before later denials (Judy), only two denials before success (Ken), denials outside the one-hour window (Lou), a failed sign-in after denials (Max), and a single-factor success (Ned). These examples show specific boundaries of the query; they do not estimate a real-world false-positive rate. The no-success pattern may still warrant a separate monitoring or user-notification path, even though this rule does not alert on it.

## Analyst pivots and handover

1. Retrieve the original `SigninLogs` records and verify result codes, order, authentication requirement and available event IDs.
2. Compare `DenialIPs` with `SuccessIP` and the user's known device, location, VPN and sign-in baseline. Do not treat a shared IP match as proof of a single actor.
3. Ask the user through a trusted channel whether they initiated and approved the sign-in; do not use contact details supplied by the alert as the only validation route.
4. Review post-sign-in activity and relevant `AuditLogs` for MFA-method or credential changes. Record missing telemetry explicitly.
5. Keep `CASE-SYN-MFA-01` High / Investigating / Undetermined until evidence resolves the authorization question. Escalate under the tenant's policy. No containment was performed in this fixture exercise.

### Handover note (exercise)

> The synthetic sequence contains five MFA denials followed by an MFA success for one account. The same fixture IP appears in both sets, but no device baseline, user confirmation, method-change audit, source export, or provider event IDs are included. Next analyst: validate source rows, contact the user via a trusted route, and inspect post-sign-in changes. Keep the disposition Undetermined; no containment occurred. Receiving analyst acknowledges ownership before handoff.

## Evidence boundary

The paired sample and emulator harness can establish rule behavior on supplied fixtures when CI runs. This case narrative is a tabletop interpretation of those fixtures, not evidence of deployment, real user activity, operational response, or an SLA measurement.
