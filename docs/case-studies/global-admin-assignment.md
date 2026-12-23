# Case study: Global Administrator assignment

> **Evidence class: synthetic emulator fixture.** The Contoso identities, IP and audit rows below are test data. This is not a tenant incident, an Azure deployment, or a real analyst response.

## Detection under review

| Field | Value |
|---|---|
| Rule | [Global Administrator role assigned](../../detections/entra-id/global-admin-assigned.yaml) |
| Rule ID | `f4ca0e8c-43ff-41e6-9769-05f2d832489a` |
| Scheduled rule severity | High |
| ATT&CK | T1098.003 — Additional Cloud Roles |
| Source | `AuditLogs`, `RoleManagement` |
| Investigation steps | [Rule runbook](../runbooks/global-admin-assigned.md) |
| Fixture | [`tp.json`](../../tests/samples/global-admin-assigned/tp.json) |

## Alert card

The positive fixture supplies a successful `Add member to role` event at relative time `T-30m`:

- **Initiator:** `it.admin@contoso.co.uk`
- **Target:** `backdoor@contoso.co.uk` (`User`)
- **Role evidence:** template ID `62e90394-69f5-4237-9190-012177145e10` and display name `Global Administrator`
- **Initiator IP:** `203.0.113.88` (documentation-only address)
- **Correlation ID:** `c-ga-1`
- **Fixture assertion:** the rule query is expected to return one row with the target and initiator above.

The name `backdoor` is just a deliberately obvious fixture label. It is not proof of malicious intent. A High rule severity sets urgency for review; it is not an incident verdict.

## Initial ticket assessment

| Ticket field | Exercise value |
|---|---|
| Queue / case | `Q-SYN-GA-01` / `CASE-SYN-GA-01` |
| Priority | High for this exercise; use the tenant's own impact/SLA model in real work |
| Status | Investigating |
| Disposition | Undetermined pending change-record and actor validation |
| Owner | Assigned analyst (exercise placeholder) |
| Next action | Find the approved change record, validate the initiator, then scope actions by the new administrator |

### Evidence for

- A successful role-management operation is present.
- The modified role template ID matches Global Administrator; the display name independently matches in the fixture.
- The target is a user and the initiating identity is recorded.

### Evidence against / alternative explanations

- The fixture provides no change request, emergency-maintenance record, or identity-owner confirmation. It therefore does not establish whether the assignment was authorized.
- No post-assignment activity or session data is included in the fixture.
- The documentation IP does not establish the initiator's usual location or device.

These are gaps in context, not proof that the event is benign.

## Investigation path

1. Open the source `AuditLogs` record using its `CorrelationId`; verify the role operation, result, target type, template ID and actor.
2. Find the approved change record and contact the responsible identity owner through a trusted channel.
3. Use the runbook pivots to check whether the initiator normally performs this change and to review sign-ins around it.
4. Scope actions by the new Global Administrator after assignment. If the target is a service principal in another case, inspect recent credential additions as well.
5. Record evidence for, evidence against and missing telemetry separately. Keep the case `Undetermined` until the authorization question is answered.

No containment was performed: the fixture has no live tenant, and this repository does not deploy the rule or take response actions. In an authorized tenant, follow the organisation's approval and incident-response process; do not remove access solely because a test rule fired.

## Near-miss coverage in the paired fixture

The paired [`fp.json`](../../tests/samples/global-admin-assigned/fp.json) contains these cases for the rule's negative side:

- PIM activation of an existing eligible assignment;
- assignment of Helpdesk Administrator rather than Global Administrator;
- failed role assignment;
- successful assignment outside the one-hour query window;
- removal of a user from Global Administrator.

These examples explain what the query is designed to exclude. They do not measure real-world false-positive rates.

## Handover note (exercise)

> `CASE-SYN-GA-01` remains High / Investigating / Undetermined. The fixture confirms a successful Global Administrator assignment but contains no approval record or follow-on sign-in data. Next analyst: verify the change with the identity owner, then review the target's actions after `CorrelationId c-ga-1`. No containment was performed. The next analyst must acknowledge ownership before the case can move to the next shift.

## Evidence boundary

The repository's TP/FP samples and emulator harness establish rule behavior against supplied fixtures when CI runs; they do not establish Azure deployment, a real identity incident, an SLA measurement, or hands-on incident response. See the [project evaluation method](../../README.md#how-the-testing-works) and [Sentinel deployment boundary](../../README.md).
