# Mutation coverage: accepted exceptions

The filter mutation check removes each top-level `| where` clause from a detection query, then reruns that rule's TP and FP fixtures on the ADX emulator. A clause is **caught** when at least one fixture changes from passing to failing. The six entries in [`filter-coverage-exceptions.yaml`](../tests/behaviour/filter-coverage-exceptions.yaml) are still uncovered by that output-based check; the reasons below explain the current limitation and the evidence needed to revisit each one.

This is not equivalent to 100% behavioural coverage. In particular, result fixtures cannot prove that a time predicate reduces the amount of data scanned, and emulator timestamps do not reproduce every production ingestion condition.

| Rule | Clause | Why deleting it does not change current fixture results | What would improve the evidence |
| --- | --- | --- | --- |
| `resource-lock-removed` | `approvedCallers` | The query's allowlist is deliberately `dynamic([])`. No caller can be removed by the predicate until the deployment owner populates that list. | Make the list injectable in a dedicated test variant and add a fixture where an approved caller is suppressed while an unapproved caller still alerts. Keep the production default empty. |
| `break-glass-account-used` | `ingestion_time()` | The emulator stamps rows at test ingestion time, so the existing harness cannot create a late-arriving row with an old event timestamp and independently controlled ingestion timestamp. | Add a harness path that can set or emulate ingestion time. Include an old `TimeGenerated` event ingested inside the 10-minute window and verify that one ingested outside it does not alert. Until then, this late-arrival behavior is not proven by emulator fixtures. |
| `impossible-travel` | `ago(lookback)` | This is a scan-bound predicate before the adjacent-pair calculation. Given the rule's 900 km/h threshold, a previous point older than 24 hours cannot itself form a qualifying hop with a current event; removing the bound changes the scan, not the expected alert set. | Add a performance/query-plan check for the scan bound, or retain the explicit exception and re-evaluate if the distance/speed logic changes. Output-only mutation is not a suitable assertion for this predicate. |
| `mfa-fatigue` | second `ago(window)` in the success subquery | A success older than the window is necessarily earlier than any denial inside the same window, and `SuccessTime > FirstDenial` removes it. | Keep a fixture with a stale success and in-window denials as a regression case. If the event sequence logic changes, remove this exception and require mutation coverage again. |
| `new-country-sign-in` | `ago(detectionWindow)` in the baseline | The baseline includes older successful sign-ins. If the bound is removed, those older records can only add known countries; they cannot make a previously known country appear new. They can affect scan cost, but not the output condition for this detection. | Add a query-plan/performance assertion for the time bound, or revisit if baseline semantics change. A result-only mutant cannot demonstrate this optimization. |
| `nsg-inbound-any-ssh-rdp` | `OperationNameValue in~` | The guard is repeated in the `writes` subquery and a later request-body parser only extracts a rule list for the two supported NSG write shapes. Current fixtures do not demonstrate an operation that passes the body parser but should be rejected by the explicit guard. | Add representative Azure Activity fixtures for every supported operation and a negative operation with a parseable body; if no distinct negative case exists, consider removing the redundant predicate and its exception. |

## Review rules

1. Every exception must name the exact rule and a stable substring of the clause in `filter-coverage-exceptions.yaml`.
2. Keep the reason specific to query semantics or a named harness limitation; “not covered” alone is not an acceptance reason.
3. When adding a fixture or improving the harness, run mutation coverage and remove any exception that becomes caught.
4. When a rule's semantics change, re-check its exception even if the strict mutation command still passes.
5. The exception list is an explicit residual risk register for this metric, not a claim that the six clauses are unnecessary in production.

To inspect the current machine-generated result, run `python tests/behaviour/filter_coverage.py --strict` after starting the ADX emulator as described in the README.
