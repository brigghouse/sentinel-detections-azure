# ADR 0001: Test detections on a real Kusto engine, not a reimplementation

- Status: accepted
- Date: 2026-12-03

## Context

A detection rule can be wrong in three different ways:

1. It does not parse, or names a table or column that does not exist.
2. It parses but does not do what the author intended: a filter is inverted, a join drops rows, `prev()` pairs rows across users, a time window is too short.
3. It does what the author intended, but the intent is wrong for real data (noise, missed variants).

Most detection-as-code repositories stop at (1), often with a regex or YAML schema check. Some test (2) by reimplementing the rule logic in Python and testing that, which tests the Python, not the KQL that runs in Sentinel.

## Decision

Use two layers, both against the unchanged rule text:

- **Kusto.Language** (Microsoft's own parser and binder, `tools/kql-validate`) with table schemas from `schemas/tables.json`. This catches (1) without a database, and also checks that every entity mapping, custom detail and alert-name placeholder refers to a column the query outputs.
- **The Azure Data Explorer emulator** ("Kustainer", `mcr.microsoft.com/azuredataexplorer/kustainer-linux`) as a GitHub Actions service container. `tests/behaviour` creates the same tables, ingests true-positive and near-miss false-positive rows, runs each rule's query, and applies the rule's own trigger operator and threshold. This catches (2).

Sample timestamps are written relative to now (`"-25m"`) and resolved at ingestion, so the rule's `ago()` windows are evaluated by the engine exactly as they will be in Sentinel, with no query rewriting.

`tests/behaviour/filter_coverage.py` then removes each `where` clause in turn and requires a test to fail. Its first run showed that only 52 of 97 clauses were caught by a test when removed. Adding near-miss samples and deleting redundant clauses brought it to 89 of 95, with the remaining 6 justified in `filter-coverage-exceptions.yaml`.

## Consequences

- (3) is not addressed by any of this. Only real telemetry and tuning address it; see README "Limits".
- The emulator is Azure Data Explorer, not Log Analytics. Differences that matter here:
  - Sentinel built-ins such as `_GetWatchlist()` do not exist. `schemas/tables.json` defines a stand-in function over a `Watchlist` table that keeps the latest non-deleted version of each item. It returns only `SearchKey` and `WatchlistItem`; the real function also expands item columns.
  - Log Analytics adds hidden columns (`_ResourceId`, `TenantId`, `Type`) and some operators (`externaldata` restrictions, cross-workspace `workspace()`). The rules avoid anything not available in both engines.
  - `ingestion_time()` works, but every sample row is ingested at test time, so ingestion delay cannot be simulated.
- Table schemas in `schemas/tables.json` are hand-maintained column subsets. If Microsoft renames a column, these tests stay green while the rule breaks in Sentinel. The mitigation is to regenerate the file from a real workspace (`<Table> | getschema`) when one is available.
- The emulator image is about 5 GB and takes a minute or two to start in CI. The image is pinned by digest, so an upstream change cannot silently change test results.
