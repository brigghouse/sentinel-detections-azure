#!/usr/bin/env python3
"""Filter-level mutation testing for the analytics rules.

For each rule, remove one `| where ...` clause at a time (including its
continuation lines), run the rule's TP and FP cases on the Kusto emulator, and
record whether any case changed from pass to fail. A clause whose removal no
test notices is "uncovered": either the samples do not exercise it, or it is
redundant. This answers the question "would the tests catch it if someone
deleted this filter?", which passing TP/FP cases alone do not.

Mutants that no longer parse or execute are skipped, not counted as caught.

Usage:
    python tests/behaviour/filter_coverage.py [--rule <stem>] [--fail-under 100]
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import yaml
from azure.kusto.data.exceptions import KustoServiceError

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_behaviour_tests import DETECTIONS, REPO, SAMPLES, Harness, check_case  # noqa: E402

EXCEPTIONS = Path(__file__).resolve().parent / "filter-coverage-exceptions.yaml"


def where_clauses(query: str) -> list[tuple[int, int]]:
    """Return (start, end) line ranges of each `| where` clause."""
    lines = query.split("\n")
    clauses = []
    for i, line in enumerate(lines):
        stripped = line.lstrip()
        if not stripped.startswith("| where "):
            continue
        indent = len(line) - len(stripped)
        end = i + 1
        while end < len(lines):
            nxt = lines[end]
            nxt_stripped = nxt.lstrip()
            if not nxt_stripped or nxt_stripped.startswith("|") or nxt_stripped.startswith(")"):
                break
            if len(nxt) - len(nxt_stripped) <= indent:
                break
            end += 1
        clauses.append((i, end))
    return clauses


def run_cases(h: Harness, rule: dict, query: str, cases: list[tuple[str, str, dict]]) -> bool | None:
    """True if every case passes, False if any fails, None if the query errors."""
    mutated = dict(rule, query=query)
    for _, kind, case in cases:
        h.clear()
        h.load_case(case)
        try:
            rows = h.query(query)
        except KustoServiceError:
            return None
        if check_case(mutated, case, rows, kind):
            return False
    return True


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default=os.environ.get("KUSTO_URL", "http://localhost:8080"))
    ap.add_argument("--rule")
    ap.add_argument("--fail-under", type=float, default=0.0, help="minimum percentage of clauses covered")
    ap.add_argument("--strict", action="store_true",
                    help="fail on any uncovered clause not listed in filter-coverage-exceptions.yaml")
    args = ap.parse_args()

    h = Harness(args.url)
    h.wait_ready()
    h.create_schema()

    report = []
    total = caught = 0
    for path in sorted(DETECTIONS.rglob("*.yaml")):
        if args.rule and args.rule not in path.stem:
            continue
        rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        cases = [
            (p.name, "tp" if p.name.startswith("tp") else "fp", json.loads(p.read_text(encoding="utf-8")))
            for p in sorted((SAMPLES / path.stem).glob("*.json"))
        ]
        if run_cases(h, rule, rule["query"], cases) is not True:
            print(f"SKIP {path.stem}: unmutated rule does not pass its own cases")
            continue
        lines = rule["query"].split("\n")
        for start, end in where_clauses(rule["query"]):
            clause = " ".join(l.strip() for l in lines[start:end])
            before = list(lines[:start])
            if lines[end - 1].rstrip().endswith(";") and before:
                # The clause closed a let statement; keep the terminator.
                before[-1] = before[-1].rstrip() + ";"
            mutant = "\n".join(before + lines[end:])
            outcome = run_cases(h, rule, mutant, cases)
            if outcome is None:
                status = "invalid"
            else:
                total += 1
                status = "caught" if outcome is False else "UNCOVERED"
                caught += outcome is False
            report.append({"rule": path.stem, "clause": clause, "status": status})
            print(f"{status:9} {path.stem}: {clause[:110]}")

    exceptions = yaml.safe_load(EXCEPTIONS.read_text(encoding="utf-8")) or []
    def excepted(r):
        return any(e["rule"] == r["rule"] and e["clause"] in r["clause"] for e in exceptions)
    unexplained = [r for r in report if r["status"] == "UNCOVERED" and not excepted(r)]
    pct = 100.0 * caught / total if total else 100.0
    summary = [
        "## Filter coverage (mutation testing)",
        "",
        f"{caught}/{total} `where` clauses are caught by at least one TP/FP case when removed ({pct:.0f}%).",
        "",
        "| Rule | Uncovered clause |",
        "| --- | --- |",
    ]
    summary[-2:-2] = []
    summary[4] = "| Rule | Uncovered clause | Accepted exception |"
    summary[5] = "| --- | --- | --- |"
    summary += [
        f"| {r['rule']} | `{r['clause'][:120]}` | {'yes' if excepted(r) else '**no**'} |"
        for r in report if r["status"] == "UNCOVERED"
    ]
    text = "\n".join(summary)
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(text + "\n")
    (REPO / "tests" / "behaviour" / "filter-coverage-results.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    if args.strict and unexplained:
        print(f"{len(unexplained)} uncovered clause(s) have no accepted exception.")
        return 1
    return 0 if pct >= args.fail_under else 1


if __name__ == "__main__":
    sys.exit(main())
