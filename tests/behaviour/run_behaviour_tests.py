#!/usr/bin/env python3
"""Run every analytics rule against true-positive and false-positive samples on a
real Kusto engine (the Azure Data Explorer emulator, "Kustainer").

For each rule in detections/**/*.yaml the harness:
  1. creates the tables and functions declared in schemas/tables.json,
  2. for each case file in tests/samples/<rule-file-stem>/ (tp*.json, fp*.json):
       a. clears every table,
       b. ingests the case's rows with `.set-or-append`, turning relative
          timestamps such as "-25m" into absolute UTC times at ingestion,
       c. runs the rule's query text unchanged,
       d. applies the rule's triggerOperator/triggerThreshold to the row count,
       e. for TP cases, checks that every entity-mapping column is populated in
          every result row and that any `expect` assertions hold.
  3. writes a Markdown summary (GitHub job summary if $GITHUB_STEP_SUMMARY is set)
     and a JSON result file, and exits non-zero on any failure.

Relative timestamps keep the rule text identical to what is deployed: the rule's
own `ago()` windows are evaluated against the emulator's now(), and the sample
rows are placed inside or outside those windows on purpose.

Usage:
    python tests/behaviour/run_behaviour_tests.py [--url http://localhost:8080] [--rule <stem>]
"""
from __future__ import annotations

import argparse
import copy
import datetime as dt
import json
import os
import re
import sys
import time
from pathlib import Path

import yaml
from azure.kusto.data import KustoClient, KustoConnectionStringBuilder
from azure.kusto.data.exceptions import KustoServiceError

REPO = Path(__file__).resolve().parents[2]
DETECTIONS = REPO / "detections"
SAMPLES = REPO / "tests" / "samples"
SCHEMA = REPO / "schemas" / "tables.json"
WORKBOOK_SAMPLE = REPO / "tests" / "behaviour" / "workbook-sample.json"
DATABASE = "NetDefaultDB"

CONVERTERS = {
    "datetime": "todatetime",
    "string": "tostring",
    "int": "toint",
    "long": "tolong",
    "real": "toreal",
    "bool": "tobool",
    "guid": "toguid",
    "timespan": "totimespan",
    "dynamic": None,
}

REL_TIME = re.compile(r"^-(?:\d+[dhms])+$")
REL_PART = re.compile(r"(\d+)([dhms])")
UNIT = {"d": "days", "h": "hours", "m": "minutes", "s": "seconds"}
# Keys in a sample row that steer the harness instead of being column values.
# Real columns may start with "_" too (_ResourceId, _DTItemId), so list them explicitly.
DIRECTIVES = {"_repeat", "_comment"}


def relative_to_absolute(value: str, now: dt.datetime) -> str:
    delta = dt.timedelta()
    for amount, unit in REL_PART.findall(value):
        delta += dt.timedelta(**{UNIT[unit]: int(amount)})
    return (now - delta).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def substitute(obj, i: int):
    """Replace {i} in every string of a repeated row template."""
    if isinstance(obj, str):
        return obj.replace("{i}", str(i))
    if isinstance(obj, list):
        return [substitute(x, i) for x in obj]
    if isinstance(obj, dict):
        return {k: substitute(v, i) for k, v in obj.items()}
    return obj


def expand_rows(rows: list[dict], columns: dict[str, str], now: dt.datetime) -> list[dict]:
    out = []
    for row in rows:
        repeat = row.get("_repeat", 1)
        template = {k: v for k, v in row.items() if k not in DIRECTIVES}
        for i in range(1, repeat + 1):
            r = substitute(copy.deepcopy(template), i) if repeat > 1 else copy.deepcopy(template)
            for col, val in r.items():
                if col not in columns:
                    raise ValueError(f"column '{col}' is not in schemas/tables.json")
                if columns[col] == "datetime" and isinstance(val, str) and REL_TIME.match(val):
                    r[col] = relative_to_absolute(val, now)
            out.append(r)
    return out


def ingest_command(table: str, columns: dict[str, str], rows: list[dict]) -> str:
    payload = json.dumps(rows, separators=(",", ":"), ensure_ascii=False)
    projections = []
    for col, ctype in columns.items():
        conv = CONVERTERS[ctype]
        ref = f"d['{col}']"
        projections.append(f"['{col}'] = {conv}({ref})" if conv else f"['{col}'] = {ref}")
    return f".set-or-append ['{table}'] <| print d = dynamic({payload}) | mv-expand d | project {', '.join(projections)}"


class Harness:
    def __init__(self, url: str):
        self.client = KustoClient(KustoConnectionStringBuilder.with_no_authentication(url))
        schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
        self.tables: dict[str, dict[str, str]] = schema["tables"]
        self.functions: dict[str, dict] = schema["functions"]

    def mgmt(self, command: str):
        return self.client.execute_mgmt(DATABASE, command)

    def wait_ready(self, timeout: int = 180) -> str:
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            try:
                res = self.mgmt(".show version")
                return res.primary_results[0][0]["ProductVersion"]
            except Exception as exc:  # emulator still starting
                last = exc
                time.sleep(3)
        raise RuntimeError(f"Kusto emulator not ready after {timeout}s: {last}")

    def create_schema(self) -> None:
        for table, columns in self.tables.items():
            cols = ", ".join(f"['{c}']:{t}" for c, t in columns.items())
            self.mgmt(f".drop table ['{table}'] ifexists")
            self.mgmt(f".create table ['{table}'] ({cols})")
        for name, fn in self.functions.items():
            self.mgmt(f".create-or-alter function {name}{fn['parameters']} {fn['body']}")

    def clear(self) -> None:
        for table in self.tables:
            self.mgmt(f".clear table ['{table}'] data")

    def load_case(self, case: dict) -> None:
        now = dt.datetime.now(dt.timezone.utc)
        for table, rows in case["tables"].items():
            if table not in self.tables:
                raise ValueError(f"table '{table}' is not in schemas/tables.json")
            expanded = expand_rows(rows, self.tables[table], now)
            if expanded:
                self.mgmt(ingest_command(table, self.tables[table], expanded))

    def query(self, kql: str) -> list[dict]:
        res = self.client.execute(DATABASE, kql)
        return [row.to_dict() for row in res.primary_results[0]]


def triggered(count: int, op: str, threshold: int) -> bool:
    return {
        "gt": count > threshold,
        "lt": count < threshold,
        "eq": count == threshold,
        "ne": count != threshold,
        "GreaterThan": count > threshold,
        "LessThan": count < threshold,
        "Equal": count == threshold,
        "NotEqual": count != threshold,
    }[op]


def entity_columns(rule: dict) -> list[str]:
    cols = []
    for ent in rule.get("entityMappings", []) or []:
        for fm in ent.get("fieldMappings", []):
            cols.append(fm["columnName"])
    return cols


def check_case(rule: dict, case: dict, rows: list[dict], kind: str) -> list[str]:
    errors = []
    fired = triggered(len(rows), rule["triggerOperator"], int(rule["triggerThreshold"]))
    if kind == "tp" and not fired:
        errors.append(f"expected an alert, query returned {len(rows)} row(s)")
    if kind == "fp" and fired:
        errors.append(f"expected no alert, query returned {len(rows)} row(s): {rows[:2]}")
    if kind == "tp" and fired:
        for col in entity_columns(rule):
            empty = [r for r in rows if r.get(col) in (None, "")]
            if col not in rows[0]:
                errors.append(f"entity column '{col}' missing from output")
            elif empty:
                errors.append(f"entity column '{col}' empty in {len(empty)} row(s)")
        expect = case.get("expect", {})
        if "rows" in expect and len(rows) != expect["rows"]:
            errors.append(f"expected {expect['rows']} row(s), got {len(rows)}")
        for col, val in expect.get("contains", {}).items():
            if not any(str(r.get(col)) == str(val) for r in rows):
                errors.append(f"no row has {col} == {val!r}; got {[r.get(col) for r in rows]}")
    return errors


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default=os.environ.get("KUSTO_URL", "http://localhost:8080"))
    ap.add_argument("--rule", help="only run rules whose file stem contains this text")
    ap.add_argument("--results", default=str(REPO / "tests" / "behaviour" / "results.json"))
    args = ap.parse_args()

    h = Harness(args.url)
    version = h.wait_ready()
    print(f"Kusto emulator ready, engine {version}")
    h.create_schema()

    results = []
    failures = 0
    for path in sorted(DETECTIONS.rglob("*.yaml")):
        if args.rule and args.rule not in path.stem:
            continue
        rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        case_dir = SAMPLES / path.stem
        entry = {"rule": rule["name"], "file": str(path.relative_to(REPO)), "tp": [], "fp": []}
        case_files = sorted(case_dir.glob("*.json")) if case_dir.is_dir() else []
        if not any(p.name.startswith("tp") for p in case_files) or not any(
            p.name.startswith("fp") for p in case_files
        ):
            entry["error"] = f"missing tp*.json or fp*.json in {case_dir.relative_to(REPO)}"
            failures += 1
            results.append(entry)
            print(f"FAIL {path.stem}: {entry['error']}")
            continue
        for case_path in case_files:
            kind = "tp" if case_path.name.startswith("tp") else "fp"
            case = json.loads(case_path.read_text(encoding="utf-8"))
            h.clear()
            try:
                h.load_case(case)
                rows = h.query(rule["query"])
                errors = check_case(rule, case, rows, kind)
            except (KustoServiceError, ValueError) as exc:
                rows, errors = [], [f"{type(exc).__name__}: {str(exc)[:600]}"]
            ok = not errors
            failures += 0 if ok else 1
            entry[kind].append({"case": case_path.name, "pass": ok, "rows": len(rows), "errors": errors})
            print(f"{'PASS' if ok else 'FAIL'} {path.stem}/{case_path.name} rows={len(rows)}")
            for e in errors:
                print(f"     - {e}")
        results.append(entry)

    workbook_results = [] if args.rule else run_workbook_smoke(h)
    failures += sum(not w["pass"] for w in workbook_results)

    Path(args.results).write_text(
        json.dumps({"engine": version, "results": results, "workbook": workbook_results}, indent=2, default=str),
        encoding="utf-8",
    )
    summary = render_summary(version, results, workbook_results)
    print(summary)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write(summary + "\n")
    return 1 if failures else 0


def workbook_queries(path: Path) -> list[tuple[str, str]]:
    found = []

    def walk(node):
        if isinstance(node, dict):
            if node.get("type") == 3 and isinstance(node.get("content"), dict) and "query" in node["content"]:
                found.append((node.get("name", "?"), node["content"]["query"]))
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    walk(json.loads(path.read_text(encoding="utf-8")))
    return found


def run_workbook_smoke(h: Harness) -> list[dict]:
    """Run every workbook query on a small incident/alert dataset. Each query
    must execute without error and return at least one row."""
    sample = json.loads(WORKBOOK_SAMPLE.read_text(encoding="utf-8"))
    out = []
    h.clear()
    h.load_case(sample)
    for wb in sorted((REPO / "workbooks").glob("*.json")):
        for name, query in workbook_queries(wb):
            try:
                rows = h.query(query)
                errors = [] if rows else ["query returned no rows on the sample incidents"]
            except KustoServiceError as exc:
                rows, errors = [], [f"KustoServiceError: {str(exc)[:600]}"]
            ok = not errors
            out.append({"workbook": wb.name, "item": name, "pass": ok, "rows": len(rows), "errors": errors})
            print(f"{'PASS' if ok else 'FAIL'} workbook {wb.name}/{name} rows={len(rows)}")
            for e in errors:
                print(f"     - {e}")
    return out


def render_summary(version: str, results: list[dict], workbook_results: list[dict] | None = None) -> str:
    def cell(cases):
        if not cases:
            return "missing"
        return " ".join(("pass" if c["pass"] else "**FAIL**") for c in cases)

    lines = [
        "## Behaviour tests on the Kusto emulator",
        "",
        f"Engine `{version}`. Each rule's query ran unchanged against its sample rows.",
        "",
        "| Rule | True positive | False positive |",
        "| --- | --- | --- |",
    ]
    for r in results:
        lines.append(f"| {r['rule']} | {cell(r['tp'])} | {cell(r['fp'])} |")
    total = sum(len(r["tp"]) + len(r["fp"]) for r in results)
    passed = sum(c["pass"] for r in results for c in r["tp"] + r["fp"])
    lines += ["", f"{passed}/{total} cases passed across {len(results)} rules."]
    if workbook_results:
        lines += ["", "| Workbook query | Result | Rows |", "| --- | --- | --- |"]
        for w in workbook_results:
            lines.append(f"| {w['workbook']} / {w['item']} | {'pass' if w['pass'] else '**FAIL**'} | {w['rows']} |")
    return "\n".join(lines)


if __name__ == "__main__":
    sys.exit(main())
