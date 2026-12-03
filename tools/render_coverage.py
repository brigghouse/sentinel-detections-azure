#!/usr/bin/env python3
"""Render the README coverage table from detections/ and tests/samples/.

The table sits between <!-- coverage:start --> and <!-- coverage:end --> in
README.md. Run without arguments to rewrite it, or with --check (used by the
hygiene tests) to fail if the README is out of date.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
README = REPO / "README.md"
ATTACK = json.loads((REPO / "schemas" / "attack_techniques.json").read_text(encoding="utf-8"))["techniques"]
START, END = "<!-- coverage:start -->", "<!-- coverage:end -->"


def render() -> str:
    lines = [
        "| Rule | Severity | Data source | ATT&CK | Tested on emulator |",
        "| --- | --- | --- | --- | --- |",
    ]
    for path in sorted((REPO / "detections").rglob("*.yaml"), key=lambda p: (p.parent.name != "entra-id", p.parent.name, p.stem)):
        rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        sources = sorted({dt for c in rule["requiredDataConnectors"] for dt in c["dataTypes"]})
        if "_GetWatchlist(" in rule["query"]:
            sources.append("watchlist")
        techniques = ", ".join(f"{t} {ATTACK[t]['name']}" for t in rule["relevantTechniques"])
        samples = REPO / "tests" / "samples" / path.stem
        tp = len(list(samples.glob("tp*.json")))
        fp = len(list(samples.glob("fp*.json")))
        rel = path.relative_to(REPO).as_posix()
        lines.append(
            f"| [{rule['name']}]({rel}) ([runbook](docs/runbooks/{path.stem}.md)) | {rule['severity']} | "
            f"{', '.join(sources)} | {techniques} | {tp} TP, {fp} FP |"
        )
    return "\n".join(lines)


def main() -> int:
    text = README.read_text(encoding="utf-8")
    pattern = re.compile(re.escape(START) + r".*?" + re.escape(END), re.S)
    if not pattern.search(text):
        print("README.md has no coverage markers")
        return 1
    updated = pattern.sub(f"{START}\n{render()}\n{END}", text)
    if "--check" in sys.argv:
        if updated != text:
            print("README coverage table is out of date. Run: python tools/render_coverage.py")
            return 1
        print("README coverage table is up to date.")
        return 0
    README.write_text(updated, encoding="utf-8")
    print("README coverage table updated.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
