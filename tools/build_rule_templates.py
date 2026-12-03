#!/usr/bin/env python3
"""Convert detections/**/*.yaml into infra/generated/analytics-rules.json.

infra/modules/analytics-rules.bicep loads that file with loadJsonContent() and
creates one Microsoft.SecurityInsights/alertRules resource per entry, so the
YAML files stay the only place a rule is edited.

Conversions:
  * "1h" / "14d" / "10m"           -> ISO 8601 durations (PT1H / P14D / PT10M)
  * triggerOperator gt/lt/eq/ne      -> GreaterThan/LessThan/Equal/NotEqual
  * relevantTechniques T1110.003     -> techniques: ["T1110"]. The stable
    alertRules API versions only accept parent technique IDs; the
    sub-technique stays in the YAML and in the rule description.

Usage:
    python tools/build_rule_templates.py           # write the file
    python tools/build_rule_templates.py --check   # fail if it is out of date (CI)
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
OUT = REPO / "infra" / "generated" / "analytics-rules.json"
OPERATORS = {"gt": "GreaterThan", "lt": "LessThan", "eq": "Equal", "ne": "NotEqual"}


def iso_duration(value: str) -> str:
    amount, unit = int(value[:-1]), value[-1]
    return {"m": f"PT{amount}M", "h": f"PT{amount}H", "d": f"P{amount}D"}[unit]


def convert(rule: dict, source: str) -> dict:
    techniques = sorted({t.split(".")[0] for t in rule["relevantTechniques"]})
    sub = [t for t in rule["relevantTechniques"] if "." in t]
    description = rule["description"].strip()
    if sub:
        description += f"\n\nATT&CK sub-techniques: {', '.join(sub)}."
    description += f"\n\nSource: {source} (version {rule['version']})."
    props = {
        "displayName": rule["name"],
        "description": description,
        "severity": rule["severity"],
        "enabled": True,
        "query": rule["query"],
        "queryFrequency": iso_duration(rule["queryFrequency"]),
        "queryPeriod": iso_duration(rule["queryPeriod"]),
        "triggerOperator": OPERATORS[rule["triggerOperator"]],
        "triggerThreshold": rule["triggerThreshold"],
        "suppressionEnabled": False,
        "suppressionDuration": "PT5H",
        "tactics": rule["tactics"],
        "techniques": techniques,
        "entityMappings": rule["entityMappings"],
        "templateVersion": rule["version"],
        "incidentConfiguration": {
            "createIncident": True,
            "groupingConfiguration": {
                "enabled": True,
                "reopenClosedIncident": False,
                "lookbackDuration": "PT5H",
                "matchingMethod": "AllEntities",
                "groupByEntities": [],
                "groupByAlertDetails": [],
                "groupByCustomDetails": [],
            },
        },
    }
    for key in ("customDetails", "alertDetailsOverride", "eventGroupingSettings"):
        if rule.get(key):
            props[key] = rule[key]
    return {"name": rule["id"], "properties": props}


def build() -> str:
    rules = []
    for path in sorted((REPO / "detections").rglob("*.yaml")):
        rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        rules.append(convert(rule, path.relative_to(REPO).as_posix()))
    return json.dumps(rules, indent=2, ensure_ascii=False) + "\n"


def main() -> int:
    content = build()
    if "--check" in sys.argv:
        current = OUT.read_text(encoding="utf-8") if OUT.exists() else ""
        if current != content:
            print(f"{OUT.relative_to(REPO)} is out of date. Run: python tools/build_rule_templates.py")
            return 1
        print(f"{OUT.relative_to(REPO)} is up to date ({content.count(chr(10) + '  {')} rules).")
        return 0
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(content, encoding="utf-8")
    print(f"wrote {OUT.relative_to(REPO)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
