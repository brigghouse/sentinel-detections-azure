"""Schema and consistency tests for every analytics rule.

JSON Schema covers field presence, types and enums. The tests below cover what a
schema cannot: cross-file consistency (unique IDs, runbooks and samples exist),
ATT&CK correctness against the pinned v18.1 technique list, entity identifiers
valid for their entity type, connector data types that match the tables the
query reads, and look-back windows that fit inside queryPeriod.

Run: pytest tests/schema -q
"""
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator

REPO = Path(__file__).resolve().parents[2]
RULE_FILES = sorted((REPO / "detections").rglob("*.yaml"))
RULE_SCHEMA = json.loads((REPO / "schemas" / "analytics-rule.schema.json").read_text(encoding="utf-8"))
ATTACK = json.loads((REPO / "schemas" / "attack_techniques.json").read_text(encoding="utf-8"))
TABLES = json.loads((REPO / "schemas" / "tables.json").read_text(encoding="utf-8"))["tables"]

# Valid identifiers per entity type (Microsoft Sentinel entity reference).
ENTITY_IDENTIFIERS = {
    "Account": {"Name", "FullName", "NTDomain", "DnsDomain", "UPNSuffix", "Sid", "AadTenantId",
                "AadUserId", "PUID", "IsDomainJoined", "DisplayName", "ObjectGuid"},
    "Host": {"DnsDomain", "NTDomain", "HostName", "FullName", "NetBiosName", "AzureID", "OMSAgentID",
             "OSFamily", "OSVersion", "IsDomainJoined"},
    "IP": {"Address"},
    "AzureResource": {"ResourceId"},
    "CloudApplication": {"AppId", "Name", "InstanceName"},
    "Process": {"ProcessId", "CommandLine", "ElevationToken", "CreationTimeUtc"},
    "File": {"Directory", "Name"},
    "FileHash": {"Algorithm", "Value"},
    "URL": {"Url"},
    "DNS": {"DomainName"},
}

REQUIRED_RUNBOOK_SECTIONS = [
    "## What it detects",
    "## False positives",
    "## Triage",
    "## KQL pivots",
    "## Containment",
    "## Close criteria",
]

UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def to_seconds(value: str) -> int:
    return int(value[:-1]) * UNIT_SECONDS[value[-1]]


def load(path: Path) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


RULES = {p: load(p) for p in RULE_FILES}
IDS = pytest.mark.parametrize("path", RULE_FILES, ids=[p.stem for p in RULE_FILES])


def test_there_are_at_least_15_rules():
    assert len(RULE_FILES) >= 15


@IDS
def test_matches_json_schema(path):
    errors = sorted(Draft202012Validator(RULE_SCHEMA).iter_errors(RULES[path]), key=lambda e: e.path)
    assert not errors, "\n".join(f"{list(e.path)}: {e.message}" for e in errors)


def test_ids_and_names_are_unique():
    ids = Counter(r["id"] for r in RULES.values())
    names = Counter(r["name"] for r in RULES.values())
    assert not [i for i, n in ids.items() if n > 1], f"duplicate ids: {ids}"
    assert not [i for i, n in names.items() if n > 1], f"duplicate names: {names}"


@IDS
def test_file_name_is_kebab_case(path):
    assert re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", path.stem)


@IDS
def test_techniques_exist_in_pinned_attack_version(path):
    unknown = [t for t in RULES[path]["relevantTechniques"] if t not in ATTACK["techniques"]]
    assert not unknown, f"not in ATT&CK {ATTACK['attackVersion']} (revoked, deprecated or mistyped): {unknown}"


@IDS
def test_every_technique_belongs_to_a_declared_tactic(path):
    rule = RULES[path]
    for tech in rule["relevantTechniques"]:
        tactics = set(ATTACK["techniques"][tech]["tactics"])
        assert tactics & set(rule["tactics"]), (
            f"{tech} ({ATTACK['techniques'][tech]['name']}) is under {sorted(tactics)}, "
            f"none of which is in the rule's tactics {rule['tactics']}"
        )


@IDS
def test_every_declared_tactic_is_backed_by_a_technique(path):
    rule = RULES[path]
    covered = set()
    for tech in rule["relevantTechniques"]:
        covered |= set(ATTACK["techniques"][tech]["tactics"])
    orphans = set(rule["tactics"]) - covered
    assert not orphans, f"tactics with no matching technique: {orphans}"


@IDS
def test_entity_identifiers_are_valid_for_type(path):
    for ent in RULES[path]["entityMappings"]:
        allowed = ENTITY_IDENTIFIERS[ent["entityType"]]
        for fm in ent["fieldMappings"]:
            assert fm["identifier"] in allowed, f"{ent['entityType']} has no identifier {fm['identifier']}"


@IDS
def test_query_windows(path):
    rule = RULES[path]
    freq, period = to_seconds(rule["queryFrequency"]), to_seconds(rule["queryPeriod"])
    assert 5 * 60 <= freq <= 14 * 86400, "queryFrequency must be between 5m and 14d"
    assert 5 * 60 <= period <= 14 * 86400, "queryPeriod must be between 5m and 14d"
    assert period >= freq, "queryPeriod shorter than queryFrequency leaves gaps between runs"


@IDS
def test_query_lookback_fits_in_query_period(path):
    """Sentinel only gives the query `queryPeriod` of data. An ago(14d) inside a
    rule with queryPeriod 1h silently sees one hour, so the baseline is empty."""
    rule = RULES[path]
    query = rule["query"]
    lets = dict(re.findall(r"let\s+(\w+)\s*=\s*(\d+[smhd])\s*;", query))
    period = to_seconds(rule["queryPeriod"])
    found = re.findall(r"ago\(\s*(\w+)\s*\)", query)
    assert found, "query has no ago() time filter"
    for arg in found:
        literal = lets.get(arg, arg)
        assert re.fullmatch(r"\d+[smhd]", literal), f"cannot resolve ago({arg})"
        assert to_seconds(literal) <= period, f"ago({arg}={literal}) is longer than queryPeriod {rule['queryPeriod']}"


@IDS
def test_data_connector_types_match_tables_used(path):
    rule = RULES[path]
    declared = {dt for c in rule["requiredDataConnectors"] for dt in c["dataTypes"]}
    used = {t for t in TABLES if t != "Watchlist" and re.search(rf"\b{t}\b", rule["query"])}
    assert declared == used, f"dataTypes {sorted(declared)} but query reads {sorted(used)}"


@IDS
def test_alert_name_format_has_at_most_three_placeholders(path):
    fmt = (RULES[path].get("alertDetailsOverride") or {}).get("alertDisplayNameFormat", "")
    assert len(re.findall(r"\{\{\w+\}\}", fmt)) <= 3


@IDS
def test_runbook_exists_with_required_sections(path):
    runbook = REPO / "docs" / "runbooks" / f"{path.stem}.md"
    assert runbook.is_file(), f"missing {runbook.relative_to(REPO)}"
    text = runbook.read_text(encoding="utf-8")
    missing = [s for s in REQUIRED_RUNBOOK_SECTIONS if s not in text]
    assert not missing, f"runbook missing sections: {missing}"
    assert RULES[path]["id"] in text, "runbook must quote the rule id"


@IDS
def test_true_and_false_positive_samples_exist(path):
    case_dir = REPO / "tests" / "samples" / path.stem
    assert list(case_dir.glob("tp*.json")), "no true-positive sample"
    assert list(case_dir.glob("fp*.json")), "no false-positive sample"
    for sample in case_dir.glob("*.json"):
        case = json.loads(sample.read_text(encoding="utf-8"))
        assert case.get("description"), f"{sample.name} needs a description of what it proves"
        for table, rows in case["tables"].items():
            assert table in TABLES, f"{sample.name}: unknown table {table}"
            for row in rows:
                unknown = set(row) - set(TABLES[table]) - {"_repeat", "_comment"}
                assert not unknown, f"{sample.name}: {table} has no columns {unknown}"


def test_every_sample_folder_has_a_rule():
    stems = {p.stem for p in RULE_FILES}
    orphans = [d.name for d in (REPO / "tests" / "samples").iterdir() if d.is_dir() and d.name not in stems]
    assert not orphans, f"sample folders with no rule: {orphans}"
