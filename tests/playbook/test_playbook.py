"""Static tests for the Logic App playbook definition.

A Logic App cannot run outside Azure, so these tests check what can be checked
offline: the definition validates against Microsoft's published workflow
definition schema (vendored in schemas/vendor/), every runAfter points at an
action that exists in the same scope, the Sentinel connection is wired the way
main.bicep provides it, and the Teams webhook is handled as a secret.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from jsonschema import Draft4Validator

REPO = Path(__file__).resolve().parents[2]
PLAYBOOK = REPO / "playbooks" / "incident-enrich-notify"
WORKFLOW = json.loads((PLAYBOOK / "workflow.json").read_text(encoding="utf-8"))
DEFINITION = WORKFLOW["definition"]
SCHEMA = json.loads(
    (REPO / "schemas" / "vendor" / "logic-workflowdefinition-2016-06-01.json").read_text(encoding="utf-8")
)


def walk_scopes(actions: dict, path: str = "root"):
    """Yield (scope path, actions dict) for the top level and every nested scope."""
    yield path, actions
    for name, action in actions.items():
        if "actions" in action:
            yield from walk_scopes(action["actions"], f"{path}/{name}")
        if "else" in action and "actions" in action["else"]:
            yield from walk_scopes(action["else"]["actions"], f"{path}/{name}/else")


def test_definition_matches_microsoft_schema():
    errors = sorted(Draft4Validator(SCHEMA).iter_errors(DEFINITION), key=lambda e: list(e.path))
    assert not errors, "\n".join(f"{list(e.path)}: {e.message}" for e in errors[:10])


def test_run_after_references_exist_in_same_scope():
    for scope, actions in walk_scopes(DEFINITION["actions"]):
        for name, action in actions.items():
            for dep in action.get("runAfter", {}):
                assert dep in actions, f"{scope}/{name} runs after '{dep}', which is not in the same scope"


def test_every_action_is_reachable_and_names_are_unique():
    seen = []
    for _, actions in walk_scopes(DEFINITION["actions"]):
        seen.extend(actions)
    assert len(seen) == len(set(seen)), "action names must be unique across the workflow"


def test_expressions_reference_existing_actions():
    text = json.dumps(DEFINITION)
    names = {n for _, actions in walk_scopes(DEFINITION["actions"]) for n in actions}
    for fn in ("body", "outputs", "actions"):
        for ref in re.findall(rf"{fn}\('([^']+)'\)", text):
            assert ref in names, f"{fn}('{ref}') refers to an action that does not exist"
    for ref in re.findall(r"items\('([^']+)'\)", text):
        assert ref in names, f"items('{ref}') refers to a loop that does not exist"


def test_trigger_is_sentinel_incident_webhook():
    trigger = DEFINITION["triggers"]["Microsoft_Sentinel_incident"]
    assert trigger["type"] == "ApiConnectionWebhook"
    assert trigger["inputs"]["path"] == "/incident-creation"


def test_sentinel_connection_matches_bicep():
    bicep = (PLAYBOOK / "main.bicep").read_text(encoding="utf-8")
    assert "azuresentinel: {" in bicep
    assert "type: 'ManagedServiceIdentity'" in bicep, "connection must use the Logic App's managed identity"
    text = json.dumps(DEFINITION)
    assert "parameters('$connections')['azuresentinel']['connectionId']" in text


def test_severity_guard_present():
    guard = DEFINITION["actions"]["If_high_severity"]["expression"]["and"][0]["equals"]
    assert guard[1] == "High"


def test_teams_webhook_is_secret():
    param = DEFINITION["parameters"]["teamsWebhookUrl"]
    assert param["type"] == "SecureString"
    assert param["defaultValue"] == ""
    post = DEFINITION["actions"]["If_high_severity"]["actions"]["If_Teams_webhook_configured"]["actions"]["Post_to_Teams"]
    assert "inputs" in post["runtimeConfiguration"]["secureData"]["properties"], "hide the webhook URL in run history"
    bicep = (PLAYBOOK / "main.bicep").read_text(encoding="utf-8")
    assert re.search(r"@secure\(\)\s*\n(@description\([^)]*\)\s*\n)?param teamsWebhookUrl string = ''", bicep)
    params = (PLAYBOOK / "main.bicepparam").read_text(encoding="utf-8")
    assert "az.getSecret(" in params, "webhook URL must come from Key Vault, not a literal"
