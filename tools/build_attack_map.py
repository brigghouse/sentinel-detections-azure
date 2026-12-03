#!/usr/bin/env python3
"""Build schemas/attack_techniques.json from MITRE's enterprise-attack STIX bundle.

The output maps every non-revoked, non-deprecated ATT&CK Enterprise technique
and sub-technique ID to its name and the Sentinel tactic names it belongs to.
The schema tests use it to reject unknown technique IDs and technique/tactic
mismatches.

Usage:
    curl -sSLo enterprise-attack.json \
      "https://raw.githubusercontent.com/mitre/cti/ATT%26CK-v18.1/enterprise-attack/enterprise-attack.json"
    python tools/build_attack_map.py enterprise-attack.json 18.1 > schemas/attack_techniques.json

The repo pins ATT&CK v18.1 (tag ATT&CK-v18.1 in mitre/cti) because Microsoft
Sentinel is aligned to v18; see docs/adr/0003-pin-attack-v18.md.
"""
import json
import sys

# ATT&CK kill-chain phase name -> Microsoft Sentinel tactic name
PHASE_TO_SENTINEL = {
    "reconnaissance": "Reconnaissance",
    "resource-development": "ResourceDevelopment",
    "initial-access": "InitialAccess",
    "execution": "Execution",
    "persistence": "Persistence",
    "privilege-escalation": "PrivilegeEscalation",
    "defense-evasion": "DefenseEvasion",
    "credential-access": "CredentialAccess",
    "discovery": "Discovery",
    "lateral-movement": "LateralMovement",
    "collection": "Collection",
    "command-and-control": "CommandAndControl",
    "exfiltration": "Exfiltration",
    "impact": "Impact",
}


def main(path: str, label: str | None = None) -> None:
    with open(path, encoding="utf-8") as fh:
        bundle = json.load(fh)

    version = None
    techniques = {}
    for obj in bundle["objects"]:
        if obj.get("type") == "x-mitre-collection":
            version = obj.get("x_mitre_version")
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        ext = next(
            (r for r in obj.get("external_references", []) if r.get("source_name") == "mitre-attack"),
            None,
        )
        if not ext:
            continue
        tactics = sorted(
            {
                PHASE_TO_SENTINEL[p["phase_name"]]
                for p in obj.get("kill_chain_phases", [])
                if p.get("kill_chain_name") == "mitre-attack" and p["phase_name"] in PHASE_TO_SENTINEL
            }
        )
        techniques[ext["external_id"]] = {"name": obj["name"], "tactics": tactics}

    out = {
        "source": "https://github.com/mitre/cti enterprise-attack.json",
        "attackVersion": label or version,
        "techniques": dict(sorted(techniques.items())),
    }
    json.dump(out, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)
