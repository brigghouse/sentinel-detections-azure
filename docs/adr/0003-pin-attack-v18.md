# ADR 0003: Pin MITRE ATT&CK to v18.1, the version Sentinel is aligned to

- Status: accepted
- Date: 2026-12-03

## Context

The schema tests check every `relevantTechniques` entry against a list of real ATT&CK technique IDs, and check that each technique belongs to one of the rule's declared tactics. That list has to come from a specific ATT&CK release.

While building this repository, the latest release in `mitre/cti` was v20. From v19 onwards:

- the Defense Evasion tactic is replaced by **Stealth** and **Defense Impairment**;
- several techniques used here are revoked and reissued under new IDs, for example T1070.001 Clear Windows Event Logs became T1685.005, and T1562.008 Disable or Modify Cloud Logs became T1685.002.

Microsoft's documentation states that Microsoft Sentinel is currently aligned to ATT&CK **v18**, and Sentinel's tactic values still include `DefenseEvasion` and no Stealth or Defense Impairment.

## Decision

Generate `schemas/attack_techniques.json` from tag `ATT&CK-v18.1` of `mitre/cti` with `tools/build_attack_map.py`, and record the version in the file. Rules use v18.1 technique IDs and Sentinel tactic names.

## Consequences

- Rules map cleanly into Sentinel's MITRE coverage page and tactic filters today.
- When Sentinel moves to a newer ATT&CK release, regenerate the map from that tag. The schema tests will then list every rule that uses a revoked technique ID or a tactic that no longer exists, which is the remapping work list.
