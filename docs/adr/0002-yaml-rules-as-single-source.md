# ADR 0002: Rules live in community-format YAML; deployment JSON is generated

- Status: accepted
- Date: 2026-12-03

## Context

Sentinel analytics rules can be authored in the portal, as ARM/Bicep resources, or as YAML in the format used by Microsoft's Azure-Sentinel GitHub repository. Portal authoring has no review or history. Hand-written Bicep puts KQL inside Bicep strings, which is hard to read and cannot be fed to the KQL validator or the emulator directly.

## Decision

- Each rule is one YAML file under `detections/` in the Azure-Sentinel community format (`id`, `name`, `severity`, `requiredDataConnectors`, `queryFrequency`, `queryPeriod`, `triggerOperator`, `triggerThreshold`, `tactics`, `relevantTechniques`, `query`, `entityMappings`, plus `customDetails`, `alertDetailsOverride`, `eventGroupingSettings`).
- `tools/build_rule_templates.py` converts all rules into `infra/generated/analytics-rules.json`; `infra/modules/analytics-rules.bicep` loads it with `loadJsonContent()` and creates one `Microsoft.SecurityInsights/alertRules` resource per rule, named by the rule's GUID so redeployments update in place.
- The generated file is committed so that `bicep build` and PSRule see real resources, and CI fails if it does not match the YAML.

Conversions made by the generator:

| YAML | Deployed |
| --- | --- |
| `1h`, `14d`, `10m` | `PT1H`, `P14D`, `PT10M` |
| `gt` / `lt` / `eq` / `ne` | `GreaterThan` / `LessThan` / `Equal` / `NotEqual` |
| `relevantTechniques: [T1110.003]` | `techniques: [T1110]`, sub-technique appended to the description |

The last row exists because the stable `alertRules` API versions known to Bicep (checked up to `2025-09-01`) have no `subTechniques` property; only preview versions do. Using a preview API for every rule to carry sub-technique IDs was judged worse than losing them from the portal's MITRE view.

## Consequences

- One place to edit a rule; reviewers see KQL diffs, not escaped JSON.
- Rules can be shared upstream or compared with Microsoft's templates because the format is the same.
- Sentinel's built-in "Repositories" feature could deploy the YAML directly, but it needs a connection from a live workspace to GitHub. The Bicep route works from any pipeline and is validated in CI without Azure credentials.
