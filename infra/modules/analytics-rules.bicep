// One scheduled analytics rule per entry in generated/analytics-rules.json,
// which tools/build_rule_templates.py builds from detections/**/*.yaml. CI
// fails if the generated file is out of date with the YAML.

param workspaceName string

resource workspace 'Microsoft.OperationalInsights/workspaces@2025-07-01' existing = {
  name: workspaceName
}

var rules = loadJsonContent('../generated/analytics-rules.json')

resource alertRules 'Microsoft.SecurityInsights/alertRules@2025-09-01' = [for rule in rules: {
  scope: workspace
  name: rule.name
  kind: 'Scheduled'
  properties: rule.properties
}]

output ruleCount int = length(rules)
