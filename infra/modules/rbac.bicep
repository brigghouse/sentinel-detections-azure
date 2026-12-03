// Least-privilege access to the SOC resource group, assigned to Entra ID
// groups (never to individuals) so joiners and leavers are handled in one place.
//
// Why Responder for analysts and not Contributor:
//   Microsoft Sentinel Responder can read all Sentinel data, and change
//   incidents (assign, comment, change status/severity, close) and run
//   playbooks on entities. It cannot create, edit or delete analytics rules,
//   data connectors, watchlists or workbooks, and it cannot delete incidents.
//   A tier 1/2 analyst needs exactly the first set. If an analyst account is
//   phished, the attacker cannot quietly disable the detection that would
//   catch them, which is the main reason to keep Contributor away from it.
//
//   Microsoft Sentinel Contributor (detection engineers) adds create/edit/delete
//   on all Sentinel resources plus workbooks. Changes from that role should
//   come through this repository's pull requests, so in a mature setup the
//   group is PIM-eligible rather than permanently assigned.
//
//   Microsoft Sentinel Playbook Operator lets analysts list and run playbooks
//   manually; Responder alone does not include Logic Apps permissions.
//
// Role definition IDs are the Azure built-in role GUIDs (same in every tenant).

param socAnalystsGroupObjectId string
param detectionEngineersGroupObjectId string

var roles = {
  sentinelResponder: '3e150937-b8fe-4cfb-8069-0eaf05ecd056'
  sentinelContributor: 'ab8e14d6-4a74-4a29-9ba8-549422addade'
  sentinelPlaybookOperator: '51d6186e-6489-4900-b93f-92e23144cca5'
}

var assignments = [
  {
    principalId: socAnalystsGroupObjectId
    role: roles.sentinelResponder
    description: 'SOC analysts: triage and respond to incidents, no rule or connector changes.'
  }
  {
    principalId: socAnalystsGroupObjectId
    role: roles.sentinelPlaybookOperator
    description: 'SOC analysts: run playbooks manually from incidents and entities.'
  }
  {
    principalId: detectionEngineersGroupObjectId
    role: roles.sentinelContributor
    description: 'Detection engineers: manage analytics rules, watchlists and workbooks.'
  }
]

resource roleAssignments 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for a in assignments: {
  name: guid(resourceGroup().id, a.principalId, a.role)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', a.role)
    principalId: a.principalId
    principalType: 'Group'
    description: a.description
  }
}]
