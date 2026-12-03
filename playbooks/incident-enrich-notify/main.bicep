// SOAR playbook: on a new High severity Sentinel incident, look up each IP
// entity in the GreyNoise Community API (free, no key), add the results to the
// incident as a comment, and post a card to a Teams channel.
//
// Deploy into the same resource group as the workspace:
//   az deployment group create -g rg-sentinel-soc \
//     -f playbooks/incident-enrich-notify/main.bicep \
//     -p playbooks/incident-enrich-notify/main.bicepparam
//
// The Teams webhook URL is a secret. It is never committed: the .bicepparam
// file reads it from Key Vault with az.getSecret() at deployment time, and the
// Logic App stores it as a SecureString parameter.

@description('Region for the Logic App and API connection.')
param location string = resourceGroup().location

param playbookName string = 'pb-incident-enrich-notify'

@description('Name of the Sentinel workspace in this resource group.')
param workspaceName string

@secure()
@description('Teams Workflows webhook URL. Leave empty to skip the Teams post.')
param teamsWebhookUrl string = ''

@description('Object ID of the "Azure Security Insights" service principal in your tenant (needed so Sentinel automation rules can run playbooks). Find it with: az ad sp show --id 98785600-1bb7-4fb9-b9fa-19afe2c8a360 --query id -o tsv')
param sentinelServicePrincipalObjectId string

@description('Create an automation rule that runs this playbook for every new High severity incident.')
param createAutomationRule bool = true

param tags object = {
  workload: 'sentinel-soc'
  managedBy: 'bicep'
}

var workflow = loadJsonContent('workflow.json')

resource workspace 'Microsoft.OperationalInsights/workspaces@2025-07-01' existing = {
  name: workspaceName
}

// API connection to Sentinel that authenticates with the Logic App's managed
// identity, so no user credential or client secret is stored in the connection.
// kind and parameterValueType are missing from the published type definition
// but are what the portal and Microsoft's own Sentinel templates send for a
// managed identity connection, so the two type warnings are suppressed.
resource sentinelConnection 'Microsoft.Web/connections@2016-06-01' = {
  name: 'azuresentinel-${playbookName}'
  location: location
  tags: tags
  #disable-next-line BCP187
  kind: 'V1'
  properties: {
    displayName: 'azuresentinel-${playbookName}'
    #disable-next-line BCP037
    parameterValueType: 'Alternative'
    api: {
      id: subscriptionResourceId('Microsoft.Web/locations/managedApis', location, 'azuresentinel')
    }
  }
}

resource playbook 'Microsoft.Logic/workflows@2019-05-01' = {
  name: playbookName
  location: location
  tags: union(tags, {
    'hidden-SentinelTemplateName': 'incident-enrich-notify'
  })
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    state: 'Enabled'
    definition: workflow.definition
    parameters: {
      '$connections': {
        value: {
          azuresentinel: {
            connectionId: sentinelConnection.id
            connectionName: sentinelConnection.name
            id: subscriptionResourceId('Microsoft.Web/locations/managedApis', location, 'azuresentinel')
            connectionProperties: {
              authentication: {
                type: 'ManagedServiceIdentity'
              }
            }
          }
        }
      }
      teamsWebhookUrl: {
        value: teamsWebhookUrl
      }
    }
  }
}

var roles = {
  sentinelResponder: '3e150937-b8fe-4cfb-8069-0eaf05ecd056'
  sentinelAutomationContributor: 'f4c81013-99ee-4d62-a7ee-b3f1f648599a'
}

// The playbook's identity needs Responder (read entities, add comments) on the
// workspace, and nothing more.
resource playbookResponder 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: workspace
  name: guid(workspace.id, playbook.id, roles.sentinelResponder)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.sentinelResponder)
    principalId: playbook.identity.principalId
    principalType: 'ServicePrincipal'
    description: 'incident-enrich-notify playbook: read incident entities and add comments.'
  }
}

// Sentinel's own service principal needs this on the playbook's resource
// group before an automation rule may trigger the playbook.
resource sentinelCanRunPlaybooks 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(resourceGroup().id, sentinelServicePrincipalObjectId, roles.sentinelAutomationContributor)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.sentinelAutomationContributor)
    principalId: sentinelServicePrincipalObjectId
    principalType: 'ServicePrincipal'
    description: 'Lets Microsoft Sentinel automation rules run playbooks in this resource group.'
  }
}

resource automationRule 'Microsoft.SecurityInsights/automationRules@2025-09-01' = if (createAutomationRule) {
  scope: workspace
  name: guid(workspace.id, playbook.id, 'high-severity-automation')
  properties: {
    displayName: 'Enrich and notify on High severity incidents'
    order: 10
    triggeringLogic: {
      isEnabled: true
      triggersOn: 'Incidents'
      triggersWhen: 'Created'
      conditions: [
        {
          conditionType: 'Property'
          conditionProperties: {
            propertyName: 'IncidentSeverity'
            operator: 'Equals'
            propertyValues: [
              'High'
            ]
          }
        }
      ]
    }
    actions: [
      {
        order: 1
        actionType: 'RunPlaybook'
        actionConfiguration: {
          logicAppResourceId: playbook.id
          tenantId: tenant().tenantId
        }
      }
    ]
  }
  dependsOn: [
    sentinelCanRunPlaybooks
  ]
}

output playbookId string = playbook.id
output playbookPrincipalId string = playbook.identity.principalId
