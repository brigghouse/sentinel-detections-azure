// Microsoft Sentinel SOC workspace: everything except the Entra ID tenant
// diagnostic setting, which needs tenant scope (see tenant/entra-diagnostics.bicep).
//
// Deploy (subscription scope):
//   az deployment sub create -l uksouth -f infra/main.bicep -p infra/main.bicepparam
//
// Nothing in this repository is deployed by CI. CI only builds, lints and
// rule-checks these templates.

targetScope = 'subscription'

@description('Azure region for all resources. UK South keeps data in the UK.')
param location string = 'uksouth'

@description('Resource group for the SOC workspace, Key Vault, workbook and playbook.')
param resourceGroupName string = 'rg-sentinel-soc'

@description('Log Analytics workspace name.')
@minLength(4)
@maxLength(63)
param workspaceName string = 'law-sentinel-soc'

@description('Interactive retention in days. Sentinel includes 90 days at no extra retention charge.')
@minValue(30)
@maxValue(730)
param retentionInDays int = 90

@description('Daily ingestion cap in GB, to stop a trial running up a bill. -1 means no cap. Remove the cap in production: a capped workspace drops security data.')
param dailyQuotaGb int = 1

@description('Key Vault name (globally unique, 3-24 characters).')
@minLength(3)
@maxLength(24)
param keyVaultName string

@description('Public IPs or CIDR ranges allowed through the Key Vault firewall, for example your admin workstation. Empty means only Azure trusted services and private endpoints.')
param keyVaultAllowedIps array = []

@description('Entra ID group object ID for SOC analysts (tier 1/2). Gets Microsoft Sentinel Responder and Playbook Operator.')
param socAnalystsGroupObjectId string

@description('Entra ID group object ID for detection engineers. Gets Microsoft Sentinel Contributor.')
param detectionEngineersGroupObjectId string

@description('UPNs of the emergency access (break-glass) accounts, loaded into the BreakGlassAccounts watchlist.')
param breakGlassUpns array

@description('Export the subscription Activity Log to the workspace (the AzureActivity connector).')
param enableActivityLogExport bool = true

@description('Enable the Defender for Cloud alerts connector for this subscription.')
param enableDefenderForCloudConnector bool = true

@description('Deploy the analytics rules from infra/generated/analytics-rules.json.')
param deployAnalyticsRules bool = true

param tags object = {
  workload: 'sentinel-soc'
  managedBy: 'bicep'
}

resource rg 'Microsoft.Resources/resourceGroups@2025-04-01' = {
  name: resourceGroupName
  location: location
  tags: tags
}

module workspace 'modules/workspace.bicep' = {
  scope: rg
  name: 'workspace'
  params: {
    location: location
    workspaceName: workspaceName
    retentionInDays: retentionInDays
    dailyQuotaGb: dailyQuotaGb
    tags: tags
  }
}

module connectors 'modules/data-connectors.bicep' = {
  scope: rg
  name: 'data-connectors'
  params: {
    workspaceName: workspace.outputs.workspaceName
    enableDefenderForCloud: enableDefenderForCloudConnector
  }
}

module activityLog 'modules/activity-log.bicep' = if (enableActivityLogExport) {
  name: 'activity-log-export'
  params: {
    workspaceId: workspace.outputs.workspaceId
  }
}

module securityEventsDcr 'modules/security-events-dcr.bicep' = {
  scope: rg
  name: 'security-events-dcr'
  params: {
    location: location
    workspaceId: workspace.outputs.workspaceId
    tags: tags
  }
}

module keyVault 'modules/key-vault.bicep' = {
  scope: rg
  name: 'key-vault'
  params: {
    location: location
    keyVaultName: keyVaultName
    workspaceId: workspace.outputs.workspaceId
    allowedIps: keyVaultAllowedIps
    tags: tags
  }
}

module rbac 'modules/rbac.bicep' = {
  scope: rg
  name: 'soc-rbac'
  params: {
    socAnalystsGroupObjectId: socAnalystsGroupObjectId
    detectionEngineersGroupObjectId: detectionEngineersGroupObjectId
  }
}

module watchlists 'modules/watchlists.bicep' = {
  scope: rg
  name: 'watchlists'
  params: {
    workspaceName: workspace.outputs.workspaceName
    breakGlassUpns: breakGlassUpns
  }
}

module analyticsRules 'modules/analytics-rules.bicep' = if (deployAnalyticsRules) {
  scope: rg
  name: 'analytics-rules'
  params: {
    workspaceName: workspace.outputs.workspaceName
  }
  dependsOn: [
    watchlists
    connectors
  ]
}

module workbook 'modules/workbook.bicep' = {
  scope: rg
  name: 'soc-workbook'
  params: {
    location: location
    workspaceId: workspace.outputs.workspaceId
    tags: tags
  }
}

output resourceGroupName string = rg.name
output workspaceId string = workspace.outputs.workspaceId
output workspaceName string = workspace.outputs.workspaceName
output keyVaultName string = keyVault.outputs.keyVaultName
output dataCollectionRuleId string = securityEventsDcr.outputs.dataCollectionRuleId
