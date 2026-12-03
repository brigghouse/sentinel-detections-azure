// Log Analytics workspace with Microsoft Sentinel enabled, and the workspace's
// own audit log (who queried what) sent back into it as LAQueryLogs.

param location string
param workspaceName string
param retentionInDays int
param dailyQuotaGb int
param tags object

resource workspace 'Microsoft.OperationalInsights/workspaces@2025-07-01' = {
  name: workspaceName
  location: location
  tags: tags
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    retentionInDays: retentionInDays
    workspaceCapping: {
      dailyQuotaGb: dailyQuotaGb
    }
    features: {
      // Agents and users must authenticate with Entra ID; no shared workspace keys.
      disableLocalAuth: true
      // Users with resource-level RBAC see only their resources' logs.
      enableLogAccessUsingOnlyResourcePermissions: true
    }
    publicNetworkAccessForIngestion: 'Enabled'
    publicNetworkAccessForQuery: 'Enabled'
  }
}

// Onboarding state is the current way to enable Sentinel on a workspace; it
// replaces the older OperationsManagement "SecurityInsights" solution.
resource sentinel 'Microsoft.SecurityInsights/onboardingStates@2025-09-01' = {
  scope: workspace
  name: 'default'
  properties: {}
}

// 2021-05-01-preview is the newest version with categoryGroup; the only GA
// version (2016-09-01) predates category groups and subscription-scope settings.
#disable-next-line use-recent-api-versions
resource workspaceAudit 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  scope: workspace
  name: 'workspace-audit-to-self'
  properties: {
    workspaceId: workspace.id
    logs: [
      {
        categoryGroup: 'audit'
        enabled: true
      }
    ]
  }
}

output workspaceId string = workspace.id
output workspaceName string = workspace.name
output customerId string = workspace.properties.customerId
