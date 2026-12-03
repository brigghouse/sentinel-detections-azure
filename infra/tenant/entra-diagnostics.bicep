// Entra ID diagnostic setting: sends sign-in and audit logs to the Sentinel
// workspace (SigninLogs, AuditLogs, AADNonInteractiveUserSignInLogs, ...).
//
// This is a tenant-level resource, so it is a separate deployment:
//   az deployment tenant create -l uksouth -f infra/tenant/entra-diagnostics.bicep \
//     -p workspaceId=<workspace resource ID>
//
// Requirements:
//   * Global Administrator or Security Administrator to create it, plus
//     Microsoft.Insights write on the workspace.
//   * Entra ID P1 or P2 to export sign-in logs. Audit logs export on the
//     free tier; without P1/P2 the sign-in based rules see no data.
//   * Risk categories need Entra ID P2.

targetScope = 'tenant'

@description('Resource ID of the Log Analytics workspace.')
param workspaceId string

param settingName string = 'entra-to-sentinel'

@description('Include Entra ID Protection risk logs (needs Entra ID P2).')
param includeRiskLogs bool = false

var baseCategories = [
  'AuditLogs'
  'SignInLogs'
  'NonInteractiveUserSignInLogs'
  'ServicePrincipalSignInLogs'
  'ManagedIdentitySignInLogs'
]

var riskCategories = [
  'RiskyUsers'
  'UserRiskEvents'
  'RiskyServicePrincipals'
  'ServicePrincipalRiskEvents'
]

var categories = includeRiskLogs ? concat(baseCategories, riskCategories) : baseCategories

resource entraDiagnostics 'microsoft.aadiam/diagnosticSettings@2017-04-01' = {
  name: settingName
  properties: {
    workspaceId: workspaceId
    logs: [for category in categories: {
      category: category
      enabled: true
    }]
  }
}
