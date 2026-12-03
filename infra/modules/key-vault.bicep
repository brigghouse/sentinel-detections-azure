// Key Vault for SOC secrets (for example the Teams webhook URL used by the
// playbook), with Azure RBAC instead of access policies, purge protection,
// a deny-by-default firewall, and its audit log sent to Sentinel.

param location string
param keyVaultName string
param workspaceId string
param allowedIps array
param tags object

resource keyVault 'Microsoft.KeyVault/vaults@2025-05-01' = {
  name: keyVaultName
  location: location
  tags: tags
  properties: {
    tenantId: tenant().tenantId
    sku: {
      family: 'A'
      name: 'standard'
    }
    // Data-plane access is granted with Azure roles (Key Vault Secrets User,
    // Secrets Officer), so it is visible and reviewable in IAM like any other
    // role assignment.
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 90
    enablePurgeProtection: true
    // Lets an ARM/Bicep deployment read a secret through az.getSecret() in a
    // .bicepparam file (the playbook uses this for the Teams webhook URL).
    enabledForTemplateDeployment: true
    enabledForDeployment: false
    enabledForDiskEncryption: false
    publicNetworkAccess: 'Enabled'
    networkAcls: {
      defaultAction: 'Deny'
      bypass: 'AzureServices'
      ipRules: [for ip in allowedIps: {
        value: ip
      }]
      virtualNetworkRules: []
    }
  }
}

// Data-plane audit log (SecretGet, SecretList, ...) -> AzureDiagnostics. The
// key-vault-mass-secret-access rule depends on this. It is left in the default
// AzureDiagnostics mode on purpose: that is the table the rule reads.
// 2021-05-01-preview is the newest version with categoryGroup; the only GA
// version (2016-09-01) predates category groups and subscription-scope settings.
#disable-next-line use-recent-api-versions
resource keyVaultDiagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  scope: keyVault
  name: 'send-to-sentinel'
  properties: {
    workspaceId: workspaceId
    logs: [
      {
        categoryGroup: 'audit'
        enabled: true
      }
    ]
    metrics: [
      {
        category: 'AllMetrics'
        enabled: true
      }
    ]
  }
}

output keyVaultName string = keyVault.name
output keyVaultId string = keyVault.id
