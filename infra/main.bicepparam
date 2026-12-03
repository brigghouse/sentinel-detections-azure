// Example parameters for a free-trial deployment. The object IDs below are
// placeholders: replace them with your own Entra ID group IDs, or copy this file
// to main.local.bicepparam (git-ignored) and edit that.

using 'main.bicep'

param location = 'uksouth'
param resourceGroupName = 'rg-sentinel-soc'
param workspaceName = 'law-sentinel-soc'
param retentionInDays = 90
param dailyQuotaGb = 1
param keyVaultName = 'kv-soc-replace-me'
param keyVaultAllowedIps = []
param socAnalystsGroupObjectId = '00000000-0000-0000-0000-000000000001'
param detectionEngineersGroupObjectId = '00000000-0000-0000-0000-000000000002'
param breakGlassUpns = [
  'bg-admin1@contoso.onmicrosoft.com'
  'bg-admin2@contoso.onmicrosoft.com'
]
