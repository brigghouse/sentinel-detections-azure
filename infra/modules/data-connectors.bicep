// Sentinel data connectors that can be expressed as ARM resources.
//
// Connector coverage by data type used in detections/:
//   SigninLogs, AuditLogs    -> Entra ID diagnostic setting (tenant/entra-diagnostics.bicep)
//   AzureActivity            -> subscription diagnostic setting (activity-log.bicep)
//   AzureDiagnostics (KV)    -> Key Vault diagnostic setting (key-vault.bicep)
//   SecurityEvent            -> Azure Monitor Agent + DCR (security-events-dcr.bicep)
//   SecurityAlert (Defender for Cloud) -> this module
//   DeviceProcessEvents, DeviceEvents -> Defender XDR connector. Not deployed:
//     it needs a Defender for Endpoint P2 / E5 licence and is enabled from the
//     Defender XDR data connector page; see README "Limits".

param workspaceName string
param enableDefenderForCloud bool

resource workspace 'Microsoft.OperationalInsights/workspaces@2025-07-01' existing = {
  name: workspaceName
}

resource defenderForCloud 'Microsoft.SecurityInsights/dataConnectors@2025-09-01' = if (enableDefenderForCloud) {
  scope: workspace
  name: guid(workspace.id, 'AzureSecurityCenter', subscription().subscriptionId)
  kind: 'AzureSecurityCenter'
  properties: {
    subscriptionId: subscription().subscriptionId
    dataTypes: {
      alerts: {
        state: 'Enabled'
      }
    }
  }
}
