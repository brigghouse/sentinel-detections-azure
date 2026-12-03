// Data collection rule for Windows Security events via the Azure Monitor Agent.
//
// The XPath filter collects only the event IDs the detections and runbook
// pivots use, instead of "All Security Events", which keeps ingestion cost
// down. Associate the DCR with domain controllers and servers with Azure Policy
// ("Configure Windows machines to be associated with a Data Collection Rule")
// or a dataCollectionRuleAssociations resource per machine.
//
//   1102        audit log cleared                    security-log-cleared
//   4624        successful logon                     dcsync-replication runbook pivot
//   4662        operation on a directory object      dcsync-replication
//   4728/32/56  member added to a security group     dcsync-replication runbook pivot
//   4769        Kerberos service ticket requested    kerberoasting-rc4

param location string
param workspaceId string
param tags object

var eventIds = [
  1102
  4624
  4662
  4728
  4732
  4756
  4769
]

var xPathFilter = 'Security!*[System[(${join(map(eventIds, id => 'EventID=${id}'), ' or ')})]]'

resource dcr 'Microsoft.Insights/dataCollectionRules@2024-03-11' = {
  name: 'dcr-windows-security-soc'
  location: location
  tags: tags
  kind: 'Windows'
  properties: {
    description: 'Windows Security events needed by the SOC analytics rules.'
    dataSources: {
      windowsEventLogs: [
        {
          name: 'socSecurityEvents'
          streams: [
            'Microsoft-SecurityEvent'
          ]
          xPathQueries: [
            xPathFilter
          ]
        }
      ]
    }
    destinations: {
      logAnalytics: [
        {
          name: 'sentinelWorkspace'
          workspaceResourceId: workspaceId
        }
      ]
    }
    dataFlows: [
      {
        streams: [
          'Microsoft-SecurityEvent'
        ]
        destinations: [
          'sentinelWorkspace'
        ]
      }
    ]
  }
}

output dataCollectionRuleId string = dcr.id
output xPathFilter string = xPathFilter
