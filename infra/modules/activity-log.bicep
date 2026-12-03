// Subscription Activity Log -> workspace (AzureActivity table). This diagnostic
// setting is what the Sentinel "Azure Activity" connector creates when you
// click it in the portal; declaring it here makes it reviewable and repeatable.

targetScope = 'subscription'

param workspaceId string

var categories = [
  'Administrative'
  'Security'
  'ServiceHealth'
  'Alert'
  'Recommendation'
  'Policy'
  'Autoscale'
  'ResourceHealth'
]

// 2021-05-01-preview is the newest version with categoryGroup; the only GA
// version (2016-09-01) predates category groups and subscription-scope settings.
#disable-next-line use-recent-api-versions
resource activityLog 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'activity-log-to-sentinel'
  properties: {
    workspaceId: workspaceId
    logs: [for category in categories: {
      category: category
      enabled: true
    }]
  }
}
