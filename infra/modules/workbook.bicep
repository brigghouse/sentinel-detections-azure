// SOC overview workbook. The workbook JSON lives in workbooks/ so its queries
// can be validated by tools/kql-validate like the rules.

param location string
param workspaceId string
param tags object

resource workbook 'Microsoft.Insights/workbooks@2023-06-01' = {
  name: guid(workspaceId, 'soc-overview-workbook')
  location: location
  tags: tags
  kind: 'shared'
  properties: {
    displayName: 'SOC overview'
    category: 'sentinel'
    sourceId: workspaceId
    serializedData: loadTextContent('../../workbooks/soc-overview.json')
    version: '1.0'
  }
}
