// Watchlists the analytics rules read through _GetWatchlist().
//
// A watchlist cannot be created empty, so the exception lists start with a
// single row whose key cannot match real data ("placeholder-..."). Replace the
// rows through the portal or the watchlist API; keep the header row.

param workspaceName string
param breakGlassUpns array

resource workspace 'Microsoft.OperationalInsights/workspaces@2025-07-01' existing = {
  name: workspaceName
}

var breakGlassCsv = 'UserPrincipalName\n${join(breakGlassUpns, '\n')}'

var watchlists = [
  {
    alias: 'BreakGlassAccounts'
    displayName: 'Break-glass accounts'
    description: 'Emergency access accounts. Any sign-in alerts (break-glass-account-used).'
    searchKey: 'UserPrincipalName'
    content: breakGlassCsv
  }
  {
    alias: 'TorExitNodes'
    displayName: 'Tor exit nodes'
    description: 'Tor exit IPs from https://check.torproject.org/torbulkexitlist. Refresh daily (tor-anonymous-ip-sign-in).'
    searchKey: 'IPAddress'
    content: 'IPAddress\nplaceholder-refresh-from-tor-project'
  }
  {
    alias: 'LegacyAuthExceptions'
    displayName: 'Legacy authentication exceptions'
    description: 'UPNs allowed to use legacy auth, each with an owner and expiry (legacy-auth-sign-in).'
    searchKey: 'UserPrincipalName'
    content: 'UserPrincipalName,Owner,Expires\nplaceholder-no-exceptions,none,none'
  }
  {
    alias: 'EncodedCommandAllowlist'
    displayName: 'Encoded PowerShell allowlist'
    description: 'SHA-256 of approved Base64 PowerShell payloads (encoded-powershell).'
    searchKey: 'PayloadSha256'
    content: 'PayloadSha256,Owner,Reason\nplaceholder-no-approved-payloads,none,none'
  }
  {
    alias: 'AllowedReplicationAccounts'
    displayName: 'Allowed directory replication accounts'
    description: 'SIDs of non-DC accounts allowed to replicate AD, such as the Entra Connect sync account (dcsync-replication).'
    searchKey: 'Sid'
    content: 'Sid,Account,Owner\nplaceholder-add-entra-connect-sid,none,none'
  }
]

resource lists 'Microsoft.SecurityInsights/watchlists@2025-09-01' = [for w in watchlists: {
  scope: workspace
  name: w.alias
  properties: {
    displayName: w.displayName
    description: w.description
    provider: 'sentinel-detections-azure'
    source: '${w.alias}.csv'
    itemsSearchKey: w.searchKey
    rawContent: w.content
    contentType: 'text/csv'
    numberOfLinesToSkip: 0
  }
}]
