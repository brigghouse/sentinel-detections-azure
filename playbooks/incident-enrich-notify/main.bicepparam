// Example parameters. The webhook URL is read from Key Vault at deployment
// time; store it first with:
//   az keyvault secret set --vault-name <kv> -n teams-webhook-url --value '<url>'
// The Key Vault in infra/ has enabledForTemplateDeployment = true for this.

using 'main.bicep'

param workspaceName = 'law-sentinel-soc'
param sentinelServicePrincipalObjectId = '00000000-0000-0000-0000-000000000003'
param teamsWebhookUrl = az.getSecret('00000000-0000-0000-0000-000000000000', 'rg-sentinel-soc', 'kv-soc-replace-me', 'teams-webhook-url')
param createAutomationRule = true
