# sentinel-detections-azure

[![ci](https://github.com/brigghouse/sentinel-detections-azure/actions/workflows/ci.yml/badge.svg)](https://github.com/brigghouse/sentinel-detections-azure/actions/workflows/ci.yml)

Detection-as-code for Microsoft Sentinel: 18 analytics rules in KQL, each with a triage runbook, tested on a real Kusto engine. The repository also contains Bicep for the workspace they run in, a SOC workbook and an incident-enrichment playbook.

**Nothing here is deployed by CI.** CI builds, lints and tests everything; deployment is a manual step into your own subscription, described below.

## Why

Most detection repositories show rules but not evidence that the rules work. This one tries to answer the questions a reviewer would ask about each rule:

| Question | How it is answered |
| --- | --- |
| Does the KQL parse, and do the tables and columns exist? | Microsoft's own parser, [Kusto.Language](https://www.nuget.org/packages/Microsoft.Azure.Kusto.Language), checks every query against the table schemas in [`schemas/tables.json`](schemas/tables.json). |
| Do the entity mappings point at columns the query actually outputs? | The same tool reads the query's result schema and checks every entity mapping, custom detail and alert-name placeholder. |
| Does the rule fire on the attack and stay quiet on the lookalike? | Each rule runs **unchanged** on the Azure Data Explorer emulator against true-positive and near-miss false-positive rows. |
| Is every filter in the rule actually tested? | Mutation testing removes each `where` clause in turn and requires a test to fail. 89 of 95 clauses are caught; the other 6 are listed with reasons. |
| Is the ATT&CK mapping real? | Technique IDs are checked against ATT&CK v18.1 (the version [Sentinel's MITRE coverage page](https://learn.microsoft.com/en-us/azure/sentinel/mitre-coverage) is aligned to), and each technique must belong to a declared tactic. |
| What does an analyst do with the alert? | Every rule has a runbook with false positives, triage steps, KQL pivots (also parsed in CI), containment and close criteria. |

## Architecture

```mermaid
flowchart LR
  subgraph Sources
    Entra["Entra ID<br/>sign-in + audit logs"]
    Activity["Azure Activity Log"]
    KV["Key Vault<br/>AuditEvent"]
    DCs["Domain controllers<br/>(AMA + DCR)"]
    MDE["Defender for Endpoint<br/>(Defender XDR connector)"]
    MDC["Defender for Cloud alerts"]
  end

  subgraph Workspace["Log Analytics workspace + Microsoft Sentinel"]
    Tables[("SigninLogs, AuditLogs,<br/>AzureActivity, AzureDiagnostics,<br/>SecurityEvent, Device*")]
    WL["Watchlists<br/>break-glass, Tor, allowlists"]
    Rules["18 scheduled<br/>analytics rules"]
    Inc["Incidents"]
    WB["SOC overview<br/>workbook"]
  end

  Entra --> Tables
  Activity --> Tables
  KV --> Tables
  DCs --> Tables
  MDE --> Tables
  MDC --> Tables
  Tables --> Rules
  WL --> Rules
  Rules --> Inc
  Inc --> WB
  Inc -- "High severity<br/>automation rule" --> PB["Logic App playbook<br/>GreyNoise lookup"]
  PB -- comment --> Inc
  PB --> Teams["Teams channel"]

  subgraph Repo["This repository / CI"]
    YAML["detections/*.yaml"] --> Gen["build_rule_templates.py"]
    Gen --> Bicep["infra/ Bicep"]
    YAML --> Val["Kusto.Language<br/>validator"]
    YAML --> Emu["ADX emulator<br/>TP/FP + mutation tests"]
  end
  Bicep -. "manual deploy" .-> Workspace
```

## Coverage

<!-- coverage:start -->
| Rule | Severity | Data source | ATT&CK | Tested on emulator |
| --- | --- | --- | --- | --- |
| [Break-glass account sign-in attempt](detections/entra-id/break-glass-account-used.yaml) ([runbook](docs/runbooks/break-glass-account-used.md)) | High | SigninLogs, watchlist | T1078.004 Cloud Accounts | 1 TP, 1 FP |
| [Global Administrator role assigned to a user, group or service principal](detections/entra-id/global-admin-assigned.yaml) ([runbook](docs/runbooks/global-admin-assigned.md)) | High | AuditLogs | T1098.003 Additional Cloud Roles | 1 TP, 1 FP |
| [Impossible travel between two successful Entra ID sign-ins](detections/entra-id/impossible-travel.yaml) ([runbook](docs/runbooks/impossible-travel.md)) | Medium | SigninLogs | T1078.004 Cloud Accounts | 2 TP, 1 FP |
| [Successful Entra ID sign-in using legacy authentication](detections/entra-id/legacy-auth-sign-in.yaml) ([runbook](docs/runbooks/legacy-auth-sign-in.md)) | Low | SigninLogs, watchlist | T1078.004 Cloud Accounts | 1 TP, 1 FP |
| [MFA fatigue - repeated MFA denials followed by a successful MFA sign-in](detections/entra-id/mfa-fatigue.yaml) ([runbook](docs/runbooks/mfa-fatigue.md)) | High | SigninLogs | T1621 Multi-Factor Authentication Request Generation | 1 TP, 1 FP |
| [Successful Entra ID sign-in from a country new for the user](detections/entra-id/new-country-sign-in.yaml) ([runbook](docs/runbooks/new-country-sign-in.md)) | Medium | SigninLogs | T1078.004 Cloud Accounts | 2 TP, 1 FP |
| [Entra ID password spray from a single IP address](detections/entra-id/password-spray.yaml) ([runbook](docs/runbooks/password-spray.md)) | Medium | SigninLogs | T1110.003 Password Spraying | 2 TP, 1 FP |
| [OAuth consent granted to an application for high-risk permissions](detections/entra-id/risky-oauth-consent.yaml) ([runbook](docs/runbooks/risky-oauth-consent.md)) | Medium | AuditLogs | T1528 Steal Application Access Token, T1098.003 Additional Cloud Roles | 1 TP, 1 FP |
| [Entra ID sign-in from a Tor exit node or anonymising IP](detections/entra-id/tor-anonymous-ip-sign-in.yaml) ([runbook](docs/runbooks/tor-anonymous-ip-sign-in.md)) | Medium | SigninLogs, watchlist | T1078.004 Cloud Accounts, T1090.003 Multi-hop Proxy | 1 TP, 1 FP |
| [Azure diagnostic setting deleted](detections/azure/diagnostic-setting-deleted.yaml) ([runbook](docs/runbooks/diagnostic-setting-deleted.md)) | Medium | AzureActivity | T1562.008 Disable or Modify Cloud Logs | 1 TP, 1 FP |
| [Key Vault mass secret retrieval by one identity](detections/azure/key-vault-mass-secret-access.yaml) ([runbook](docs/runbooks/key-vault-mass-secret-access.md)) | High | AzureDiagnostics | T1555.006 Cloud Secrets Management Stores | 2 TP, 1 FP |
| [NSG rule opened SSH or RDP to the internet](detections/azure/nsg-inbound-any-ssh-rdp.yaml) ([runbook](docs/runbooks/nsg-inbound-any-ssh-rdp.md)) | High | AzureActivity | T1562.007 Disable or Modify Cloud Firewall, T1133 External Remote Services | 1 TP, 1 FP |
| [Azure resource lock removed](detections/azure/resource-lock-removed.yaml) ([runbook](docs/runbooks/resource-lock-removed.md)) | Medium | AzureActivity | T1485 Data Destruction, T1562 Impair Defenses | 1 TP, 1 FP |
| [DCSync - directory replication requested by a non-DC account](detections/endpoint/dcsync-replication.yaml) ([runbook](docs/runbooks/dcsync-replication.md)) | High | SecurityEvent, watchlist | T1003.006 DCSync | 3 TP, 1 FP |
| [PowerShell launched with an encoded command](detections/endpoint/encoded-powershell.yaml) ([runbook](docs/runbooks/encoded-powershell.md)) | Medium | DeviceProcessEvents, watchlist | T1059.001 PowerShell, T1027.010 Command Obfuscation | 1 TP, 1 FP |
| [Possible Kerberoasting - RC4 service tickets for many SPNs](detections/endpoint/kerberoasting-rc4.yaml) ([runbook](docs/runbooks/kerberoasting-rc4.md)) | Medium | SecurityEvent | T1558.003 Kerberoasting | 1 TP, 1 FP |
| [LSASS memory access or dump attempt](detections/endpoint/lsass-credential-dumping.yaml) ([runbook](docs/runbooks/lsass-credential-dumping.md)) | High | DeviceEvents, DeviceProcessEvents | T1003.001 LSASS Memory | 1 TP, 1 FP |
| [Windows event log cleared](detections/endpoint/security-log-cleared.yaml) ([runbook](docs/runbooks/security-log-cleared.md)) | Medium | DeviceProcessEvents, SecurityEvent | T1070.001 Clear Windows Event Logs | 1 TP, 1 FP |
<!-- coverage:end -->

TP and FP are sample files in [`tests/samples/`](tests/samples). Most FP files hold several near misses at once (an out-of-window event, a lookalike operation, an allowlisted account), each named in the file's `description`.

For worked analyst narratives using the Global Administrator and MFA fatigue fixtures, see the [synthetic case studies](docs/case-studies/). They separate rule evidence from user intent, authorization and missing context; neither is a tenant incident or deployment claim.

## How the testing works

| Layer | Tool | What it catches |
| --- | --- | --- |
| Schema lint | [`tests/schema`](tests/schema) (pytest + JSON Schema) | Missing or wrong fields, duplicate GUIDs, technique IDs not in ATT&CK v18.1, technique/tactic mismatches, invalid entity identifiers, `dataTypes` that do not match the tables the query reads, `ago()` windows longer than `queryPeriod`, missing runbooks or samples |
| Static KQL | [`tools/kql-validate`](tools/kql-validate) (.NET 8, Kusto.Language) | Syntax errors, unknown tables, columns or functions, wrong argument counts, type errors, entity mappings to columns the query does not output. Runs on rules, workbook queries and the 43 runbook pivots. `--self-test` proves the validator can fail. |
| Behaviour | [`tests/behaviour/run_behaviour_tests.py`](tests/behaviour/run_behaviour_tests.py) on the [ADX emulator](https://learn.microsoft.com/azure/data-explorer/kusto-emulator-overview) | Logic errors: the rule must alert on TP rows, populate every entity column, match expected values, and not alert on FP rows. Also runs every workbook query on a sample incident history. |
| Mutation | [`tests/behaviour/filter_coverage.py`](tests/behaviour/filter_coverage.py) | Filters that no test exercises. Fails CI unless the clause is in [`filter-coverage-exceptions.yaml`](tests/behaviour/filter-coverage-exceptions.yaml) with a reason; [`mutation coverage notes`](docs/mutation-coverage.md) explains each accepted exception and the evidence needed to close it. |
| IaC | `bicep lint` / `bicep build` (warnings fail), [PSRule for Azure](https://azure.github.io/PSRule.Rules.Azure/) | Template errors and Azure Well-Architected security findings |
| Playbook | [`tests/playbook`](tests/playbook) | Logic App definition against Microsoft's workflow schema, broken `runAfter` or action references, webhook handled as a secret |

**Real recordings, not just hand-written rows.** The DCSync rule also runs on every Security event from two public OTRF recordings (Empire and Covenant DCSync, MIT, 574 events in total), converted with [`tools/import_otrf_security.py`](tools/import_otrf_security.py). The rule must return exactly one row per recording, for the attacking user, and nothing for the hundreds of unrelated events around it. The same recordings are replayed through the Sigma version in [soc-homelab](https://github.com/brigghouse/soc-homelab/blob/main/docs/07-public-replay.md).

Rules use `ago()`, so sample rows give times relative to now (`"TimeGenerated": "-25m"`). The harness turns these into absolute times at ingestion, so the rule text is never rewritten for testing. The CI job summary shows a rule-by-rule TP/FP table and the mutation results.

Two findings from building the test layers, both now fixed:

- The first false-positive run failed because the harness dropped columns whose names start with `_` (such as `_DTItemId`). Deleted watchlist items were then treated as live. A near-miss sample caught a bug in the test tool itself.
- The first mutation run showed that only 52 of 97 `where` clauses would be missed if deleted. Most had no out-of-window sample. Some, like the DCSync access-mask check, had no lookalike sample at all. Four clauses turned out to be redundant and were removed.

## SC-200 / AZ-500 skill areas demonstrated

I do not hold either certification. This table maps the skill areas in Microsoft's study guides to the files that show the work. AZ-500 was retired on 31 August 2026 ([Microsoft Learn](https://learn.microsoft.com/en-us/credentials/certifications/azure-security-engineer/)); its last published skills outline is used here as a checklist of Azure security engineering tasks.

| Exam | Skill area (from the study guide) | Where in this repository |
| --- | --- | --- |
| SC-200 | Configure the Microsoft Sentinel SIEM and platform | [`infra/modules/workspace.bicep`](infra/modules/workspace.bicep) (onboarding, retention, workspace audit), [`watchlists.bicep`](infra/modules/watchlists.bicep), [`rbac.bicep`](infra/modules/rbac.bicep) |
| SC-200 | Ingest data into the Microsoft Sentinel SIEM and platform | [`entra-diagnostics.bicep`](infra/tenant/entra-diagnostics.bicep), [`activity-log.bicep`](infra/modules/activity-log.bicep), [`security-events-dcr.bicep`](infra/modules/security-events-dcr.bicep) (AMA with XPath filter), [`data-connectors.bicep`](infra/modules/data-connectors.bicep) |
| SC-200 | Configure detections | [`detections/`](detections): scheduled rules with entity mapping, custom details, dynamic severity and alert naming; [`analytics-rules.bicep`](infra/modules/analytics-rules.bicep) |
| SC-200 | Configure automation for Microsoft Defender XDR and Microsoft Sentinel | [`playbooks/incident-enrich-notify`](playbooks/incident-enrich-notify): Logic App, automation rule, managed identity connection |
| SC-200 | Respond to alerts and incidents; investigate Microsoft 365 activities | [`docs/runbooks/`](docs/runbooks): triage, `OfficeActivity` and `AuditLogs` pivots, containment and close criteria per rule |
| SC-200 | Detect threats by using the Microsoft Sentinel platform (hunting) | KQL pivots in the runbooks; [`workbooks/soc-overview.json`](workbooks/soc-overview.json) |
| AZ-500 | Manage security controls for identity and access | Least-privilege Sentinel roles to groups with the rationale in [`rbac.bicep`](infra/modules/rbac.bicep); Key Vault RBAC data-plane access; Global Admin, break-glass, consent and MFA fatigue detections |
| AZ-500 | Manage Microsoft Entra application access and managed identities | Playbook uses a system-assigned managed identity with only Sentinel Responder; OAuth consent detection |
| AZ-500 | Plan and implement security for public access to Azure resources | Key Vault firewall default-deny; NSG internet-exposure detection |
| AZ-500 | Implement and manage enforcement of cloud governance policies | Resource lock and diagnostic setting deletion detections; PSRule in CI; Azure Policy remediation in runbooks |
| AZ-500 | Configure and manage security monitoring and automation solutions | All of the above, deployed as code |

## Deploy into a free Azure trial

You need an Azure subscription (a free account works) and an Entra ID tenant where you can create groups. Sentinel's sign-in log rules need Entra ID P1 or P2 to export sign-in logs; a P2 trial can be activated in the Entra admin centre. Check the current Sentinel and Log Analytics pricing pages before deploying: the template caps ingestion at 1 GB a day to limit cost.

```bash
az login
az bicep upgrade

# 1. Groups for least-privilege access
az ad group create --display-name "SOC Analysts" --mail-nickname soc-analysts
az ad group create --display-name "Detection Engineers" --mail-nickname detection-engineers

# 2. Copy the example parameters and fill in group IDs, a unique Key Vault name and break-glass UPNs
cp infra/main.bicepparam infra/main.local.bicepparam   # git-ignored
az deployment sub create -l uksouth -f infra/main.bicep -p infra/main.local.bicepparam

# 3. Entra ID sign-in and audit logs (tenant scope; Global or Security Administrator)
az deployment tenant create -l uksouth -f infra/tenant/entra-diagnostics.bicep \
  -p workspaceId=$(az monitor log-analytics workspace show -g rg-sentinel-soc -n law-sentinel-soc --query id -o tsv)

# 4. Optional playbook: store the Teams webhook in Key Vault, then deploy
az keyvault secret set --vault-name <your-kv> -n teams-webhook-url --value '<webhook url>'
az deployment group create -g rg-sentinel-soc -f playbooks/incident-enrich-notify/main.bicep \
  -p playbooks/incident-enrich-notify/main.bicepparam   # edit IDs first
```

Then associate the data collection rule with any Windows servers or domain controllers (Azure Policy or a `dataCollectionRuleAssociations` resource), and fill the `TorExitNodes` watchlist from `https://check.torproject.org/torbulkexitlist`.

## Run the checks locally

```bash
pip install -r requirements-dev.txt
python -m pytest tests/schema tests/playbook tests/repo -q
yamllint -c .yamllint.yaml --strict .

dotnet run --project tools/kql-validate -c Release -- --repo . --self-test
dotnet run --project tools/kql-validate -c Release -- --repo .

docker run -d --name kustainer -e ACCEPT_EULA=Y -m 4G -p 8080:8080 \
  mcr.microsoft.com/azuredataexplorer/kustainer-linux:latest
python tests/behaviour/run_behaviour_tests.py
python tests/behaviour/filter_coverage.py --strict

bicep lint infra/main.bicep && bicep build infra/main.bicep
```

After editing a rule, run `python tools/build_rule_templates.py` and `python tools/render_coverage.py`. CI fails if either output is stale.

## Repository layout

```text
detections/{entra-id,azure,endpoint}/   rules (Azure-Sentinel community YAML)
docs/runbooks/                          one triage runbook per rule
docs/adr/                               architecture decision records
infra/                                  Bicep: workspace, connectors, DCR, Key Vault, RBAC, watchlists, rules, workbook
infra/tenant/                           Entra ID diagnostic setting (tenant scope)
playbooks/incident-enrich-notify/       Logic App + automation rule
workbooks/                              SOC overview workbook
schemas/                                table schemas, rule JSON Schema, ATT&CK v18.1 map, vendored Logic Apps schema
tests/                                  schema, behaviour (emulator), mutation, playbook and hygiene tests
tools/                                  KQL validator (.NET), rule template and README generators
```

## Limits

Stated plainly, because a reviewer will find them anyway:

- **Not run against real telemetry.** The samples are hand-written from Microsoft's documented log shapes. Passing tests show that the logic does what I intended; they do not give false-positive rates for a real tenant. Expect to tune thresholds (spray users per IP, Kerberoasting SPN count, Key Vault secret count) in the first weeks.
- **Never deployed by CI, and not yet deployed end to end by me.** Bicep builds and lints cleanly and PSRule passes, but `what-if` and a real deployment need a subscription. The playbook's Sentinel connector and Teams post can only be proven in Azure.
- **Emulator is not Log Analytics.** `_GetWatchlist()` is a stand-in (see ADR 0001). Table schemas are hand-maintained column subsets, so a column renamed by Microsoft would not be caught. Regenerate `schemas/tables.json` with `getschema` from a real workspace when you have one.
- **Ingestion delay.** Hourly rules with a 1-hour look-back can miss events that arrive more than a few minutes late. Only the break-glass rule uses the `ingestion_time()` pattern that avoids this; the same pattern can be applied to the others at the cost of a longer `queryPeriod`. The emulator cannot simulate late arrival.
- **Known blind spots**, listed per rule in the runbooks: sprays distributed over many IPs, attackers on residential proxies in the user's own country, non-interactive sign-ins, DCSync from a compromised DC account, AES-only Kerberoasting, `-^e^n^c`-style PowerShell obfuscation, NSG exposure through Azure Firewall or load balancer rules.
- **Licences.** Endpoint rules need Defender for Endpoint P2 or Microsoft 365 E5 (the Defender XDR connector is not deployed by the templates). Sign-in rules need Entra ID P1/P2. The Tor rule's risk-event check needs P2.
- **ATT&CK sub-techniques** are kept in the YAML but deployed as parent techniques, because stable `alertRules` API versions do not accept sub-technique IDs (ADR 0002).
- **Tor watchlist refresh** is documented, not automated.
- **CI risks:** the emulator image is pinned by digest and could be removed from MCR; PSRule's Bicep expansion was occasionally slow to find the Bicep CLI in local runs.

## Licence

MIT, see [LICENSE](LICENSE). Security reports: see [SECURITY.md](SECURITY.md).
