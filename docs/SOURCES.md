# Source Directory

Operator-facing source list for the Defender XDR IR KQL runbook. Every URL below was fetched during the 2026-12-21 research pass, and all listed URLs returned HTTP 200 in the final check before delivery. One transient exception is marked in the notes: detect.fyi returned HTTP 403 to curl on the first attempt while the article text still rendered.

Use this directory with `research/RESEARCH_BRIEF.md`, which records what each source actually supports.

## 1. Microsoft Learn: core query, schema, and platform rules

| Source | URL | What it supports |
|---|---|---|
| Advanced hunting overview | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview | 30-day native retention, 90-day ISOC retention, 100,000-row result cap, 10-minute timeout, 64 MB result size cap |
| Advanced hunting query language | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-query-language | KQL operators, statements, and language behavior in Defender XDR |
| Advanced hunting best practices | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-best-practices | Join order, join flavors, time-window joins, summarize advice, has vs contains, parse vs regex, projection |
| Advanced hunting schema tables | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables | Master table reference for the catalog in `schema/xdr_tables.json` |
| Advanced hunting limits and query resources report | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-limits | Query resource consumption, throttling, and how to find heavy queries |
| Work with advanced hunting query results | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-query-results | Result limits, export, graph view limits, result handling |
| Custom detections overview | https://learn.microsoft.com/en-us/defender-xdr/custom-detections-overview | What custom detections do and how they relate to hunting |
| Create custom detection rules | https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules | Required columns, 150-alert cap per run, lookback behavior, Timestamp filtering rules, NRT supported-operator guidance |
| Manage custom detection rules | https://learn.microsoft.com/en-us/defender-xdr/custom-detection-manage | Rule lifecycle, edit and run behavior, permissions |
| Custom functions in advanced hunting | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-custom-functions | Reusable functions and where they work in queries and rules |
| Shared queries | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-shared-queries | Saved and shared query behavior, community query access |
| Advanced hunting API | https://learn.microsoft.com/en-us/defender-xdr/api-advanced-hunting | Legacy hunting API, quotas, auth, and Graph transition note |
| Advanced hunting with Microsoft Sentinel data | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-microsoft-defender | Coexistence of Defender tables and Sentinel workspace tables |
| Hunt across devices, emails, apps, and identities | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-query-emails-devices | Official multi-domain sample queries, including ZAP misses, AlertEvidence joins, and cross-table hunts |
| Advanced hunting example for Defender for Office 365 | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-email-threats | ZAP miss query joined to IdentityLogonEvents |
| Extend advanced hunting coverage | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-extend-data | Connectors and settings that populate identity, email, and cloud tables |
| Migrate advanced hunting queries from Defender for Endpoint | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-migrate-from-mde | DeviceAlertEvents to AlertInfo plus AlertEvidence migration, Defender-only tables |
| Advanced hunting schema changes | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-changes | Table and column renames, deprecated tables, renamed ActionType values |
| Take action on advanced hunting results | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-take-action | Response actions from hunting results and prerequisites |
| FileProfile function | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-fileprofile-function | GlobalPrevalence, signer fields, profile availability, syntax, and limits |
| DeviceFromIP function | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefromip-function | Local IP to device resolution with optional timestamp |
| Hunt for exposed devices (TVM) | https://learn.microsoft.com/en-us/defender-vulnerability-management/tvm-hunt-exposed-devices | Software inventory and vulnerability hunting examples from Defender Vulnerability Management |

## 2. Microsoft Learn: table references

### Endpoint and device tables

| Table page | URL |
|---|---|
| DeviceEvents | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceevents-table |
| DeviceProcessEvents | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table |
| DeviceNetworkEvents | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table |
| DeviceFileEvents | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table |
| DeviceRegistryEvents | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceregistryevents-table |
| DeviceLogonEvents | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicelogonevents-table |
| DeviceImageLoadEvents | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceimageloadevents-table |
| DeviceInfo | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceinfo-table |
| DeviceFileCertificateInfo | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefilecertificateinfo-table |
| FileMaliciousContentInfo | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-filemaliciouscontentinfo-table |

### Software inventory and vulnerability tables

| Table page | URL |
|---|---|
| DeviceTvmSoftwareInventory | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicetvmsoftwareinventory-table |
| DeviceTvmSoftwareVulnerabilities | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicetvmsoftwarevulnerabilities-table |
| DeviceTvmSoftwareVulnerabilitiesKB | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicetvmsoftwarevulnerabilitieskb-table |
| DeviceTvmSoftwareEvidenceBeta | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicetvmsoftwareevidencebeta-table |

### Email and collaboration tables

| Table page | URL |
|---|---|
| EmailEvents | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailevents-table |
| EmailAttachmentInfo | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailattachmentinfo-table |
| EmailUrlInfo | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailurlinfo-table |
| EmailPostDeliveryEvents | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailpostdeliveryevents-table |
| UrlClickEvents | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-urlclickevents-table |
| MessageEvents | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-messageevents-table |
| MessageUrlInfo | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-messageurlinfo-table |
| MessagePostDeliveryEvents | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-messagepostdeliveryevents-table |

### Identity and Entra tables

| Table page | URL |
|---|---|
| IdentityInfo | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-identityinfo-table |
| IdentityLogonEvents | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-identitylogonevents-table |
| IdentityDirectoryEvents | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-identitydirectoryevents-table |
| IdentityQueryEvents | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-identityqueryevents-table |
| AADSignInEventsBeta | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-aadsignineventsbeta-table |
| AADSpnSignInEventsBeta | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-aadspnsignineventsbeta-table |
| EntraIdSignInEvents | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-entraidsigninevents-table |

### Cloud and SaaS tables

| Table page | URL |
|---|---|
| CloudAppEvents | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-cloudappevents-table |
| CloudAuditEvents | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-cloudauditevents-table |
| CloudStorageAggregatedEvents | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-cloudstorageaggregatedevents-table |
| GraphAPIAuditEvents | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-graphapiauditevents-table |
| OAuthAppInfo | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-oauthappinfo-table |

### Alert, behavior, and campaign tables

| Table page | URL |
|---|---|
| AlertInfo | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-alertinfo-table |
| AlertEvidence | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-alertevidence-table |
| BehaviorInfo | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-behaviorinfo-table |
| BehaviorEntities | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-behaviorentities-table |

The remaining table pages follow the same `advanced-hunting-<lowercase-table>-table` pattern and are recorded with their URLs in `schema/xdr_tables.json`.

## 3. Microsoft Tech Community and Microsoft Security blog

| Source | URL | What it supports |
|---|---|---|
| New Advanced hunting enhancements (Apr 2026) | https://techcommunity.microsoft.com/blog/microsoftthreatprotectionblog/microsoft-defender-new-advanced-hunting-enhancements/4514654 | 30,000 to 100,000 row limit increase, row limit picker, partial results at 64 MB, query details pane |
| Use community queries for Defender for Office 365 (Oct 2024) | https://techcommunity.microsoft.com/blog/microsoftthreatprotectionblog/use-community-queries-to-hunt-more-effectively-across-email-and-collaboration-th/4254664 | Email and collaboration community queries, ZAP, URL clicks, QR code, submission and override hunts |
| Advanced hunting updates: USB events, machine-level actions, and schema changes (Aug 2019) | https://techcommunity.microsoft.com/blog/microsoftthreatprotectionblog/advanced-hunting-updates-usb-events-machine-level-actions-and-schema-changes/824152 | Historical USB action types, USB file-copy query, schema change context |
| Introducing the UrlClickEvents table (Apr 2022) | https://techcommunity.microsoft.com/blog/microsoftthreatprotectionblog/introducing-the-urlclickevents-table-in-advanced-hunting-with-microsoft-defender/3295096 | UrlClickEvents schema, click action types, Safe Links verdict queries, email join keys |
| Using Defender for Identity data for advanced hunting queries (Jun 2021) | https://techcommunity.microsoft.com/blog/microsoft-security-blog/using-microsoft-defender-for-identity-data-to-make-powerful-advanced-hunting-que/2404305 | IdentityInfo, IdentityLogonEvents, IdentityQueryEvents, IdentityDirectoryEvents patterns and service creation |
| Hunt across cloud app activities (Nov 2020) | https://techcommunity.microsoft.com/blog/microsoftthreatprotectionblog/hunt-across-cloud-app-activities-with-microsoft-365-defender-advanced-hunting/1893857 | CloudAppEvents migration from AppFileEvents and sample cloud queries |
| CloudAppEvents includes non-Microsoft apps and new columns (Dec 2021) | https://techcommunity.microsoft.com/blog/microsoftthreatprotectionblog/cloudappevents-in-advanced-hunting-now-includes-non-microsoft-apps-and-new-data-/3036692 | Non-Microsoft SaaS coverage, AWS IAM action names, IsExternalUser, AccountType, IPCategory, IPTags, UserAgentTags, IsImpersonated |
| Surfacing more email data from Defender for Office 365 (Aug 2021) | https://techcommunity.microsoft.com/blog/microsoftthreatprotectionblog/advanced-hunting-surfacing-more-email-data-from-microsoft-defender-for-office-36/2678118 | AuthenticationDetails, attachment FileSize, ThreatTypes details, SPF and attachment hunt examples |
| Break the 30,000 rows limit with Advanced Hunting API (Jan 2025) | https://techcommunity.microsoft.com/blog/coreinfrastructureandsecurityblog/break-the-30000-rows-limit-with-advanced-hunting-api/4365565 | API pagination context from the pre-100k era; check current limits before reuse |
| Microsoft Defender for Endpoint commonly used queries and examples (Oct 2020) | https://techcommunity.microsoft.com/blog/coreinfrastructureandsecurityblog/microsoft-defender-for-endpoint-commonly-used-queries-and-examples/1795046 | Classic device, event, firewall, and logon queries with ActionType examples |
| Think before you ClickFix (Microsoft Security blog, Aug 2025) | https://www.microsoft.com/en-us/security/blog/2025/08/21/think-before-you-clickfix-analyzing-the-clickfix-social-engineering-technique | RunMRU registry hunting, msiexec and script host install lures, Defender XDR and Sentinel queries |
| Threat actors misuse OAuth applications (Microsoft Security blog, Dec 2023) | https://www.microsoft.com/en-us/security/blog/2023/12/12/threat-actors-misuse-oauth-applications-to-automate-financially-driven-attacks/ | OAuth app creation and modification, BEC mailbox reconnaissance, password spray through OAuth2 token logons, CloudAppEvents and AADSignInEventsBeta queries |
| Defenders beware: post-ransomware investigations (Microsoft Security blog, Oct 2022) | https://www.microsoft.com/en-us/security/blog/2022/10/18/defenders-beware-a-case-for-post-ransomware-investigations/ | Post-ransomware hunting: PsExec, Impacket, WMI process creation, WDigest, scheduled tasks, SSH, antivirus tampering |
| Midnight Blizzard RDP file phishing (Microsoft Security blog, Oct 2024) | https://www.microsoft.com/en-us/security/blog/2024/10/29/midnight-blizzard-conducts-large-scale-spear-phishing-campaign-using-rdp-files/ | RDP file attachment tradecraft and Outlook temporary folder artifacts used in the cyb3rmik3 query |
| Hunting and responding to QR code phishing (Tech Community, Apr 2024) | https://techcommunity.microsoft.com/blog/microsoftthreatprotectionblog/hunting-and-responding-to-qr-code-based-phishing-attacks-with-defender-for-offic/4074730 | EmailUrlInfo UrlLocation QRCode sender prevalence queries and QR phishing response guidance |

## 4. X posts

These posts were read with the fxtwitter status API and each x.com status page returned HTTP 200. They are short field notes or hunt ideas that pair with the KQL repos below.

| Post | URL | What it supports |
|---|---|---|
| @Antonlovesdnb: KQL for LOLRMM hunting | https://x.com/Antonlovesdnb/status/1840823846720385482 | externaldata against the LOLRMM catalog, RMM detection in DeviceProcessEvents; referenced by the Bert-Jan Pals RMM query |
| @d4rksystem: Cobalt Strike named pipes | https://x.com/d4rksystem/status/1357010969264873472 | Default Cobalt Strike pipe pattern MSSE-x-server and named pipe hunting in DeviceEvents |
| @rpargman: Cobalt Strike pipe patterns | https://x.com/rpargman/status/1359961601160351744 | Extended default pipe list for Cobalt Strike 4.x and named pipe detection |
| @adamtheanalyst: Telegram C2 hunt | https://x.com/adamtheanalyst/status/1592561452803829760 | Hunt binaries that call api.telegram.org, a cloud service C2 lead |
| @Kostastsale: Explorer to PowerShell to Mshta | https://x.com/Kostastsale/status/1691302618037903363 | Parent-child process tree hunting for obfuscated command execution |
| @cyb3rops: Outlook temporary folder RDP files | https://x.com/cyb3rops/status/1851880158640099675 | Regex and string patterns for RDP files opened from Outlook mail attachments |
| @1ZRR4H: Qakbot post-compromise discovery | https://x.com/1ZRR4H/status/1568395544359309312 | Concrete discovery command list: net view, arp, ipconfig, nslookup, net share, whoami, netstat |
| @ITguySoCal: OfficeHome with empty DeviceID | https://x.com/ITguySoCal/status/1743785230396514464 | IR tip on OfficeHome activity and empty DeviceId as an investigation signal |
| @malmoeb: Executables launched from Users Public | https://x.com/malmoeb/status/1617052464288763910 | Hunt launches from C:\Users\Public and other user-writable paths |
| @MsftSecIntel: Storm-0539 phishing and gift card fraud | https://x.com/MsftSecIntel/status/1735351713907773711 | Email and SMS phishing tradecraft context for retail BEC and gift card fraud hunts |
| @MsftSecIntel: Email marketing account phishing | https://x.com/MsftSecIntel/status/1374148156301004800 | Legitimate email marketing infrastructure and sender reputation context for EmailEvents hunts |
| @MsftSecIntel: DART guidance on AI-accelerated intrusions | https://x.com/MsftSecIntel/status/2132599153171517925 | Containment and recovery guidance for incidents that use AI to accelerate reconnaissance and post-compromise activity |
| @MsftSecIntel: Agentic offensive frameworks beyond ARTEX | https://x.com/MsftSecIntel/status/2135056358298828823 | Context on CyberStrikeAI and agentic offense, including scanning, credential testing, cloud assessment, web shells, and C2 |
| @ateixei: detection engineering data pipelines | https://x.com/ateixei/status/2127328914775118009 | Detection engineering context from the detect.fyi editor and author of the prevalence article |

## 5. Independent blogs and references

| Source | URL | What it supports |
|---|---|---|
| Detect FYI: Data prevalence, the game changer in threat detection and IR | https://detect.fyi/data-prevalence-the-game-changer-in-threat-detection-ir-f1162de0b6b3 | FileProfile GlobalPrevalence use, low-prevalence compound detection, DeviceImageLoadEvents template |
| Ridgeline Cyber: Detecting C2 beaconing by connection interval | https://ridgelinecyber.com/blog/detecting-c2-beaconing-connection-cadence | Serialize plus prev gap math, coefficient of variation, sample floor, DeviceNetworkEvents query |
| Ridgeline Cyber: KQL query reference | https://ridgelinecyber.com/resources/kql-reference | Large detection query set grouped by ATT&CK tactic, including device, identity, email, and cloud examples |
| Bluraven Academy: C2 beaconing with MDE aggregated report telemetry | https://academy.bluraven.io/blog/beaconing-detection-using-mde-aggregated-report-telemetry | ConnectionSuccessAggregatedReport and ConnectionFailedAggregatedReport, uniqueEventsAggregated, series analysis |
| Wizard Cyber: Hunting Sliver C2 in Defender XDR and Sentinel | https://wizardcyber.com/hunting-sliver-c2-defender-xdr-sentinel | ServiceInstalled, NamedPipeEvent, OpenProcessApiCall, DnsQueryResponse, writable-path and unsigned-process filters |
| Wizard Cyber: TrojanPony MopsStealer hunting | https://wizardcyber.com/trojanpony-fake-coding-agent-skills-mopsstealer-hunting | RegistryKeyCreated and RegistryValueSet usage, ScheduledTaskCreated, recent stealer chain hunting |
| DevSecOpsDad: End of life devices and software | https://www.hanley.cloud/2025-11-03-The-Ghosts-Hiding-in-Every-Network-End-of-Life-Devices-and-Software | DeviceTvmSoftwareInventory EndOfSupportDate query, Graph runHuntingQuery automation notes, TVM not in Sentinel |
| Thomas Naunheim: Identity security monitoring in Microsoft cloud services | https://www.cloud-architekt.net/identity-security-monitoring | Identity table roles, Entra and Defender for Identity telemetry mapping |
| Decryption Digest: Microsoft 365 Defender incident investigation guide | https://www.decryptiondigest.com/blog/microsoft-365-defender-incident-investigation-guide | Incident triage workflow, incident sections, Advanced Hunting evidence gaps, role access notes |
| Marc-Antoine Lambert: 10 useful KQL queries for IT admins | https://www.malambert.ca/en/blog/microsoft-defender-advanced-hunting-10-kql-queries-it-admin | Sensor health, exposure, ASR ActionType prefix summary, PowerShell, privileged RDP, vulnerable software, alert queries |
| KQL Query: Incident Response Part 1, IR on Microsoft Security incidents | https://kqlquery.com/posts/kql-incident-response/ | Defender incident KQL workflow: let-scoped device and window variables, next() gap timing, union of malicious activity queries, inbound connections, file analysis, Run key forensics |
| KQL Query: Incident Response Part 2, other logs | https://kqlquery.com/posts/kql-incident-response-everything-else/ | Collecting Windows Security events and other logs outside the SIEM into Azure Data Explorer for KQL analysis |
| KQL Query: Incident Response Part 3, Live Response | https://kqlquery.com/posts/leveraging-live-response/ | Live Response permissions, commands, file triage, DFIR scripts, and community scripts |
| KQL Search | https://www.kqlsearch.com | Search engine for KQL queries across Microsoft Sentinel, Defender, and Azure Monitor with table and author filters |

The detect.fyi URL returned HTTP 403 to curl on the first research attempt while the saved page still contained the article text used for the prevalence notes. It returned HTTP 200 in the final URL check.

## 6. Public KQL repositories

| Repository | URL | What it supports |
|---|---|---|
| Microsoft 365 Defender Hunting Queries (Microsoft, archived) | https://github.com/microsoft/Microsoft-365-Defender-Hunting-Queries | Official historical sample queries across campaigns, C2, credential access, email, exfiltration, persistence, ransomware, and webcasts. Archived, so table and ActionType names can be stale |
| Bert-Jan Pals Hunting Queries and Detection Rules | https://github.com/Bert-JanP/Hunting-Queries-Detection-Rules | Large active collection: beaconing, rare connections, RDP, USB, ASR, OAuth apps, vulnerability management, DFIR queries |
| johnB007 Defender_XDR | https://github.com/johnB007/Defender_XDR | DeviceEvents ActionType reference file, IOC hunts, software install and uninstall registry query, ASR analysis, KQL utility queries |
| ml58158 defender-xdr-advanced-hunting | https://github.com/ml58158/defender-xdr-advanced-hunting | Schema dataset and notes on the in-portal TableDocumentation API that exposes full ActionType enumerations |
| lawndoc AdvancedHuntingQueries | https://github.com/lawndoc/AdvancedHuntingQueries | Additional advanced hunting query collection with tenant hotlinks |
| reprise99 Sentinel-Queries | https://github.com/reprise99/Sentinel-Queries | KQL query patterns; Sentinel-first, verify table names before use in Defender XDR |
| LearningKijo KQL | https://github.com/LearningKijo/KQL | MDE, MDO, MDI, and XDR hunting queries mapped to Microsoft Security blog posts, plus KQL effective-use guides: externaldata IoCs, NRT custom detections, MFA fatigue, QR code and OAuth hunting |
| benscha KQLAdvancedHunting | https://github.com/benscha/KQLAdvancedHunting | Large modern detection pack: token and session theft, ClickFix, AI agent and MCP inventory, EWS usage, Tailscale pivoting, OAuth evaluation, stealer staging, TVM evidence, Linux and macOS hunts |
| cyb3rmik3 KQL threat hunting queries | https://github.com/cyb3rmik3/KQL-threat-hunting-queries | Threat hunting and detection queries: RMM via ProcessVersionInfoCompanyName, DNS and HTTP and SSL inspection events, RDP artifacts, WSL abuse, rclone, CVE hunts, URL redirector analysis, XSPM and MDVM queries |
| cyb3rmik3 MDE DFIR Resources | https://github.com/cyb3rmik3/MDE-DFIR-Resources | Curated DFIR resource list: Bert-Jan IR series, Live Response, KAPE with MDE, THOR Cloud, Velociraptor, KustoHawk, forensic collectors |
| cyb3rmik3 Hunting Lists | https://github.com/cyb3rmik3/Hunting-Lists | Externaldata lists used by the above queries: netcraft TLDs and RMM software catalog |

## 7. Install and uninstall command references

| Source | URL | What it supports |
|---|---|---|
| msiexec command reference | https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/msiexec | `/i` install, `/x` uninstall, `/uninstall`, `/package`, `/qn`, `/quiet` switches for ProcessCommandLine matching |
| winget uninstall | https://learn.microsoft.com/en-us/windows/package-manager/winget/uninstall | `winget uninstall` syntax, `--id`, `--silent`, `--exact` options |
| winget install | https://learn.microsoft.com/en-us/windows/package-manager/winget/install | `winget install` syntax and options for install-command queries |

## 8. Coverage notes

- Microsoft Learn documents table columns but not per-table ActionType enumerations. Its table pages state that ActionType details live in the in-portal schema reference. Verified ActionType values in `research/RESEARCH_BRIEF.md` come from official sample queries, Tech Community posts, Microsoft Security blog posts, and public query repositories.
- X posts are now included in Section 4. They were selected because they are referenced by public KQL queries or carry IR tradecraft, were read through the fxtwitter status API, and their x.com status pages returned HTTP 200.
- Several popular repositories mix Sentinel and Defender XDR syntax. Queries in LearningKijo, benscha, and cyb3rmik3 use `TimeGenerated` in Defender-labelled sections, and some use older risk columns. Re-platform them to `Timestamp` and re-check columns against `schema/xdr_tables.json`.
- The Microsoft repository is archived. Use it for query shape and join patterns, then re-check table names, columns, and ActionType values against the current schema before adapting anything.
- Preview and beta surfaces, including TVM evidence tables and Entra sign-in table names, change on a short cadence. Verify them in the tenant before turning any query into a detection.
- The externaldata CSV lists hosted in cyb3rmik3/Hunting-Lists, LearningKijo/KQL, and benscha/KQLAdvancedHunting are live raw GitHub URLs. Treat them as untrusted input for hunting only, not for custom detections, and review their contents before use.
