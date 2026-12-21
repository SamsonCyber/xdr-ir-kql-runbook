# XDR IR KQL Research Brief

Query-builder notes for the Microsoft Defender XDR incident response library. Research date: 2026-12-21. Sources are listed in `docs/SOURCES.md`. Table and column checks use `schema/xdr_tables.json`.

House-style note: this research brief preserves source patterns as notes, and some external examples may use `let`, `materialize`, or `externaldata`. The shipped `kql/` library rewrites every query in table-first, no-let style with inline values and inline subqueries. Use the research notes for sourcing and field grounding, not as permission to reintroduce helper variables into query files.

Verification labels used here:

- VERIFIED: confirmed in a fetched Microsoft Learn page, a fetched vendor or community post, fetched public query text, or the local schema catalog.
- TENANT-PROBE: the value or column is plausible but Microsoft does not publish a complete list, so confirm it in the portal before relying on it.
- INFERRED: a query idea assembled from verified columns and patterns. It has not been run against a live tenant.

Do not treat the ActionType tables below as complete. Microsoft Learn documents table columns but points to the in-portal schema reference for ActionType details. The full enumeration is exposed in the Defender portal schema panel and by the internal `huntingService/documentation/TableDocumentation` endpoint described in the ml58158 repository.

## 1. Verified ActionType values

Values below appear in fetched official sample queries, fetched Tech Community or vendor posts, or Learn table descriptions. Casing and punctuation are copied from those sources.

| Table | Verified ActionType values | Evidence |
|---|---|---|
| DeviceEvents | AmsiScriptContent, AntivirusDetection, AntivirusScanCompleted, AntivirusScanCancelled, AntivirusTroubleshootModeEvent, AsrOfficeChildProcessAudited, AsrOfficeChildProcessBlocked, AsrExecutableEmailContentBlocked, AsrOfficeCommAppChildProcessBlocked, AsrObfuscatedScriptBlocked, AsrScriptExecutableDownloadBlocked, AsrPersistenceThroughWmiBlocked, AsrPsexecWmiChildProcessBlocked, AsrOfficeMacroWin32ApiCallsBlocked, AsrExecutableOfficeContentBlocked, AsrOfficeProcessInjectionBlocked, AsrAdobeReaderChildProcessBlocked, AsrLsassCredentialTheftBlocked, AsrUntrustedExecutableBlocked, AsrUntrustedUsbProcessBlocked, AsrRansomwareBlocked, AsrVulnerableSignedDriverBlocked, BrowserLaunchedToOpenUrl, ControlledFolderAccessViolationAudit, ControlledFolderAccessViolationBlocked, CreateRemoteThreadApiCall, DeviceBootAttestationInfo, DnsQueryResponse, ExploitGuardNetworkProtectionBlocked, FirewallInboundConnectionBlocked, FirewallInboundConnectionToAppBlocked, FirewallOutboundConnectionBlocked, LdapSearch, NamedPipeEvent, NetworkProtectionUserBypassEvent, OpenProcessApiCall, PnpDeviceConnected, PowerShellCommand, ProcessCreatedUsingWmiQuery, ScheduledTaskCreated, ServiceInstalled, ShellLinkCreateFileEvent, SmartScreenAppWarning, SmartScreenUrlWarning, SmartScreenUserOverride, TamperingAttempt, UsbDriveMounted, UserAccountCreated, FileCreated, WriteProcessMemoryApiCall | Official Microsoft sample repo, Tech Community 1795046 and 824152, Wizard Cyber Sliver post, Bert-Jan Pals repo, LearningKijo and benscha and cyb3rmik3 query repos |
| DeviceProcessEvents | ProcessCreated | Official sample repo and community queries |
| DeviceNetworkEvents | ConnectionSuccess, InboundConnectionAccepted, ListeningConnectionCreated, InboundInternetScanInspected, DnsConnectionInspected, HttpConnectionInspected, SslConnectionInspected | Official sample repo, Ridgeline beacon post, Bert-Jan Pals repo, cyb3rmik3 DNS and URL marker queries, benscha ShadowCloud query |
| DeviceNetworkEvents (aggregated) | ConnectionSuccessAggregatedReport, ConnectionFailedAggregatedReport | Bluraven post describes both; the query uses `ActionType endswith "AggregatedReport"`. Confirm availability in the tenant |
| DeviceFileEvents | FileCreated, FileRenamed, FileModified, FileDeleted | Official sample repo, Bert-Jan Pals repo, LearningKijo and benscha queries. One benscha query also uses FileRead, which conflicts with the repo telemetry note that reads are not recorded, so probe FileRead before use |
| DeviceRegistryEvents | RegistryValueSet, RegistryKeyCreated, RegistryKeyDeleted, RegistryValueDeleted, RegistryKeyRenamed | Official sample repo, johnB007 repo, Ridgeline KQL reference, Wizard Cyber TrojanPony post, LearningKijo and benscha queries |
| DeviceLogonEvents | LogonSuccess, LogonFailed | Official sample repo, Tech Community 1795046 |
| IdentityLogonEvents | LogonSuccess, LogonFailed; LogonType values include OAuth2:Token for Exchange Online OAuth password spray queries | Official sample repo, LearningKijo OAuth password spray query |
| IdentityDirectoryEvents | Group Membership changed, Account Password changed, Account Password Never Expires changed, Account Supported Encryption Types changed, Potential lateral movement path identified, SAM Account Name changed, Service creation, UserPasswordChanged, UserPasswordReset | Official sample repo, Tech Community 2404305, benscha RBCD query |
| IdentityQueryEvents | LDAP query, DNS query | Official sample repo |
| CloudAppEvents | MailItemsAccessed, AddedToGroup, Consent to application., Add application., Update application., Add service principal., Add service principal credentials., Add member to role., Add delegated permission grant., Set domain authentication., Set federation settings on domain., Update StsRefreshTokenValidFrom Timestamp., FileUploaded, private_repository_forking.enable, AttachGroupPolicy, AttachRolePolicy, AttachUserPolicy, CreatePolicy, DeleteGroupPolicy, DeletePolicy, DeleteRolePolicy, DeleteUserPolicy, DetachGroupPolicy, PutUserPolicy, PutGroupPolicy, CreatePolicyVersion, DeletePolicyVersion, DetachRolePolicy, New-InboxRule, Set-InboxRule, Enable-InboxRule, Set-Mailbox, Set-TransportRule, New-TransportRule, UpdateInboxRules, Update, ElevateAccess Microsoft.Authorization, Add app role assignment to service principal. | Official sample repo, Tech Community 1893857 and 3036692, LearningKijo OAuth, BEC, and AiTM query sets, Mango Sandstorm query |
| UrlClickEvents | ClickAllowed, ClickBlocked, UrlScanInProgress, UrlErrorPage | Tech Community 3295096 |
| CloudAuditEvents | Unknown, Create, Read, Update, Delete, Other | Learn schema description for ActionType |
| CloudPolicyEnforcementEvents | Audit, Deny, Allow | Learn schema description for ActionType |
| EmailPostDeliveryEvents | Manual remediation, Phish ZAP, Malware ZAP | Learn table page, supported event types section |
| MessagePostDeliveryEvents | Manual remediation, Phish ZAP, Malware ZAP | Learn schema description for ActionType |

Notes that matter when writing filters:

- `UsbDriveMount` is the old name. The schema changes page records the rename to `UsbDriveMounted`. Old Tech Community and blog snippets still use the pre-rename value.
- Microsoft cloud action strings in CloudAppEvents often end with a period. Copy them from a real row or from the official query text. Do not normalize punctuation.
- AWS IAM action names in CloudAppEvents are provider-native strings. The Tech Community query uses `in~` for them, which is the right choice for case-insensitive matching.
- `Asr...` values are a family. A prefix filter such as `ActionType startswith "Asr"` is a safe way to summarize ASR activity without listing every rule event. Marc-Antoine Lambert's query uses this pattern.
- `UrlClickEvents.IsClickedThrough` is typed as bool in the schema. The 2022 Tech Community sample compares it to the string `"0"`. Prefer a bool comparison or `tobool()` after validating a sample.
- `RegistryKeyDeleted`, `RegistryKeyRenamed`, `RegistryValueDeleted`, `FileDeleted`, and `UserPasswordChanged`/`UserPasswordReset` were added from fetched public query text, not from Microsoft Learn. Treat them as tenant-probe values and confirm before production use.
- `DeviceEvents.AdditionalFields` carries per-ActionType JSON. Verified keys include `DnsQueryString`, `PipeName`, `NamedPipeEnd`, `ServiceName`, `ServiceFileName`, `DriveLetter`, `IsAudit`, and `uniqueEventsAggregated` (on DeviceNetworkEvents). Parse the field with `parse_json()` and cast with `tostring()` or `toint()`.
- The `Asr*` values above are a partial list of the ASR family. Prefer `ActionType startswith "Asr"` for summaries, and use exact values only after a tenant probe returns them.
- `DnsConnectionInspected`, `HttpConnectionInspected`, and `SslConnectionInspected` are network-layer inspection events. cyb3rmik3 queries show `AdditionalFields.query`, `rcode_name`, `direction`, `method`, and `uri` as JSON keys. These are different from `DnsQueryResponse` on DeviceEvents.
- `New-InboxRule`, `Set-InboxRule`, `Set-Mailbox`, and `Set-TransportRule` are Exchange Online actions in CloudAppEvents used in BEC and AiTM query sets. `OAuth2:Token` is a `LogonType` value on IdentityLogonEvents, not an ActionType.
- `FileRead` appears in one benscha DeviceFileEvents query for RDP bitmap cache access. The repo telemetry notes state read-only access is not recorded, so treat `FileRead` as TENANT-PROBE until a returned row confirms it.
- `DeviceProcessEvents` verification can be widened with `InitiatingProcessUniqueId` and `ProcessUniqueId`; process identity should not rely on PID alone.

## 2. High-value tables and columns

### Endpoint

| Table | High-value columns | IR use |
|---|---|---|
| DeviceProcessEvents | Timestamp, DeviceId, DeviceName, ActionType, FileName, FolderPath, SHA1, SHA256, ProcessCommandLine, ProcessIntegrityLevel, ProcessTokenElevation, AccountUpn, AccountSid, ProcessUniqueId, InitiatingProcessUniqueId, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessFolderPath, InitiatingProcessParentFileName, InitiatingProcessSignerType, InitiatingProcessSignatureStatus, LogonId, LogonID, ReportId | Execution, lineage, LOLBins, install and uninstall commands, parent-child chains |
| DeviceNetworkEvents | Timestamp, DeviceId, DeviceName, ActionType, RemoteIP, RemotePort, RemoteUrl, LocalIP, LocalPort, Protocol, RemoteIPType, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine, InitiatingProcessSHA256, InitiatingProcessUniqueId, InitiatingProcessAccountUpn, ReportId | C2, beaconing, lateral movement, exfiltration destinations |
| DeviceFileEvents | Timestamp, DeviceId, DeviceName, ActionType, FileName, FolderPath, PreviousFolderPath, PreviousFileName, SHA1, SHA256, FileSize, FileOriginUrl, FileOriginReferrerUrl, FileOriginIP, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessFolderPath, RequestSourceIP, ShareName, SensitivityLabel, ReportId | Drops, downloads, archive staging, ransomware file activity, SMB writes |
| DeviceRegistryEvents | Timestamp, DeviceId, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, RegistryValueType, PreviousRegistryKey, PreviousRegistryValueData, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessFolderPath, ReportId | Run keys, services, Uninstall keys, COM hijacks, tampering |
| DeviceEvents | Timestamp, DeviceId, DeviceName, ActionType, FileName, FolderPath, RemoteIP, RemoteUrl, ProcessCommandLine, RegistryKey, RegistryValueData, AdditionalFields, InitiatingProcessFileName, InitiatingProcessParentFileName, InitiatingProcessFolderPath, InitiatingProcessAccountUpn, ReportId | ASR, Defender AV, SmartScreen, firewall, service install, named pipes, DNS, LSASS handle access, USB |
| DeviceLogonEvents | Timestamp, DeviceId, DeviceName, ActionType, LogonType, AccountName, AccountDomain, AccountSid, RemoteIP, RemoteIPType, RemotePort, RemoteDeviceName, FailureReason, IsLocalAdmin, Protocol, InitiatingProcessFileName, ReportId | Logon success and failure, RDP, lateral movement, brute force, privileged logons |
| DeviceInfo | Timestamp, DeviceId, DeviceName, PublicIP, OSPlatform, OSVersion, OSArchitecture, OnboardingStatus, SensorHealthState, IsInternetFacing, ExposureLevel, AssetValue, MachineGroup, JoinType, LoggedOnUsers, RegistryDeviceTag, ReportId | Scope, exposure, sensor health, host context |
| DeviceImageLoadEvents | Timestamp, DeviceId, DeviceName, FileName, FolderPath, SHA1, SHA256, InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessSHA256, InitiatingProcessCommandLine, ReportId | DLL sideloading, low-prevalence modules, vulnerable driver loads |
| DeviceFileCertificateInfo | Timestamp, DeviceId, DeviceName, SHA1, IsSigned, SignatureType, Signer, SignerHash, Issuer, IsTrusted, IsRootSignerMicrosoft, CertificateExpirationTime | Signer and trust checks; join on SHA1 |
| DeviceNetworkInfo | Timestamp, DeviceId, DeviceName, IPAddresses, MacAddress, ConnectedNetworks, DnsAddresses, DefaultGateways, NetworkAdapterName | Network context and asset correlation |

Lineage note from the schema and Learn: `DeviceProcessEvents` has `ProcessUniqueId` and `InitiatingProcessUniqueId`; `DeviceNetworkEvents`, `DeviceFileEvents`, and `DeviceRegistryEvents` have `InitiatingProcessUniqueId`. Use those for process lineage instead of joining on PID alone.

### Identity and Entra

| Table | High-value columns | IR use |
|---|---|---|
| IdentityInfo | AccountObjectId, AccountUpn, AccountName, AccountDisplayName, AccountSid, OnPremSid, IsAccountEnabled, IdentityEnvironment, SourceProviders, SourceProvider, RiskLevel, RiskScore, TenantMembershipType, Department, JobTitle, CriticalityLevel, TimeGenerated | Account inventory, privileged user context, hybrid identity mapping |
| IdentityLogonEvents | Timestamp, ActionType, Application, LogonType, Protocol, FailureReason, AccountName, AccountUpn, AccountSid, AccountObjectId, DeviceName, IPAddress, Port, DestinationDeviceName, DestinationIPAddress, TargetDeviceName, TargetAccountDisplayName, Location, Isp, ReportId | Domain logons, protocol abuse, failed to successful patterns, lateral movement evidence |
| IdentityDirectoryEvents | Timestamp, ActionType, Application, AccountName, AccountUpn, AccountSid, AccountObjectId, AccountDisplayName, TargetAccountUpn, TargetAccountDisplayName, TargetDeviceName, DestinationDeviceName, DestinationIPAddress, Protocol, DeviceName, IPAddress, Location, AdditionalFields, ReportId | Group changes, password changes, service creation, SAM name changes, directory tampering |
| IdentityQueryEvents | Timestamp, ActionType, Application, QueryType, QueryTarget, Query, Protocol, AccountName, AccountUpn, AccountSid, AccountObjectId, DeviceName, IPAddress, DestinationDeviceName, DestinationIPAddress, TargetDeviceName, TargetAccountDisplayName, ReportId | LDAP and DNS reconnaissance, domain enumeration |
| AADSignInEventsBeta | Timestamp, Application, ApplicationId, LogonType, ErrorCode, SessionId, AccountObjectId, AccountUpn, IsExternalUser, IsGuestUser, DeviceName, EntraIdDeviceId, AadDeviceId, OSPlatform, DeviceTrustType, IsManaged, IsCompliant, AuthenticationRequirement, RiskLevelAggregated, RiskState, UserAgent, ClientAppUsed, Browser, ConditionalAccessStatus, IPAddress, Country, City | Entra interactive sign-ins, MFA facts, risk, conditional access outcomes |
| AADSpnSignInEventsBeta | Timestamp, Application, ApplicationId, IsManagedIdentity, ErrorCode, CorrelationId, ServicePrincipalName, ServicePrincipalId, ResourceDisplayName, ResourceId, IPAddress, Country, City | Service principal and managed identity sign-ins |
| EntraIdSignInEvents | Same shape as AADSignInEventsBeta; use as the successor table | Confirm whether the tenant exposes EntraIdSignInEvents or only the legacy AADSignInEventsBeta name |

Schema changes note: `AADSignInEventsBeta` and `AADSpnSignInEventsBeta` are being replaced by `EntraIdSignInEvents` and `EntraIdSpnSignInEvents`; `AadDeviceId` is being replaced by `EntraIdDeviceId`; `IdentityInfo.SourceProvider` was replaced by `IdentityEnvironment` with `SourceProviders` added. The local schema still lists some legacy columns, so check the live tenant before choosing.

### Email and collaboration

| Table | High-value columns | IR use |
|---|---|---|
| EmailEvents | Timestamp, NetworkMessageId, InternetMessageId, SenderFromAddress, SenderMailFromAddress, SenderDisplayName, SenderObjectId, SenderFromDomain, SenderIPv4, RecipientEmailAddress, RecipientObjectId, Subject, EmailDirection, DeliveryAction, DeliveryLocation, ThreatTypes, ThreatNames, DetectionMethods, ConfidenceLevel, AuthenticationDetails, AttachmentCount, UrlCount, IsFirstContact, ReportId | Campaign scope, delivery verdicts, auth failures, sender and recipient pivots |
| EmailAttachmentInfo | Timestamp, NetworkMessageId, SenderFromAddress, RecipientEmailAddress, FileName, FileType, FileExtension, SHA256, FileSize, ThreatTypes, ReportId | Attachment hashes, file types, recipient scope |
| EmailUrlInfo | Timestamp, NetworkMessageId, Url, UrlDomain, UrlLocation | URL pivots inside messages |
| EmailPostDeliveryEvents | Timestamp, NetworkMessageId, ActionType, Action, ActionResult, ActionTrigger, ApproverUpn, DeliveryLocation, RecipientEmailAddress, SenderFromAddress, EmailDirection, SourceLocation, ReportId | ZAP and manual remediation outcomes, ZAP misses |
| UrlClickEvents | Timestamp, Url, ActionType, AccountUpn, Workload, NetworkMessageId, ThreatTypes, DetectionMethods, IPAddress, IsClickedThrough, UrlChain, AppName, ReportId | Click scope after delivery, Safe Links verdicts, user clickthrough |
| MessageEvents | Timestamp, TeamsMessageId, SenderEmailAddress, RecipientDetails, GroupName, ThreadId, IsExternalThread, MessageSubject, ThreatTypes, DetectionMethods, ConfidenceLevel, DeliveryAction, DeliveryLocation, ReportId | Teams message threats |
| MessageUrlInfo | Timestamp, TeamsMessageId, Url, UrlDomain, ThreatTypes | URLs in Teams messages |
| MessagePostDeliveryEvents | Timestamp, TeamsMessageId, ActionType, Action, ActionResult, SenderEmailAddress, RecipientDetails, LatestDeliveryLocation, ReportId | Teams remediation outcomes |

EmailEvents does not expose an ActionType column. Use `DeliveryAction`, `DeliveryLocation`, `ThreatTypes`, and `DetectionMethods`. For post-delivery actions, use `EmailPostDeliveryEvents` or `MessagePostDeliveryEvents`.

### Cloud and SaaS

| Table | High-value columns | IR use |
|---|---|---|
| CloudAppEvents | Timestamp, ActionType, Application, ApplicationId, AccountObjectId, AccountDisplayName, AccountType, IsAdminOperation, IsExternalUser, IsImpersonated, IPAddress, CountryCode, City, IsAnonymousProxy, UserAgent, UserAgentTags, IPCategory, IPTags, ActivityType, ActivityObjects, ObjectName, ObjectType, ObjectId, RawEventData, OAuthAppId, AuditSource, ReportId | SaaS activity, external admins, risky IPs, OAuth consent, mailbox access, file transfer |
| CloudAuditEvents | Timestamp, DataSource, ActionType, OperationName, ResourceId, IPAddress, CountryCode, IsAnonymousProxy, UserAgent, RawEventData | Cloud control plane audit events |
| CloudStorageAggregatedEvents | Timestamp, DataSource, StorageAccount, StorageContainer, ServiceType, OperationNamesList, AccountUpn, AccountType, OperationsCount, SuccessfulOperationsCount, FailedOperationsCount, TotalResponseLength, SuccessfulReadOperations, DistinctGetOperations, AnonymousSuccessfulOperations, Md5Hashes, IPAddress, UserAgentHeader, ActionType | Storage access and anonymous or bulk download investigation |
| GraphAPIAuditEvents | Timestamp, IdentityProvider, ApplicationId, ClientRequestId, OperationId, AccountObjectId, RequestMethod, RequestUri, ResponseStatusCode, Scopes, EntityType, ServicePrincipalId, TargetWorkload, IpAddress, Location, RequestDuration | Graph API abuse and OAuth token activity |
| OAuthAppInfo | Timestamp, OAuthAppId, ServicePrincipalId, AppName, AppStatus, VerifiedPublisher, PrivilegeLevel, Permissions, ConsentedUsersCount, IsAdminConsented, AppOrigin, LastUsedTime, RiskScore, AssignedRoles | OAuth app risk, privilege, consent blast radius |

### Alerts, behaviors, exposure, and software

| Table | High-value columns | IR use |
|---|---|---|
| AlertInfo | Timestamp, AlertId, Title, Category, Severity, ServiceSource, DetectionSource, AttackTechniques | Alert context and technique mapping |
| AlertEvidence | Timestamp, AlertId, Title, EntityType, EvidenceRole, EvidenceDirection, FileName, FolderPath, SHA256, ThreatFamily, RemoteIP, RemoteUrl, AccountUpn, AccountSid, AccountObjectId, DeviceId, DeviceName, NetworkMessageId, EmailSubject, Application, OAuthApplicationId, ProcessCommandLine, RegistryKey, RegistryValueData, CloudResource, Severity | Evidence pivots; join to AlertInfo on AlertId |
| BehaviorInfo | Timestamp, BehaviorId, Title, Description, Categories, AttackTechniques, ServiceSource, DetectionSource, DataSources, DeviceId, AccountUpn, AccountObjectId, StartTime, EndTime, ActionType | Behavior chains and attack story enrichment |
| BehaviorEntities | Timestamp, BehaviorId, Categories, EntityType, EvidenceRole, FileName, SHA256, RemoteIP, RemoteUrl, AccountUpn, DeviceId, NetworkMessageId, Application, OAuthApplicationId, ProcessCommandLine, RegistryKey, RegistryValueData | Behavior entity pivots |
| DeviceTvmSoftwareInventory | DeviceId, DeviceName, OSPlatform, OSVersion, OSArchitecture, SoftwareVendor, SoftwareName, SoftwareVersion, EndOfSupportStatus, EndOfSupportDate, ProductCodeCpe | Current installed software, EOL and EOS hunting |
| DeviceTvmSoftwareEvidenceBeta | DeviceId, SoftwareVendor, SoftwareName, SoftwareVersion, RegistryPaths, DiskPaths, LastSeenTime | Evidence of where software lives; beta table |
| DeviceTvmSoftwareVulnerabilities | DeviceId, DeviceName, SoftwareVendor, SoftwareName, SoftwareVersion, CveId, VulnerabilitySeverityLevel, RecommendedSecurityUpdate, RecommendedSecurityUpdateId, CveTags | Per-device CVE exposure |
| DeviceTvmSoftwareVulnerabilitiesKB | CveId, CvssScore, IsExploitAvailable, VulnerabilitySeverityLevel, PublishedDate, LastModifiedTime, AffectedSoftware | CVE severity and exploit availability |
| DeviceTvmSecureConfigurationAssessment | DeviceId, DeviceName, OSPlatform, ConfigurationId, ConfigurationCategory, ConfigurationSubcategory, ConfigurationImpact, IsCompliant, IsApplicable, Context | Control posture and misconfiguration context |

TVM notes: `DeviceTvmSoftwareInventory` is a current snapshot, not an install history. It is available in Defender XDR Advanced Hunting but is not ingested into Microsoft Sentinel. Use `DeviceTvmSoftwareEvidenceBeta` for registry and disk paths, and use `DeviceRegistryEvents` or `DeviceProcessEvents` for install and uninstall chronology.

## 3. Advanced KQL toolkit for IR

These are the KQL building blocks used by the fetched IR query sets. Every column named in the examples exists in `schema/xdr_tables.json`.

| Pattern | KQL shape | Use it for | Guardrail |
|---|---|---|---|
| Scoped parameters | `let CompromisedDevice = "host"; let SearchWindow = 48h;` | Keep an IR query reusable across devices, users, and windows | Replace values at the top, not inline in every filter |
| External IOC list | `let List = externaldata(Artifact:string)[@"https://.../iocs.csv"] with (format="csv", ignoreFirstRecord=true);` | Hunt against a feed, LOLRMM catalog, TLD list, or stealer filename list | Hunting only. Review the CSV and host it on a trusted URL. Not supported in Custom Detection rules |
| Materialize reused subqueries | `let Sessions = materialize(EntraIdSignInEvents | ...);` | Reuse one expensive result in several joins or summaries | Materialize after the time filter and projection |
| Union of heterogeneous hunts | `union isfuzzy=true (ASREvents), (SmartScreenEvents), (AntivirusDetections)` | Build one timeline of multiple malicious event types on a device | Each branch must project the same columns; `isfuzzy` tolerates missing branches |
| Row-to-row gaps | `order by ... asc | serialize | extend gap = datetime_diff('second', Timestamp, prev(Timestamp))` | Beaconing, login bursts, rapid file changes | Guard the `prev()` comparison with device or destination equality |
| Next-row delta | `sort by Timestamp asc | extend deltaMs = datetime_diff('millisecond', next(Timestamp, 1), Timestamp)` | Rapid follow-on actions in an incident timeline | kqlquery IR1 uses this to time actions after initial execution |
| User agent parsing | `extend OS = tostring(parse_user_agent(UserAgent, "os").OperatingSystemFamily)` | Token theft, session hijack, unusual browser or OS pairs | Parse after the time filter; handle empty UserAgent |
| URL parsing | `extend Host = tostring(parse_url(Url).Host)` | Join email clicks to network activity, extract domains | `RemoteUrl` may hold only SNI or host data |
| CIDR checks | `ipv4_is_private(RemoteIP)`, `evaluate ipv4_lookup(CIDRASN, IPAddress, CIDR, return_unmatched=true)` | Exclude internal traffic, map IPs to ASNs | ASN lookup needs an externaldata CIDR table; keep it materialized |
| Dynamic arrays | `mv-expand RecipientDetails`, `mv-expand IPAddress = IPAddressList to typeof(string)` | Expand recipients, permissions, IP lists, activity objects | Expand after summarizing or projecting to keep row counts low |
| Dynamic bag unpack | `evaluate bag_unpack(Permissions, columnsConflict='keep_source')` | Flatten OAuth permissions or JSON bags into columns | `bag_unpack` is hunting-only in this repo standard |
| Lookup | `lookup kind=inner Indicators on NormalizedFileName` | Attach a small indicator table to a big event table | Lookup matches one key; keep indicator tables distinct |
| Join hints | `join hint.shufflekey = AccountObjectId`, `join hint.strategy = broadcast EmailUrlInfo` | High-cardinality keys; small left table with huge right table | Broadcast only when the left side is small |
| Conditional counts | `countif(ActionType == "LogonFailed")`, `dcountif(Account, ActionType == "LogonFailed")` | Failed versus successful event ratios | Name the output columns for triage |
| Time-series anomaly | `extend anomalies = series_decompose_anomalies(ConnCounts, 1.5, -1)` | Hourly beacon uniformity, volume spikes | Needs a regular time bin and enough points |
| Enrichment functions | `invoke FileProfile("SHA1", 500)`, `invoke DeviceFromIP()` | Prevalence, signer, first and last seen; local IP to device | FileProfile 1 to 1000 records per call; DeviceFromIP local IPs only |
| Column tolerance | `extend ProcessUniqueId = tostring(column_ifexists("InitiatingProcessUniqueId", ""))` | Port queries across tenants with schema drift | Do not hide a missing required column with a silent fallback |
| Scoped table search | `search in (EmailEvents, EmailAttachmentInfo, IdentityInfo) "invoice"` | Find a token without scanning every table | Scope the table list; avoid unscoped `search` and `union` |

Externaldata hunt example, adapted from the LearningKijo Mango Sandstorm query:

```kql
let MangoSandstorm = externaldata(Type:string, Artifact:string)
    [@"https://raw.githubusercontent.com/LearningKijo/KQL/main/KQL-Effective-Use/11-kql-MTDI-MangoSandstorm-IoCs.csv"]
    with (format='csv', ignorefirstrecord=true);
let Domains = materialize(MangoSandstorm | where Type == "domain" | project Artifact);
let IPs = materialize(MangoSandstorm | where Type == "ip" | project Artifact);
DeviceNetworkEvents
| where Timestamp > ago(14d)
| where RemoteUrl has_any (Domains) or RemoteIP in (IPs)
| project Timestamp, DeviceId, DeviceName, ActionType, RemoteIP, RemoteUrl, RemotePort, InitiatingProcessFileName
```

Externaldata and `evaluate` are hunting-only. The repo standard's `CustomDetection-Ready` class excludes `externaldata`, `evaluate`, `join`, and `union`.

## 4. Public query patterns worth adapting

### Pattern A: Low-prevalence file enrichment with FileProfile

Learn's FileProfile page documents `GlobalPrevalence`, `GlobalFirstSeen`, `GlobalLastSeen`, signer fields, and `ProfileAvailability`. It recommends SHA1 and limits enrichment to 1 to 1000 records.

```kql
DeviceFileEvents
| where ActionType == "FileCreated" and Timestamp > ago(1d)
| project CreatedOn = Timestamp, FileName, FolderPath, SHA1
| invoke FileProfile("SHA1", 500)
| where GlobalPrevalence < 15
```

The detect.fyi prevalence pattern narrows first, enriches with `invoke FileProfile(InitiatingProcessSHA256, 100)`, then filters `where isempty(GlobalPrevalence) or GlobalPrevalence <= 2`. Pair this with a short device or DLL baseline so the rarity test is not run against the whole fleet.

### Pattern B: Beacon cadence with coefficient of variation

Ridgeline's beacon query groups successful public connections by device and destination, orders and serializes the rows, computes the gap from the previous row, then filters on connection count, mean gap, and coefficient of variation.

```kql
DeviceNetworkEvents
| where Timestamp > ago(7d)
| where ActionType == "ConnectionSuccess"
| where RemoteIPType == "Public"
| project Timestamp, DeviceId, DeviceName, RemoteIP, RemoteUrl
| order by DeviceId asc, RemoteIP asc, Timestamp asc
| serialize
| extend prevTime = iff(DeviceId == prev(DeviceId) and RemoteIP == prev(RemoteIP), prev(Timestamp), datetime(null))
| where isnotnull(prevTime)
| extend gapSeconds = datetime_diff('second', Timestamp, prevTime)
| summarize connections = count(), meanGap = avg(gapSeconds), stdevGap = stdev(gapSeconds) by DeviceId, DeviceName, RemoteIP, RemoteUrl
| extend cv = round(stdevGap / meanGap, 3)
| where connections >= 20 and meanGap >= 30 and cv < 0.1
| sort by cv asc
```

Keep the sample floor. Ridgeline notes that 20 to 30 data points is a lead threshold, not a finding, and that a seven-day window is needed for slow beacons.

### Pattern C: Aggregated report telemetry for beaconing

Bluraven reports that Defender for Endpoint writes hourly `ConnectionSuccessAggregatedReport` and `ConnectionFailedAggregatedReport` events into DeviceNetworkEvents. The count per hour sits in `AdditionalFields.uniqueEventsAggregated`.

```kql
DeviceNetworkEvents
| where Timestamp > ago(3d)
| where ActionType endswith "AggregatedReport"
| where ipv4_is_private(RemoteIP) == false
| extend ConnectionCount = toint(parse_json(AdditionalFields).uniqueEventsAggregated)
| project Timestamp = bin(Timestamp, 1h), DeviceName, InitiatingProcessFileName, RemoteIP, ConnectionCount
```

The original post applies `series_decompose_anomalies` and `series_stats` per device, process, and IP and requires at least four uniform reports per day. Confirm that aggregated report events exist in the tenant before building on them.

### Pattern D: Install commands from process events

johnB007's msiexec download and install query filters on the installer name and a command line that pulls a remote MSI.

```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName =~ "msiexec.exe"
| where ProcessCommandLine contains "/i http" and ProcessCommandLine !has ".msi"
| project Timestamp, DeviceName, ProcessCommandLine, InitiatingProcessFileName
```

For uninstall commands, match `msiexec.exe` with `/x` or `/uninstall` in `ProcessCommandLine`, and match `winget.exe` with `uninstall`. The msiexec switch reference confirms `/i`, `/x`, `/uninstall`, `/package`, `/qn`, and `/quiet`. The winget references confirm `winget uninstall` and its `--id`, `--exact`, and `--silent` options. This second query is INFERRED and should be tuned against the tenant.

### Pattern E: Install chronology from the Uninstall registry key

johnB007's "Software Recently Installed" query watches creation of keys under the Windows Uninstall hive and filters MsiExec noise.

```kql
DeviceRegistryEvents
| where Timestamp > ago(30d)
| where ActionType == "RegistryKeyCreated"
| where RegistryKey startswith @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
| where InitiatingProcessCommandLine !startswith "MsiExec.exe -Embedding"
| where InitiatingProcessCommandLine != "msiexec.exe /V"
| extend SoftwareName = split(RegistryKey, @"\")[6]
| project Timestamp, DeviceName, ActionType, SoftwareName, RegistryKey, InitiatingProcessAccountName, InitiatingProcessCommandLine
```

The original also joins to a device target list and calls `summarize arg_max(ReportId, *) by Timestamp`, which collapses to one row per timestamp. Copy the registry logic, not that aggregation. Use `RegistryValueSet` on Uninstall keys to catch `DisplayName`, `DisplayVersion`, and `UninstallString` updates. Deletion-side ActionType values still need a tenant probe.

### Pattern F: ZAP misses joined to recipient logons

Microsoft Learn's Defender for Office 365 hunting example joins failed post-delivery actions to IdentityLogonEvents on recipient address and AccountUpn within a 24-hour window.

```kql
EmailPostDeliveryEvents
| where Timestamp > ago(7d)
| where ActionType has "ZAP" and ActionResult == "Error"
| project ZapTime = Timestamp, ActionType, NetworkMessageId, RecipientEmailAddress
| join kind=inner IdentityLogonEvents on $left.RecipientEmailAddress == $right.AccountUpn
| where Timestamp between ((ZapTime-24h) .. (ZapTime+24h))
```

The join key is the useful part: `RecipientEmailAddress` on the email side and `AccountUpn` on the identity side. The same pattern works for URL clicks and mailbox rule changes.

### Pattern G: Identity and device timeline correlation

Tech Community 2404305 shows Defender for Identity tables and a logon-to-network correlation.

```kql
IdentityLogonEvents
| where Timestamp > ago(7d)
| project LogonTime = Timestamp, DeviceName, AccountName, Application, LogonType
| join kind=inner (
    DeviceNetworkEvents
    | where Timestamp > ago(7d)
    | project NetworkConnectionTime = Timestamp, DeviceName, AccountName = InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine
) on DeviceName, AccountName
| where LogonTime - NetworkConnectionTime between (-2m .. 2m)
```

### Pattern H: Cloud external admin, risky IP, and OAuth app review

Tech Community 3036692 documents `IsExternalUser`, `AccountType`, `IPCategory`, `IPTags`, `UserAgentTags`, and `IsImpersonated` on CloudAppEvents.

```kql
CloudAppEvents
| where Timestamp > ago(7d)
| where IsExternalUser == 1 and AccountType == "Admin"
| project Timestamp, ActionType, Application, ObjectName, AccountObjectId, AccountDisplayName, IPAddress, CountryCode, IsExternalUser, AccountType

CloudAppEvents
| where Timestamp > ago(7d)
| where IPCategory == "Risky"
| project Timestamp, ActionType, Application, ObjectName, AccountObjectId, AccountDisplayName, IPAddress, CountryCode
```

The source post prints `IPCategory = "Risky"` with a single equals sign. KQL needs `==`. Join CloudAppEvents to OAuthAppInfo on `OAuthAppId` (or `OAuthApplicationId` from AlertEvidence) to pull privilege level, consent state, and publisher verification.

### Pattern I: Email click to endpoint network activity

The UrlClickEvents launch post joins clicked URLs to DeviceNetworkEvents by host and account.

```kql
UrlClickEvents
| extend Host = tostring(parse_url(Url).Host)
| join kind=inner DeviceNetworkEvents on $left.Host == $right.RemoteUrl and $left.AccountUpn == $right.InitiatingProcessAccountUpn
```

`parse_url(Url).Host` returns the host label. The network side uses `RemoteUrl`, which may hold only host or SNI data in many cases, so treat this as a lead and add timestamps and process context.

### Pattern J: End-of-support software

The DevSecOpsDad EOL query uses `EndOfSupportDate` and `DeviceName` on the snapshot inventory.

```kql
DeviceTvmSoftwareInventory
| where isnotempty(DeviceName)
| where isnotempty(EndOfSupportDate) and EndOfSupportDate <= now()
| summarize EOLSoftwareCount = count(), EOLSoftwareList = make_set(SoftwareName, 100), OldestEOLDate = min(EndOfSupportDate) by DeviceName
| order by EOLSoftwareCount desc
```

### Pattern K: RunMRU install lures

The Microsoft Security ClickFix post hunts RunMRU value writes from explorer.exe and checks value data for `powershell`, `mshta`, `curl`, `msiexec`, and related payload tokens.

```kql
DeviceRegistryEvents
| where ActionType =~ "RegistryValueSet"
| where InitiatingProcessFileName =~ "explorer.exe"
| where RegistryKey has @"\CurrentVersion\Explorer\RunMRU"
| where RegistryValueData has_any ("powershell", "mshta", "curl", "msiexec")
```

The full post also uses Unicode-script regex and token lists. Keep the query narrow and allow-list known admin RunMRU entries before promoting it to a detection.

### Pattern L: Session token theft and hijack from one SessionId

benscha's session hijack query groups Entra sign-ins by `SessionId` and flags one session that appears from multiple IPs, operating systems, or browser families in a short window. It uses `parse_user_agent()` and can enrich IPs with an ASN lookup.

```kql
let Lookback = 12h;
AADSignInEventsBeta
| where Timestamp > ago(Lookback)
| where isnotempty(SessionId)
| extend OS = tostring(parse_user_agent(UserAgent, "os").OperatingSystemFamily)
| extend Browser = tostring(parse_user_agent(UserAgent, "browser").BrowserFamily)
| summarize IPs = dcount(IPAddress), OSFamilies = dcount(OS), Browsers = dcount(Browser),
    Users = make_set(AccountUpn, 20), IPList = make_set(IPAddress, 20), UserAgents = make_set(UserAgent, 10)
    by SessionId
| where IPs > 1 and (OSFamilies > 1 or Browsers > 1)
```

The benscha version adds `hint.shufflekey=SessionId`, `materialize()`, IP-to-ASN expansion via `ipv4_lookup`, and a second pass over three days. Strip `UserAgent` values such as `node-fetch` to cut service noise. The same SessionId logic links UrlClickEvents and CloudAppEvents activity to the stolen session.

### Pattern M: Mail bombing, external Teams contact, and remote access execution

benscha chains three signals: a short inbound mail burst, a Teams message from an external domain, and a remote access tool launch. The query bins EmailEvents by 15 minutes and requires many messages from many distinct senders, then expands `MessageEvents.RecipientDetails` and pivots to DeviceProcessEvents.

```kql
let MailBurstWindow = 15m;
EmailEvents
| where Timestamp > ago(30d)
| where EmailDirection =~ "Inbound"
| summarize Burst = count(), Senders = dcount(SenderFromAddress), FloodStart = min(Timestamp)
    by UserEmail = tolower(RecipientEmailAddress), FloodBin = bin(Timestamp, MailBurstWindow)
| where Burst >= 100 and Senders >= 20
```

Use the mail bomb recipients as the pivot into MessageEvents (`SenderEmailAddress`, `RecipientDetails`) and DeviceProcessEvents for RMM binaries in the next 4 hours. The full benscha query uses 30-day lookback, 2-hour Teams window, and 4-hour endpoint window.

### Pattern N: OAuth app inventory and permission review

benscha's OAuth evaluation query expands `Permissions` and `bag_unpack()`s them, then ranks permission values by app count.

```kql
OAuthAppInfo
| where AppStatus == "Enabled"
| mv-expand Permissions
| evaluate bag_unpack(Permissions, columnsConflict='keep_source')
| summarize ArgMax = arg_max(Timestamp, *), AppCount = dcount(OAuthAppId) by PermissionValue
| order by AppCount desc
```

Join back to CloudAppEvents on `OAuthAppId` for consent and admin-consent activity, and project `AppName`, `VerifiedPublisher`, `PrivilegeLevel`, `IsAdminConsented`, `ConsentedUsersCount`, `AppOrigin`, `RiskScore`, and `AssignedRoles`. LearningKijo's OAuth query set pairs `Add application.` and `Update application.` in CloudAppEvents with risky sign-ins and `MailItemsAccessed` bursts.

### Pattern O: RMM tool detection by process version metadata

cyb3rmik3's RMM query uses `ProcessVersionInfoCompanyName` against an external RMM software list. This catches renamed RMM binaries that keep their original version metadata.

```kql
let RMM = toscalar(
    externaldata(RMMSoftware:string)[@"https://raw.githubusercontent.com/cyb3rmik3/Hunting-Lists/main/rmm-software.csv"]
    with (format="csv", ignoreFirstRecord=True)
    | where isnotempty(RMMSoftware)
    | summarize make_list(RMMSoftware));
DeviceProcessEvents
| where Timestamp > ago(7d)
| where ProcessVersionInfoCompanyName has_any (RMM)
| project Timestamp, DeviceName, FileName, FolderPath, ProcessVersionInfoCompanyName,
    ProcessVersionInfoProductName, ProcessCommandLine, AccountName, InitiatingProcessFileName
```

Complement with `ProcessVersionInfoProductName` for Rclone and installer detection, and with network and service telemetry for RMM C2 or lateral movement.

### Pattern P: DNS, HTTP, and SSL inspection events

cyb3rmik3's network-layer queries use `DnsConnectionInspected`, `HttpConnectionInspected`, and `SslConnectionInspected` on DeviceNetworkEvents and parse JSON keys from `AdditionalFields`.

```kql
DeviceNetworkEvents
| where Timestamp > ago(14d)
| where ActionType == "DnsConnectionInspected"
| extend J = todynamic(AdditionalFields)
| extend Query = tostring(J.query), Rcode = tostring(J.rcode_name), Direction = tostring(J.direction)
| where Direction == "Out"
| extend Labels = split(Query, ".")
| extend TLD = tostring(Labels[array_length(Labels) - 1])
| summarize Queries = count(), Devices = dcount(DeviceId), Sample = any(Query) by TLD
| order by Queries desc
```

The HTTP variant exposes `method` and `uri`; the SSL variant exposes certificate and SNI details. Confirm action type names and JSON keys in the tenant before relying on them.

### Pattern Q: QR code phishing with sender prevalence

LearningKijo's QR query detects QR code URLs delivered from senders not seen in the prior week.

```kql
let Prevalent = EmailEvents
| where Timestamp between (ago(7d) .. now() - 24h)
| where isnotempty(SenderFromAddress)
| summarize Total = dcount(NetworkMessageId) by SenderFromAddress
| where Total > 1
| distinct SenderFromAddress;
EmailEvents
| where Timestamp > ago(1d)
| where EmailDirection == "Inbound"
| where SenderFromAddress !in (Prevalent)
| join kind=inner EmailUrlInfo on NetworkMessageId
| where UrlLocation == "QRCode"
| distinct SenderFromAddress, Url, NetworkMessageId
```

`EmailUrlInfo.UrlLocation == "QRCode"` is the key filter. Pair with UrlClickEvents and AADSignInEventsBeta for AiTM follow-on.

### Pattern R: Incident timeline with next() and union

kqlquery IR1 scopes every query with `let CompromisedDevice` and `let SearchWindow`, unions multiple DeviceEvents families into one malicious-activity view, and uses `next(Timestamp, 1)` to measure time to the next action.

```kql
let SearchWindow = 48h;
DeviceProcessEvents
| where Timestamp > ago(SearchWindow)
| where DeviceName == "<device>"
| sort by Timestamp asc
| extend DeltaMs = datetime_diff('millisecond', next(Timestamp, 1), Timestamp)
```

Use `next()` after `sort`, not `serialize` with `prev()`, when the question is "how long until the next event on this host". Guard against cross-entity deltas by sorting and grouping within one device or user.

## 5. Common KQL pitfalls

1. ActionType enumeration is portal-side. Run a probe on the target table before using a value that is not in Section 1. Do not guess casing or punctuation.
2. Renamed and deprecated names are common in older snippets: `AppFileEvents` to `CloudAppEvents`, `DeviceAlertEvents` to `AlertInfo` plus `AlertEvidence`, `DeviceTvmSoftwareInventoryVulnerabilities` to `DeviceTvmSoftwareInventory` plus `DeviceTvmSoftwareVulnerabilities`, `UsbDriveMount` to `UsbDriveMounted`, `AADSignInEventsBeta` to `EntraIdSignInEvents`, `AadDeviceId` to `EntraIdDeviceId`, and `SourceProvider` to `IdentityEnvironment` plus `SourceProviders`.
3. The older Microsoft sample repository was archived in 2023. Directories named after older tables, such as `MiscEvents`, will not pass current schema validation. Use patterns, not table names, from it.
4. `BehaviorEntities` in the local catalog has three names with a literal HTML entity in them: `CloudPlatform&nbsp;`, `CloudResourceType&nbsp;`, and `CloudSubscriptionId&nbsp;`. Those are scrape artifacts. Verify real names in the portal before selecting them.
5. `DeviceProcessEvents` contains both `LogonId` and `LogonID` with different descriptions. `DeviceFileEvents` and `DeviceNetworkEvents` end with `LogonID`. Pick the documented column for the scenario and confirm it populates.
6. `DeviceInfo` is time-series. Use `arg_max(Timestamp, *) by DeviceId` for current host state, or the latest row inside the incident window.
7. `DeviceTvmSoftwareInventory` is a snapshot. It answers what is installed now, not how it arrived. It is not available from Microsoft Sentinel.
8. Custom detection rules: project `Timestamp` and `ReportId`, plus `DeviceId` for Defender for Endpoint tables; do not add a `Timestamp` filter that fights the service lookback; remove `let StartTime` and `order by Timestamp desc`; a rule caps at 150 alerts per run; NRT requires a single table and supported operators.
9. Result limits: 100,000 rows, 10-minute timeout, 64 MB result cap with partial results. Add `limit` or `take`, project narrowly, and count before a broad query.
10. Join behavior: the default flavor is `innerunique`, which deduplicates the left side by the join key. Use `kind=inner` when all left rows matter, put the smaller table on the left, filter time on both sides, and use `hint.shufflekey` for high-cardinality keys such as `AccountObjectId`.
11. String operators: `has` and `has_any` are for alphanumeric tokens; use `contains`, `in~`, `=~`, or `matches regex` for paths, command lines, URLs, IPs, and names with punctuation. Terms of three characters or fewer are not indexed.
12. Parsing: `parse` and `parse_json()` are cheaper than regex. `matches regex` only when a literal filter cannot express the condition. Avoid `extract()` on high-volume rows before a time filter.
13. `serialize` is required before `prev()` can reach the previous row. Guard the comparison with `iff` so a gap is never measured across two different devices or destinations.
14. `parse_json(AdditionalFields)` returns dynamic. Cast leaf values with `tostring()` or `toint()`. Missing keys yield null, so filter `isnotempty()` when a query depends on a parsed value.
15. `UrlClickEvents.IsClickedThrough` is bool in the schema. Some older samples compare it to `"0"`. Treat bool and string comparisons carefully and test one row.
16. CloudAppEvents action strings can include trailing periods and provider-native action names. `IPCategory` and `AccountType` are strings; use `==` not `=`.
17. EmailEvents has no ActionType. Filter on `DeliveryAction`, `DeliveryLocation`, `ThreatTypes`, or `DetectionMethods`. Use EmailPostDeliveryEvents for ZAP and manual remediation.
18. Telemetry gaps confirmed by the repo notes and Learn: no Windows event ID passthrough, no byte counts in DeviceNetworkEvents, partial URL visibility, and no raw email body in EmailEvents. Do not write a query that implies proof the table cannot carry.
19. `FileProfile` enriches at most 1 to 1000 records per call and may return `Missing`, `Error`, or null `GlobalPrevalence` when profile data is unavailable. Filter first, then invoke it on a bounded row set.
20. `DeviceFromIP` accepts local IP addresses, not public IPs. External IP resolution needs network and proxy telemetry.
21. Cross-domain identity joins often use `RecipientEmailAddress` on email rows and `AccountUpn` on identity rows. Check which UPN field the table exposes before joining.
22. Bool output formatting changed from numeric 1 and 0 to True and False in 2026 per the schema changes page. Update scripts and exports that parse raw values.
23. Several popular repositories mix Sentinel and Defender XDR syntax. benscha and cyb3rmik3 Defender-labelled sections sometimes use `TimeGenerated`, and older snippets across repos mix both conventions. In Defender XDR tables the column is `Timestamp`. Confirm the table and the timestamp column before copy-paste.
24. Some OAuth and AiTM queries use `RiskLevelDuringSignIn` or `RiskEventTypes` on AADSignInEventsBeta. The current schema catalog lists `RiskLevelAggregated` (0, 1, 10, 50, 100), `RiskDetails`, and `RiskState`. Verify which risk columns exist in the tenant.
25. `mvexpand` appears in older Queries; `mv-expand` is the current spelling. Use `mv-expand` in new queries.
26. `parse_user_agent()` returns a dynamic bag. Cast leaf values with `tostring()`. The one-argument form and the array form return different shapes.
27. `externaldata`, `evaluate`, `join`, and `union` take a query out of the repo's `CustomDetection-Ready` class. Keep IOC feeds and enrichment logic in hunting queries, then hand off a simplified single-table detection.
28. `DnsConnectionInspected`, `HttpConnectionInspected`, and `SslConnectionInspected` are network-layer inspection events with JSON in `AdditionalFields`. Field names differ by inspection type; parse with `todynamic()` and test one row before projecting across the fleet.
29. `CloudAppEvents.RawEventData` is a nested dynamic object whose shape changes by workload. Use `RawEventData.SessionId`, `RawEventData.OperationCount`, `RawEventData.ModifiedProperties`, or `RawEventData.Target` only after checking a sample from the workload.
30. `EmailUrlInfo.UrlLocation == "QRCode"` is the verified QR filter, and `UrlLocation` also separates body, attachment, and other URL locations. Do not assume every URL row has a body location.

## 6. 20 concrete query ideas

Every column referenced below exists in `schema/xdr_tables.json`. ActionType values are limited to Section 1 unless the row says to probe. All rows are INFERRED until run against a tenant.

| # | Query idea | Tables and logic | Gap filled |
|---|---|---|---|
| 1 | ASR audit versus block split | DeviceEvents where `ActionType startswith "Asr"`, summarize events, devices, and initiating process by ActionType and DeviceName. Split by ActionType suffix or rule family. | Shows which ASR rules are in audit versus block and which processes trigger them, without listing rule ActionTypes by hand. |
| 2 | Service installed from a writable path | DeviceEvents where `ActionType == "ServiceInstalled"`, parse `AdditionalFields.ServiceName` and `AdditionalFields.ServiceFileName`, filter paths containing Temp, ProgramData, Users Public, or AppData. Summarize by device and account. | Finds remote service creation and persistence where the service binary lives outside installed software paths. |
| 3 | Named pipe activity from unsigned processes | DeviceEvents where `ActionType == "NamedPipeEvent"`, parse `AdditionalFields.PipeName` and `AdditionalFields.NamedPipeEnd`, filter initiating processes in writable folders or with empty version company. | Surfaces C2 and lateral movement over named pipes, a channel not visible in process or network tables. |
| 4 | LSASS handle access from unexpected processes | DeviceEvents where `ActionType == "OpenProcessApiCall"` and `FileName =~ "lsass.exe"`, filter initiating process path or missing signer metadata. Project command line and AdditionalFields. | Finds credential access via process handle opens, including tools that never drop a file. |
| 5 | DNS tunnel candidate | DeviceEvents where `ActionType == "DnsQueryResponse"`, parse `AdditionalFields.DnsQueryString`, filter query length over 60, split labels to get the parent domain, summarize distinct queries and count by device, process, and parent domain. Require more than 50 distinct queries. | Detects high-variety long subdomains under one parent without relying on a domain blocklist. |
| 6 | Beacon cadence by coefficient of variation | DeviceNetworkEvents where `ActionType == "ConnectionSuccess"` and `RemoteIPType == "Public"`, serialize rows, compute gap from `prev()` per device and remote IP, summarize count, mean gap, stdev gap, and cv. Filter connections over 20, mean gap over 30 seconds, cv under 0.1. | Finds fixed-interval C2 regardless of destination reputation. |
| 7 | Hourly aggregated connection uniformity | DeviceNetworkEvents where `ActionType endswith "AggregatedReport"`, parse `AdditionalFields.uniqueEventsAggregated`, bin by hour, and use series statistics per device, process, and remote IP. Require at least four uniform hours per day. | Cheap fleet-scale beacon candidate search using aggregated report telemetry instead of raw connection rows. Probe availability first. |
| 8 | Rare public destination with first-seen time | DeviceNetworkEvents where `ActionType == "ConnectionSuccess"` and `RemoteIPType == "Public"`, summarize device count, connection count, first seen, last seen by RemoteIP and RemoteUrl. Filter device count of 1 to 3. | Ranks low-prevalence egress destinations and gives the time bounds for the follow-up timeline. |
| 9 | Remote MSI install via msiexec | DeviceProcessEvents where `FileName =~ "msiexec.exe"`, command line contains `/i http` and not `.msi`. Project parent process, account, and device. | Catches ClickFix and other remote MSI installs that use the Windows Installer binary. |
| 10 | Software removal commands | DeviceProcessEvents where `FileName =~ "msiexec.exe"` and command line has `/x` or `/uninstall`, or `FileName =~ "winget.exe"` and command line has `uninstall`. Summarize by product code or package name and account. | Answers who removed software, which is often the first question after an uninstall or a destructive cleanup. |
| 11 | Install and uninstall registry chronology | DeviceRegistryEvents where `ActionType in ("RegistryKeyCreated", "RegistryValueSet")` and `RegistryKey startswith @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"`. Extract SoftwareName and DisplayName values. Exclude MsiExec -Embedding noise. | Builds an install timeline around the incident and shows which process wrote the Uninstall keys. Probe deletion action types separately. |
| 12 | Rare installed software and EOL with evidence | DeviceTvmSoftwareInventory summarize device count per SoftwareName and version. Filter to low device counts, or `EndOfSupportDate <= now()`. Join DeviceTvmSoftwareEvidenceBeta on DeviceId, SoftwareName, and SoftwareVersion to return RegistryPaths and DiskPaths. | Connects a suspicious application name to where it lives on disk and in the registry. |
| 13 | Low-prevalence DLL load | DeviceImageLoadEvents with a short seven-day device and DLL baseline. Enrich with `invoke FileProfile(InitiatingProcessSHA256, 100)` or SHA256, then filter `GlobalPrevalence <= 2` or `isempty(GlobalPrevalence)`. | Finds DLL loads from binaries that are rare across Microsoft's global data, including userland sideloading. |
| 14 | Signed but rare process | DeviceProcessEvents summarize device count per SHA1, FileName, and signer fields. Join DeviceFileCertificateInfo on SHA1 to get Signer, IsTrusted, and IsRootSignerMicrosoft. Filter low device count and inspect signer trust. | Separates unsigned malware from rare but validly signed binaries, and finds signed binaries with a broken chain. |
| 15 | Public-IP failed then successful logons | DeviceLogonEvents where `RemoteIPType == "Public"` and `isnotempty(RemoteIP)`. Summarize counts of `LogonSuccess` and `LogonFailed` per DeviceName, RemoteIP, and AccountName. Filter failures above 10, at least one success, and multiple failed accounts. | Finds password spray and brute force that ended in a successful logon. |
| 16 | Directory reconnaissance baseline | IdentityQueryEvents where `ActionType == "LDAP query"`, summarize query count and distinct target by AccountName, DeviceName, QueryTarget, and Query. Filter sensitive targets such as Domain Admins or attribute enumeration. Compare with a 30-day baseline. | Finds AD enumeration and AS-REP or LDAP recon before credential theft. |
| 17 | Directory change and service creation watch | IdentityDirectoryEvents where `ActionType in ("Group Membership changed", "Account Password changed", "Service creation", "SAM Account Name changed")`. Summarize and show AdditionalFields for service name and service command. | Catches privilege escalation, persistence, and domain controller service abuse. |
| 18 | Phishing click to execution chain | UrlClickEvents where `ActionType == "ClickAllowed"` and `ThreatTypes has "Phish"`. Join EmailEvents and EmailPostDeliveryEvents on NetworkMessageId. Pivot the clicked URL host into DeviceNetworkEvents and DeviceProcessEvents within a short window. | Connects an allowed click to host execution and distinguishes a delivered phish from a contained one. |
| 19 | External admin and risky IP activity | CloudAppEvents where `IsExternalUser == 1 and AccountType == "Admin"`, or `IPCategory == "Risky"`. Join OAuthAppInfo on OAuthAppId to pull PrivilegeLevel, IsAdminConsented, VerifiedPublisher, and RiskScore. | Surfaces external and anonymized admin activity and links OAuth consent to app privilege. |
| 20 | Mailbox access and storage transfer burst | CloudAppEvents where `ActionType in ("MailItemsAccessed", "FileUploaded", "FileDownloaded")` (add `FileSyncDownloadedFull` after a probe). Summarize events and distinct objects per AccountObjectId, Application, IPAddress, and hour. Compare to a seven-day baseline. | Finds mailbox harvesting and cloud storage collection or exfiltration bursts. |

## 7. Full IR scenario coverage matrix

This is the coverage map for the runbook. Each row names the primary tables and a starter filter that can be turned into a Tier 1 to Tier 3 query. Rows are INFERRED from verified columns and ActionType values unless tied to a named pattern in Section 4. An empty result does not prove absence: check telemetry coverage in Section 2 and the gaps in Section 5 first.

### 7.1 Triage, scoping, and handoff

| Scenario | Primary tables | Starter filters and columns | Notes |
|---|---|---|---|
| Alert triage and evidence expansion | AlertInfo, AlertEvidence, BehaviorInfo, BehaviorEntities | Join on AlertId; filter Severity, Category, ServiceSource, DetectionSource, AttackTechniques; pivot EvidenceRole and EntityType | AlertInfo and AlertEvidence replace DeviceAlertEvents |
| Cross-domain entity timeline | DeviceProcessEvents, DeviceNetworkEvents, DeviceFileEvents, DeviceRegistryEvents, IdentityLogonEvents, EmailEvents, CloudAppEvents, UrlClickEvents | Filter one DeviceId, AccountUpn, NetworkMessageId, or IP; union or join with a common time window | Project a common shape: Timestamp, Source, Action, Entity, Detail |
| IOC sweep and prevalence | DeviceFileEvents, DeviceNetworkEvents, DeviceProcessEvents, EmailEvents, CloudAppEvents | SHA256 on files and mail attachments; RemoteIP and RemoteUrl; ProcessCommandLine; SenderFromAddress; IPAddress; join FileProfile on SHA1 or SHA256 | Prevalence decides whether a hit is an incident or a vendor binary |
| Telemetry coverage and sensor health | DeviceInfo, EmailEvents, CloudAppEvents, AADSignInEventsBeta, IdentityLogonEvents | DeviceInfo SensorHealthState, OnboardingStatus, IsInternetFacing; count rows by table and day | Run before trusting an empty hunt result |
| Evidence preservation checklist | DeviceProcessEvents, DeviceNetworkEvents, DeviceFileEvents, EmailEvents, AlertEvidence | Capture query ID, exact text, UTC window, device, user, hashes, command lines, mailbox IDs, IPs, and alert IDs | Record before isolation or remediation |

### 7.2 Initial access

| Scenario | Primary tables | Starter filters and columns | Notes |
|---|---|---|---|
| Attachment phishing | EmailEvents, EmailAttachmentInfo, EmailUrlInfo, EmailPostDeliveryEvents | DeliveryAction, DeliveryLocation, ThreatTypes, FileName, FileType, SHA256 | Pivot hash into DeviceFileEvents and DeviceProcessEvents |
| Link phishing and AiTM | UrlClickEvents, EmailEvents, EmailPostDeliveryEvents, AADSignInEventsBeta | ClickAllowed, IsClickedThrough, ThreatTypes, NetworkMessageId; SessionId, UserAgent, IPAddress, ErrorCode | Pattern F and Pattern L |
| QR code phishing | EmailEvents, EmailUrlInfo, UrlClickEvents | UrlLocation == "QRCode"; sender prevalence over prior 7 days | Pattern Q |
| BEC and mailbox compromise | EmailEvents, EmailPostDeliveryEvents, CloudAppEvents | EmailDirection Outbound, ForwardingInformation, Subject; New-InboxRule, Set-InboxRule, Set-Mailbox, Set-TransportRule, MailItemsAccessed | Pivot AccountObjectId and SessionId |
| ClickFix and fake CAPTCHA | DeviceRegistryEvents, DeviceProcessEvents, DeviceEvents | RunMRU RegistryValueSet; msiexec, mshta, powershell, curl; ProcessCommandLine | Pattern K and Microsoft Security ClickFix blog |
| USB and removable media | DeviceEvents, DeviceFileEvents, DeviceInfo | UsbDriveMounted, PnpDeviceConnected; DriveLetter from AdditionalFields; FileCreated on drive path | Pair mount time with file writes to the drive |
| Public-facing exploitation and web shell | DeviceProcessEvents, DeviceFileEvents, DeviceNetworkEvents, DeviceTvmSoftwareVulnerabilities | w3wp.exe or worker parent, cmd or powershell child, web root writes, inbound public connections, CVE rows | Preserve logs and memory before recycling app pools |
| Supply chain and trojanized installer | DeviceProcessEvents, DeviceFileEvents, DeviceImageLoadEvents, DeviceTvmSoftwareInventory | Installer SHA256 and signer, update directory writes, loader DLLs, software version outliers | Compare signed installer hash across hosts |
| Password spray, MFA fatigue, valid accounts | AADSignInEventsBeta, IdentityLogonEvents, AADSpnSignInEventsBeta | ErrorCode, AuthenticationRequirement, LogonFailed, LogonType OAuth2:Token, Application, IPAddress | Count failures per IP and account before the first success |
| OAuth consent phishing | CloudAppEvents, OAuthAppInfo | Consent to application., Add application., Update application., IsAdminConsented, PrivilegeLevel, Permissions | Join on OAuthAppId |
| Session token theft and device code follow-on | AADSignInEventsBeta, UrlClickEvents, CloudAppEvents | SessionId, UserAgent, IPAddress, RiskLevelAggregated, MailItemsAccessed, IPCategory | Pattern L; confirm device code fields in tenant |

### 7.3 Execution

| Scenario | Primary tables | Starter filters and columns | Notes |
|---|---|---|---|
| PowerShell and encoded commands | DeviceProcessEvents | FileName in~ powershell.exe or pwsh.exe; ProcessCommandLine flags -enc, -nop, -w hidden, bypass, iex, DownloadString | Read the full command line and parent |
| LOLBins and script hosts | DeviceProcessEvents | mshta, rundll32, regsvr32, wmic, certutil, bitsadmin, msbuild, wscript, cscript, SyncAppvPublishingServer | Filter parents, paths, and network follow-on |
| Office and browser child processes | DeviceProcessEvents | InitiatingProcessFileName winword, excel, outlook, browser; FileName powershell, cmd, mshta, msiexec, rundll32 | Rare child chains are the signal |
| WMI, scheduled tasks, services | DeviceEvents, DeviceProcessEvents, DeviceRegistryEvents | ProcessCreatedUsingWmiQuery, ScheduledTaskCreated, ServiceInstalled; schtasks, sc, wmic; Services ImagePath | Pattern from post-ransomware query sets |
| RMM and remote admin tools | DeviceProcessEvents, DeviceNetworkEvents | ProcessVersionInfoCompanyName or ProductName against RMM list; service install; remote tool ports | Pattern O; allow-list approved RMM |
| Install and uninstall commands | DeviceProcessEvents | msiexec /i, /x, /uninstall; winget install or uninstall; ProcessCommandLine | Pattern D |
| Container and cloud compute execution | CloudProcessEvents, CloudAppEvents, CloudAuditEvents | CloudProcessEvents process and image fields; CloudAppEvents application actions | Confirm connector coverage |

### 7.4 Persistence

| Scenario | Primary tables | Starter filters and columns | Notes |
|---|---|---|---|
| Run, RunOnce, and Startup folder | DeviceRegistryEvents, DeviceFileEvents | RegistryValueSet under CurrentVersion Run or RunOnce; FileCreated in Startup | Pattern E for install key, Pattern K for RunMRU |
| Services and drivers | DeviceRegistryEvents, DeviceEvents, DeviceImageLoadEvents | Services RegistryKey, ImagePath; ServiceInstalled; unsigned or writable-path driver load | Correlate with remote service creation |
| Scheduled tasks | DeviceEvents, DeviceProcessEvents, DeviceRegistryEvents | ScheduledTaskCreated; schtasks /create; TaskCache keys | Check task action and principal |
| WMI event subscription | DeviceEvents, DeviceRegistryEvents | ProcessCreatedUsingWmiQuery; strings __EventFilter, CommandLineEventConsumer, ActiveScriptEventConsumer | Confirm event coverage in tenant |
| Local and domain account persistence | DeviceEvents, IdentityDirectoryEvents, IdentityLogonEvents | UserAccountCreated, UserAccountAddedToLocalGroup; Group Membership changed, UserPasswordChanged | Check privileged group membership |
| Mailbox rules and forwarding | CloudAppEvents, EmailEvents | New-InboxRule, Set-InboxRule, Enable-InboxRule, Set-Mailbox, Set-TransportRule; ForwardingInformation | Preserve rule and forwarding config before deletion |
| OAuth apps and service principals | CloudAppEvents, OAuthAppInfo | Add application., Add service principal., Add service principal credentials., IsAdminConsented, AssignedRoles | Pattern N |
| Federation, domain, and SSO changes | CloudAppEvents, AADSignInEventsBeta | Set federation settings on domain., Set domain authentication.; ErrorCode, Application, ResourceDisplayName | High severity, verify admin actor |
| Linux and SSH persistence | DeviceFileEvents, DeviceProcessEvents, DeviceInfo | .ssh/authorized_keys, cron, systemd units, shell profile writes; OSPlatform | Defender for Endpoint Linux telemetry |
| Web shell persistence | DeviceFileEvents, DeviceProcessEvents | FileCreated or FileModified in web roots; w3wp or web server spawning shells | Preserve file hash and command history |

### 7.5 Privilege escalation and credential access

| Scenario | Primary tables | Starter filters and columns | Notes |
|---|---|---|---|
| LSASS and process memory access | DeviceEvents, DeviceProcessEvents, DeviceFileEvents | OpenProcessApiCall with FileName lsass.exe; CreateRemoteThreadApiCall; WriteProcessMemoryApiCall; comsvcs or procdump command lines | Preserve memory before isolation |
| SAM, NTDS, and registry hive theft | DeviceProcessEvents, DeviceFileEvents, DeviceRegistryEvents | ntdsutil, reg save, esentutl; SAM or NTDS.dit file access; registry hive writes | Look for archive staging right after |
| Kerberos and AD credential attacks | IdentityLogonEvents, IdentityQueryEvents, IdentityDirectoryEvents | Protocol, FailureReason, LDAP query targets, Service creation, Password changed events | Cross-check with AADSignInEventsBeta |
| Local admin and group changes | DeviceEvents, IdentityDirectoryEvents | UserAccountAddedToLocalGroup; Group Membership changed; DeviceInfo LoggedOnUsers | Compare with change tickets |
| ADCS and certificate abuse | DeviceFileEvents, DeviceRegistryEvents, IdentityDirectoryEvents | Certificate store writes, cert request tooling, CA and template changes | Requires AD and PKI context |
| Cloud role and privilege escalation | CloudAppEvents, AADSignInEventsBeta, AADSpnSignInEventsBeta | ElevateAccess Microsoft.Authorization; Add member to role.; Add app role assignment to service principal.; service principal sign-ins | Pattern N and Mango Sandstorm query |
| UAC bypass and token manipulation | DeviceRegistryEvents, DeviceProcessEvents | Elevated token fields ProcessTokenElevation; auto-elevate registry keys; unusual parent child | ProcessIntegrityLevel helps |
| Browser credential and cookie theft | DeviceFileEvents, DeviceProcessEvents, DeviceTvmBrowserExtensions | Login Data, Cookies, Local State file writes; browser process children; risky extensions | FileRead is TENANT-PROBE |
| Cloud secret and key access | CloudKeyVaultEvents, CloudAppEvents, GraphAPIAuditEvents | ActivityName, VaultName, AccountUpn, IPAddress, RequestUri; OAuth scopes | Check vault audit connector |

### 7.6 Defense evasion

| Scenario | Primary tables | Starter filters and columns | Notes |
|---|---|---|---|
| Defender, AV, and EDR tampering | DeviceEvents, DeviceRegistryEvents, DeviceProcessEvents | TamperingAttempt, AntivirusTroubleshootModeEvent; exclusion registry writes; Set-MpPreference command lines | Compare to approved admin activity |
| ASR, CFA, and network protection bypass | DeviceEvents | ActionType startswith Asr; ControlledFolderAccessViolationBlocked or ControlledFolderAccessViolationAudit; NetworkProtectionUserBypassEvent; ExploitGuardNetworkProtectionBlocked | Audit versus block split |
| ETW, AMSI, and logging tampering | DeviceRegistryEvents, DeviceEvents, DeviceProcessEvents | Autologger keys; AmsiScriptContent; ETW or AMSI command lines | benscha ETW autologger query |
| Event log and forensic deletion | DeviceProcessEvents, DeviceFileEvents | wevtutil or Clear-EventLog command lines; FileDeleted on log paths; Event log cleared indicators | Pair with device timeline |
| Shadow copy, backup, and recovery disable | DeviceProcessEvents, DeviceRegistryEvents | vssadmin delete shadows, wbadmin delete, bcdedit recoveryenabled no, disable system restore | Post-ransomware query sets |
| Masquerading and binary renaming | DeviceProcessEvents, DeviceFileEvents | FileName versus ProcessVersionInfoOriginalFileName and CompanyName; FileRenamed; writable path | Signer and hash checks |
| Process injection and remote thread | DeviceEvents, DeviceProcessEvents | CreateRemoteThreadApiCall, WriteProcessMemoryApiCall, OpenProcessApiCall; unusual target process | Target path and signer context |
| IFEO, COM, and CLSID hijack | DeviceRegistryEvents | RegistryKey under Image File Execution Options, CLSID, InprocServer32; RegistryKeyCreated, RegistryValueSet | Check binary path |
| Firewall, proxy, and boot tampering | DeviceProcessEvents, DeviceRegistryEvents, DeviceEvents | netsh advfirewall, netsh interface portproxy, firewall service registry; SafeBoot keys | Also check listening ports |

### 7.7 Discovery and lateral movement

| Scenario | Primary tables | Starter filters and columns | Notes |
|---|---|---|---|
| AD and LDAP reconnaissance | IdentityQueryEvents, IdentityDirectoryEvents | LDAP query, QueryTarget, Query, AccountName, DeviceName | Pattern from Tech Community 2404305 |
| Host and network discovery commands | DeviceProcessEvents | net view, arp -a, ipconfig, nslookup, net share, whoami, systeminfo, netstat, net localgroup | X post @1ZRR4H |
| Port and service scanning | DeviceNetworkEvents, DeviceLogonEvents, DeviceEvents | Same initiating process to many RemotePort; repeated failures; firewall block events | Summarize by source and target |
| RDP lateral movement | DeviceLogonEvents, DeviceNetworkEvents, DeviceProcessEvents, DeviceRegistryEvents | LogonType remote interactive; RemotePort 3389; mstsc; RDP registry changes | X post @cyb3rops RDP artifact |
| SMB and PsExec | DeviceNetworkEvents, DeviceLogonEvents, DeviceFileEvents, DeviceEvents, DeviceProcessEvents | RemotePort 445; LogonType Network; ShareName; ServiceInstalled; psexec command line | Pair file write with service install |
| WinRM, WMI, and remote service | DeviceNetworkEvents, DeviceProcessEvents, DeviceEvents | RemotePort 5985 or 5986; wmic and sc; ProcessCreatedUsingWmiQuery; wmiprvse child | Check source host logons |
| SSH, VNC, and remote tools | DeviceNetworkEvents, DeviceProcessEvents | RemotePort 22 or 5900; ssh.exe; remote admin binaries | Check external source IPs |
| RMM and tunnel pivoting | DeviceProcessEvents, DeviceNetworkEvents | ProcessVersionInfoCompanyName; tailscale, ngrok, cloudflared command lines; tunnel domains and ports | benscha Tailscale query |
| Pass-the-hash, pass-the-ticket, and token reuse | DeviceLogonEvents, IdentityLogonEvents, AADSignInEventsBeta | FailureReason, Protocol, LogonType, SessionId, IPAddress, UserAgent | Pattern L |

### 7.8 Collection, exfiltration, and C2

| Scenario | Primary tables | Starter filters and columns | Notes |
|---|---|---|---|
| Mailbox collection | CloudAppEvents, EmailEvents, OAuthAppInfo | MailItemsAccessed, RawEventData.OperationCount, SessionId, AccountObjectId, OAuthAppId | Baseline mailbox access by app |
| File staging and archive creation | DeviceFileEvents, DeviceProcessEvents | FileCreated, FileModified, FileRenamed; 7z, rar, zip command lines; staging folders | benscha stealer staging query |
| Cloud storage upload and download | CloudAppEvents, CloudStorageAggregatedEvents | FileUploaded, FileDownloaded, FileSyncDownloadedFull; OperationsCount, SuccessfulReadOperations, AnonymousSuccessfulOperations | Check container and account |
| USB exfiltration | DeviceEvents, DeviceFileEvents | UsbDriveMounted; DriveLetter; FileCreated on drive | Pair mount time with file writes |
| Email exfiltration | EmailEvents, EmailAttachmentInfo, CloudAppEvents | Outbound EmailDirection, AttachmentCount, EmailSize; FileSize; Set-TransportRule or forwarding | Check external recipients |
| Rclone and cloud sync tools | DeviceProcessEvents, DeviceNetworkEvents | ProcessVersionInfoProductName has Rclone; rclone command line; cloud storage domains | cyb3rmik3 rclone query |
| DNS and HTTP exfiltration | DeviceEvents, DeviceNetworkEvents | DnsQueryResponse; DnsConnectionInspected; HttpConnectionInspected; long or high-variety subdomains | Pattern P and DNS tunnel idea |
| Beaconing cadence | DeviceNetworkEvents | ConnectionSuccess, RemoteIPType Public; serialize gaps, coefficient of variation; AggregatedReport | Patterns B and C |
| Named pipe C2 | DeviceEvents | NamedPipeEvent; AdditionalFields PipeName and NamedPipeEnd; MSSE pattern | X posts @d4rksystem and @rpargman |
| Cloud-service C2 | DeviceNetworkEvents, DeviceProcessEvents | RemoteUrl to api.telegram.org, GitHub, Discord, webhooks, object storage; command line tokens | X post @adamtheanalyst |
| Proxy, tunnel, and Tor | DeviceNetworkEvents, DeviceProcessEvents | ssh -R, ngrok, cloudflared, proxy tools, Tor ports and domains | Check process parent and signer |

### 7.9 Impact

| Scenario | Primary tables | Starter filters and columns | Notes |
|---|---|---|---|
| Ransomware encryption and notes | DeviceFileEvents, DeviceProcessEvents | Mass FileRenamed and FileModified, ransomware extensions, note filenames, encryption tooling | Preserve ransom note and extension |
| Backup and recovery destruction | DeviceProcessEvents, DeviceRegistryEvents | vssadmin, wbadmin, bcdedit, system restore registry, backup service stops | Pattern from post-ransomware blog |
| Service and process termination | DeviceProcessEvents | net stop, sc stop, taskkill, Stop-Process, service control tools | Sequence before encryption |
| Account and identity destruction | IdentityDirectoryEvents, CloudAppEvents, IdentityLogonEvents | UserPasswordChanged, Account Password changed, disable and delete actions, mass sign-outs | Check admin actor |
| Wiper and disk encryption abuse | DeviceProcessEvents, DeviceFileEvents | manage-bde, format, cipher, diskpart, raw disk writes, mass file overwrite | Preserve disk and logs |
| Hypervisor and ESXi impact | DeviceProcessEvents, DeviceNetworkEvents, DeviceTvmSoftwareVulnerabilities | ESXi admin group creation, hypervisor CVE exploitation, vpxa and hostd activity | LearningKijo ESXi CVE queries |

### 7.10 Cloud, AI, software, and post-incident

| Scenario | Primary tables | Starter filters and columns | Notes |
|---|---|---|---|
| Cloud admin and role changes | CloudAppEvents, CloudAuditEvents, AADSpnSignInEventsBeta | IsAdminOperation, AccountType, Add member to role., ElevateAccess Microsoft.Authorization, OperationName | Verify actor and change ticket |
| OAuth app abuse | CloudAppEvents, OAuthAppInfo | Consent to application., Add application., Update application., IsAdminConsented, PrivilegeLevel, RiskScore | Pattern N |
| Graph API abuse | GraphAPIAuditEvents | AccountObjectId, ApplicationId, RequestMethod, RequestUri, Scopes, ResponseStatusCode | Check scope and volume |
| Storage, Key Vault, and container activity | CloudStorageAggregatedEvents, CloudKeyVaultEvents, CloudProcessEvents, CloudPolicyEnforcementEvents | AccountUpn, VaultName, storage account, operations count, anonymous access | Confirm connector coverage |
| AI agents, MCP servers, and Copilot | AgentsInfo, CloudAppEvents, DeviceNetworkEvents | AgentId, McpServers, ToolsAuthenticationType, Permissions, LifecycleStatus; network to MCP endpoints | benscha AI agent and MCP inventory queries |
| Software inventory and change | DeviceTvmSoftwareInventory, DeviceRegistryEvents, DeviceProcessEvents | SoftwareName, SoftwareVendor, SoftwareVersion, EndOfSupportDate; Uninstall key writes; msiexec and winget | Patterns D and E |
| Vulnerability and EOL prioritization | DeviceTvmSoftwareVulnerabilities, DeviceTvmSoftwareVulnerabilitiesKB, DeviceTvmSoftwareInventory | CveId, VulnerabilitySeverityLevel, IsExploitAvailable, CvssScore, EndOfSupportDate | Join on CveId and device |
| Browser extension risk | DeviceTvmBrowserExtensions, DeviceTvmBrowserExtensionsKB | ExtensionName, ExtensionRisk, ExtensionVendor, IsActivated; join KB on BrowserName and ExtensionId for PermissionName and PermissionRisk | Identify high-permission extensions |
| Exposure and privileged role review | ExposureGraphNodes, ExposureGraphEdges, IdentityInfo | NodeLabel, NodeName, Categories, NodeProperties; EdgeLabel; CriticalityLevel | benscha and cyb3rmik3 exposure queries |
| Containment verification | DeviceInfo, DeviceEvents, CloudAppEvents | MitigationStatus, SensorHealthState, IsolateDevice, ReleaseFromIsolation | Confirm isolation before password reset |
| Password and session reset verification | IdentityDirectoryEvents, AADSignInEventsBeta, CloudAppEvents | UserPasswordChanged, UserPasswordReset, SessionId, ErrorCode, sign-in after reset | Check for token reuse after reset |
| Detection handoff and tuning | Single-table queries from this library | Timestamp, ReportId, DeviceId, threshold filters, lookback; 7-day test before response actions | Follow the repo authoring standard |

## 8. Verified probe notes

Run these per tenant before adding new ActionType filters. Keep the window at 30 days to match normal retention.

DeviceEvents ActionType census by rarity:

```kql
DeviceEvents
| where Timestamp > ago(30d)
| summarize Events = count(), Devices = dcount(DeviceId), LastSeen = max(Timestamp) by ActionType
| order by Events asc
```

Generic per-table ActionType probe:

```kql
CloudAppEvents
| where Timestamp > ago(30d)
| summarize Events = count(), LastSeen = max(Timestamp) by ActionType
| order by Events asc
```

Repeat the generic probe for UrlClickEvents, IdentityDirectoryEvents, DeviceNetworkEvents, DeviceRegistryEvents, DeviceFileEvents, and DeviceProcessEvents.

Signer and hash probe for a candidate binary:

```kql
DeviceFileCertificateInfo
| where Timestamp > ago(30d)
| where SHA1 in~ ("<sha1>", "<sha1>")
| project Timestamp, DeviceName, SHA1, IsSigned, SignatureType, Signer, Issuer, IsTrusted, IsRootSignerMicrosoft
```

Install timeline probe for a known product:

```kql
DeviceRegistryEvents
| where Timestamp > ago(30d)
| where RegistryKey has @"\CurrentVersion\Uninstall"
| where ActionType in ("RegistryKeyCreated", "RegistryValueSet")
| extend SoftwareName = split(RegistryKey, @"\")[6]
| where SoftwareName has "<product>"
| project Timestamp, DeviceName, ActionType, SoftwareName, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName, InitiatingProcessCommandLine
```

Probe results should be recorded with the query window, table name, and tenant date. Add newly confirmed ActionType values to this brief only after they are observed in a returned row or in a fetched source.

CloudAppEvents and Exchange BEC action probe:

```kql
CloudAppEvents
| where Timestamp > ago(30d)
| where ActionType in ("New-InboxRule", "Set-InboxRule", "Enable-InboxRule", "Set-Mailbox", "Set-TransportRule", "New-TransportRule", "UpdateInboxRules", "Add application.", "Update application.", "Consent to application.", "ElevateAccess Microsoft.Authorization")
| summarize Events = count(), Accounts = dcount(AccountObjectId), LastSeen = max(Timestamp) by ActionType, Application
| order by Events desc
```

IdentityDirectoryEvents and identity logon probe:

```kql
IdentityDirectoryEvents
| where Timestamp > ago(30d)
| summarize Events = count(), Accounts = dcount(AccountObjectId), LastSeen = max(Timestamp) by ActionType
| order by Events asc

IdentityLogonEvents
| where Timestamp > ago(30d)
| summarize Events = count(), Accounts = dcount(AccountObjectId) by ActionType, LogonType, Application
| order by Events desc
```

Network inspection event probe:

```kql
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where ActionType in ("DnsConnectionInspected", "HttpConnectionInspected", "SslConnectionInspected")
| summarize Events = count(), Devices = dcount(DeviceId), LastSeen = max(Timestamp) by ActionType
| order by Events asc
```

Risk column probe for sign-in tables:

```kql
AADSignInEventsBeta
| where Timestamp > ago(7d)
| take 5
| project Timestamp, AccountUpn, ErrorCode, RiskLevelAggregated, RiskState, RiskDetails, SessionId, UserAgent, IPAddress
```
