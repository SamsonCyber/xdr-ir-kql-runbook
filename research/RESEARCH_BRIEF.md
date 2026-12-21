# XDR IR KQL Research Brief

Query-builder notes for the Microsoft Defender XDR incident response library. Research date: 2026-12-21. Sources are listed in `docs/SOURCES.md`. Table and column checks use `schema/xdr_tables.json`.

Verification labels used here:

- VERIFIED: confirmed in a fetched Microsoft Learn page, a fetched vendor or community post, fetched public query text, or the local schema catalog.
- TENANT-PROBE: the value or column is plausible but Microsoft does not publish a complete list, so confirm it in the portal before relying on it.
- INFERRED: a query idea assembled from verified columns and patterns. It has not been run against a live tenant.

Do not treat the ActionType tables below as complete. Microsoft Learn documents table columns but points to the in-portal schema reference for ActionType details. The full enumeration is exposed in the Defender portal schema panel and by the internal `huntingService/documentation/TableDocumentation` endpoint described in the ml58158 repository.

## 1. Verified ActionType values

Values below appear in fetched official sample queries, fetched Tech Community or vendor posts, or Learn table descriptions. Casing and punctuation are copied from those sources.

| Table | Verified ActionType values | Evidence |
|---|---|---|
| DeviceEvents | AmsiScriptContent, AntivirusDetection, AntivirusScanCompleted, AntivirusScanCancelled, AsrOfficeChildProcessAudited, AsrOfficeChildProcessBlocked, BrowserLaunchedToOpenUrl, DeviceBootAttestationInfo, DnsQueryResponse, ExploitGuardNetworkProtectionBlocked, FirewallInboundConnectionBlocked, FirewallInboundConnectionToAppBlocked, FirewallOutboundConnectionBlocked, NamedPipeEvent, OpenProcessApiCall, PnpDeviceConnected, PowerShellCommand, ScheduledTaskCreated, ServiceInstalled, SmartScreenAppWarning, SmartScreenUrlWarning, SmartScreenUserOverride, TamperingAttempt, UsbDriveMounted, UserAccountCreated, FileCreated | Official Microsoft sample repo, Tech Community 1795046 and 824152, Wizard Cyber Sliver post, Bert-Jan Pals repo |
| DeviceProcessEvents | ProcessCreated | Official sample repo and community queries |
| DeviceNetworkEvents | ConnectionSuccess, InboundConnectionAccepted, ListeningConnectionCreated, InboundInternetScanInspected | Official sample repo, Ridgeline beacon post, Bert-Jan Pals repo |
| DeviceNetworkEvents (aggregated) | ConnectionSuccessAggregatedReport, ConnectionFailedAggregatedReport | Bluraven post describes both; the query uses `ActionType endswith "AggregatedReport"`. Confirm availability in the tenant |
| DeviceFileEvents | FileCreated, FileRenamed, FileModified | Official sample repo, Bert-Jan Pals repo |
| DeviceRegistryEvents | RegistryValueSet, RegistryKeyCreated | Official sample repo, johnB007 repo, Ridgeline KQL reference, Wizard Cyber TrojanPony post |
| DeviceLogonEvents | LogonSuccess, LogonFailed | Official sample repo, Tech Community 1795046 |
| IdentityLogonEvents | LogonSuccess, LogonFailed | Official sample repo |
| IdentityDirectoryEvents | Group Membership changed, Account Password changed, Account Password Never Expires changed, Account Supported Encryption Types changed, Potential lateral movement path identified, SAM Account Name changed, Service creation | Official sample repo, Tech Community 2404305 |
| IdentityQueryEvents | LDAP query, DNS query | Official sample repo |
| CloudAppEvents | MailItemsAccessed, AddedToGroup, Consent to application., Add service principal credentials., Add service principal., Add member to role., Add delegated permission grant., Set domain authentication., Set federation settings on domain., Update StsRefreshTokenValidFrom Timestamp., FileUploaded, private_repository_forking.enable, AttachGroupPolicy, AttachRolePolicy, AttachUserPolicy, CreatePolicy, DeleteGroupPolicy, DeletePolicy, DeleteRolePolicy, DeleteUserPolicy, DetachGroupPolicy, PutUserPolicy, PutGroupPolicy, CreatePolicyVersion, DeletePolicyVersion, DetachRolePolicy | Official sample repo, Tech Community 1893857 and 3036692 |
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
- `FileDeleted`, `RegistryKeyDeleted`, `RegistryKeyRenamed`, and other deletion-side ActionType values are not in the verified list above. Confirm them in the portal before using them in a query or detection.
- `DeviceEvents.AdditionalFields` carries per-ActionType JSON. Verified keys include `DnsQueryString`, `PipeName`, `NamedPipeEnd`, `ServiceName`, `ServiceFileName`, `DriveLetter`, `IsAudit`, and `uniqueEventsAggregated` (on DeviceNetworkEvents). Parse the field with `parse_json()` and cast with `tostring()` or `toint()`.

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

## 7. Verified probe notes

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
