# XDR Telemetry and Schema Notes

This repository targets Microsoft Defender XDR Advanced Hunting. The table and column catalog in `schema/xdr_tables.json` was built from Microsoft Learn's Defender XDR advanced hunting schema reference on 2026-12-21.

## 1. Table Families Used

| Family | Tables | Primary IR Questions |
|---|---|---|
| Endpoint process and ancestry | `DeviceProcessEvents` | Which binary ran, under which parent, with what command line and hash? |
| Endpoint network | `DeviceNetworkEvents` | Which process connected where, when, and for how long? |
| Endpoint file | `DeviceFileEvents` | What was created, modified, renamed, or downloaded, and from where? |
| Endpoint registry | `DeviceRegistryEvents` | What persistence or security control change was written? |
| Image loads | `DeviceImageLoadEvents` | Which DLL or driver loaded into which process? |
| Device events | `DeviceEvents` | Security control events, ASR, AMSI, exploit protection, and other action types |
| Logons | `DeviceLogonEvents` | Local, network, and remote interactive logon activity |
| Device inventory | `DeviceInfo`, `DeviceNetworkInfo` | OS, exposure, public IP, ownership, network context |
| Secure configuration, hardware, and certificates | `DeviceTvmSecureConfigurationAssessment`, `DeviceTvmSecureConfigurationAssessmentKB`, `DeviceTvmHardwareFirmware`, `DeviceTvmCertificateInfo` | Misconfiguration and control state, hardware and firmware components, and certificate posture |
| Software and vulnerabilities | `DeviceTvmSoftwareInventory`, `DeviceTvmSoftwareVulnerabilities`, `DeviceTvmSoftwareVulnerabilitiesKB`, `DeviceTvmSoftwareEvidenceBeta`, `DeviceTvmBrowserExtensions`, `DeviceTvmBrowserExtensionsKB` | Installed software, CVEs, EOL software, browser extensions |
| Email and collaboration | `EmailEvents`, `EmailAttachmentInfo`, `EmailUrlInfo`, `EmailPostDeliveryEvents`, `UrlClickEvents`, `MessageEvents`, `MessageUrlInfo`, `MessagePostDeliveryEvents` | Phishing delivery, attachments, URLs, clicks, Teams threats |
| Identity | `IdentityInfo`, `IdentityLogonEvents`, `IdentityDirectoryEvents`, `IdentityQueryEvents` | Domain logons, directory changes, AD reconnaissance, identity inventory |
| Entra ID | `AADSignInEventsBeta`, `AADSpnSignInEventsBeta`, `EntraIdSignInEvents`, `EntraIdSpnSignInEvents` | Interactive and service principal sign-ins, risk, MFA, application access |
| Cloud and SaaS | `CloudAppEvents`, `CloudAuditEvents`, `CloudDnsEvents`, `CloudKeyVaultEvents`, `CloudPolicyEnforcementEvents`, `CloudProcessEvents`, `CloudStorageAggregatedEvents`, `GraphAPIAuditEvents`, `OAuthAppInfo` | OAuth, admin actions, storage, Graph API, cloud workloads |
| Cloud workload runtime | `CloudProcessEvents`, `CloudDnsEvents`, `CloudKeyVaultEvents`, `CloudPolicyEnforcementEvents`, `CloudAuditEvents` | Cloud and container process execution, DNS queries, key vault access, policy denials, and audit activity |
| Alerts and behaviors | `AlertInfo`, `AlertEvidence`, `BehaviorInfo`, `BehaviorEntities`, `CampaignInfo` | Detection context, evidence, behavior chains, campaigns |
| Behavior, campaign, and AI agent telemetry | `BehaviorInfo`, `BehaviorEntities`, `CampaignInfo`, `AgentsInfo` | Behavior-to-entity chains, campaign attribution, and AI agent identity posture |
| Data security and malicious content | `DataSecurityBehaviors`, `DataSecurityEvents`, `FileMaliciousContentInfo` | Data security behaviors, DLP and sensitive content events, and malicious files in cloud workloads |
| Exposure | `ExposureGraphNodes`, `ExposureGraphEdges` | Asset relationships and exposure context |

Snapshot caveat: several TVM tables (`DeviceTvmSoftwareInventory`, `DeviceTvmSoftwareVulnerabilities`, `DeviceTvmSoftwareVulnerabilitiesKB`, `DeviceTvmBrowserExtensions`, `DeviceTvmBrowserExtensionsKB`, `DeviceTvmSoftwareEvidenceBeta`, `DeviceTvmSecureConfigurationAssessmentKB`, `DeviceTvmHardwareFirmware`, `DeviceTvmCertificateInfo`) and both ExposureGraph tables (`ExposureGraphNodes`, `ExposureGraphEdges`) are snapshots without a `Timestamp` column. Anchor them on `DeviceInfo` or another timestamped table before joining, as the 13, 14, and 18 queries do.

Some tables are preview or license-dependent. Verify availability in the tenant before turning a query into an operational detection.

## 2. Retention and Time

- Standard Defender XDR Advanced Hunting retention is 30 days. Longer retention requires an export pipeline or Sentinel.
- All queries filter `Timestamp` first. The default rolling window in this library is `ago(7d)` unless a longer window is needed for persistence or cloud audit review.
- Use UTC in findings and timelines. Local time zone conversions create scope errors.
- Custom Detections manage lookback in the rule configuration. Remove `let StartTime` and hard-coded date windows before enabling a detection.

## 3. Known Telemetry Gaps

1. **No Windows Security Event ID passthrough.** Defender XDR device tables expose normalized process, logon, file, registry, and network events, not EID 4624 or 4688. Map behavior to `DeviceProcessEvents`, `DeviceLogonEvents`, and `DeviceFileEvents` instead.
2. **Read-only access is not recorded.** `DeviceFileEvents` and `DeviceRegistryEvents` cover creation, modification, rename, deletion, and related changes. They do not show every file read or registry read. Local SACL auditing or EDR telemetry is needed for read-only proof.
3. **No byte counts in `DeviceNetworkEvents`.** The table has connection metadata, process context, IP, port, protocol, and URL, not bytes sent or received. Use endpoint or proxy telemetry for volume.
4. **HTTPS URL visibility is partial.** `RemoteUrl` often reflects the hostname or SNI, not the full path. Pair network events with proxy, firewall, or web logs when full URL proof is required.
5. **No raw email body in `EmailEvents`.** Use `EmailEvents`, `EmailUrlInfo`, `EmailAttachmentInfo`, and `EmailPostDeliveryEvents` for metadata and post-delivery actions. Retrieve messages through the mailbox or email investigation tools when content proof is needed.
6. **`DeviceEvents` ActionType values vary by tenant and license.** Common values such as Defender and ASR events are usable, but verify tenant-specific action types with a 30-day probe before relying on them in a detection.
7. **Cloud coverage depends on connectors.** `CloudAppEvents`, `CloudAuditEvents`, `GraphAPIAuditEvents`, and storage tables only contain events from connected workloads and enabled audit sources.
8. **Identity table names are changing.** Microsoft Learn currently lists both `AADSignInEventsBeta` and `EntraIdSignInEvents` (and the service principal equivalents). Confirm which names exist in the tenant. This library primarily uses the established `AADSignInEventsBeta` and `AADSpnSignInEventsBeta` tables.
9. **Several TVM and exposure tables are snapshots.** `DeviceTvmSoftwareInventory`, `DeviceTvmSoftwareVulnerabilities`, `DeviceTvmSoftwareVulnerabilitiesKB`, `DeviceTvmBrowserExtensions`, `DeviceTvmBrowserExtensionsKB`, `DeviceTvmSoftwareEvidenceBeta`, `DeviceTvmSecureConfigurationAssessmentKB`, `DeviceTvmHardwareFirmware`, `DeviceTvmCertificateInfo`, `ExposureGraphNodes`, and `ExposureGraphEdges` have no `Timestamp` column. Anchor them on `DeviceInfo` or another timestamped source before joining, and do not expect install chronology from inventory alone.
10. **Preview and beta tables can change.** `AADSignInEventsBeta`, some cloud tables, and exposure tables are preview or subject to schema updates. Run a 24-hour validation before production use.

## 4. Tenant Schema Probe

Run this once per month or after a service onboarding change. It shows which tables currently return events and which action types are populated.

```kql
let StartTime = ago(30d);
union withsource = TableName
    DeviceProcessEvents,
    DeviceNetworkEvents,
    DeviceFileEvents,
    DeviceRegistryEvents,
    DeviceImageLoadEvents,
    DeviceEvents,
    DeviceLogonEvents,
    EmailEvents,
    EmailUrlInfo,
    EmailAttachmentInfo,
    UrlClickEvents,
    IdentityLogonEvents,
    IdentityDirectoryEvents,
    AADSignInEventsBeta,
    CloudAppEvents,
    AlertInfo,
    AlertEvidence
| where Timestamp >= StartTime
| summarize Events = count(), LastSeen = max(Timestamp) by TableName
| order by Events desc
```

Probe `DeviceEvents` action types:

```kql
let StartTime = ago(30d);
DeviceEvents
| where Timestamp >= StartTime
| summarize Events = count(), LastSeen = max(Timestamp) by ActionType
| order by Events desc
```

## 5. Table and Column Verification

- The machine-readable schema is `schema/xdr_tables.json`.
- The source is the Microsoft Learn `advanced-hunting-schema-tables` reference and each linked table page.
- If a query fails with an invalid column error, verify the tenant schema in the Defender portal before changing the query. Do not invent a replacement column.
- When adding a query, update the schema only from a verified Microsoft Learn page or live tenant schema export.

## 6. Custom Detection Constraints

- One source table.
- No `join`, `union`, `externaldata`, or `evaluate`.
- Use explicit `where` thresholds and stable entity columns.
- Remove `let StartTime` and ordering clauses for near-real-time rules.
- Keep response actions off until the rule has been tuned against real tenant data.
