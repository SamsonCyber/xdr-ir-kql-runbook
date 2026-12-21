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
| Secure configuration, hardware, and certificates | `DeviceTvmSecureConfigurationAssessment`, `DeviceTvmSecureConfigurationAssessmentKB`, `DeviceTvmHardwareFirmware`, `DeviceTvmCertificateInfo`, `DeviceFileCertificateInfo` | Misconfiguration and control state, hardware and firmware components, certificate posture, and file signer trust |
| Baseline compliance | `DeviceBaselineComplianceAssessment`, `DeviceBaselineComplianceAssessmentKB`, `DeviceBaselineComplianceProfiles` | Benchmark profile posture, non-compliant controls, remediations, and exemptions |
| Software and vulnerabilities | `DeviceTvmSoftwareInventory`, `DeviceTvmSoftwareVulnerabilities`, `DeviceTvmSoftwareVulnerabilitiesKB`, `DeviceTvmSoftwareEvidenceBeta`, `DeviceTvmBrowserExtensions`, `DeviceTvmBrowserExtensionsKB` | Installed software, CVEs, EOL software, browser extensions |
| TVM information gathering | `DeviceTvmInfoGathering`, `DeviceTvmInfoGatheringKB` | Additional device fields, field catalog descriptions, and telemetry gaps |
| Email and collaboration | `EmailEvents`, `EmailAttachmentInfo`, `EmailUrlInfo`, `EmailPostDeliveryEvents`, `UrlClickEvents`, `MessageEvents`, `MessageUrlInfo`, `MessagePostDeliveryEvents`, `CallActivityEvents`, `MessageContents` | Phishing delivery, attachments, URLs, clicks, Teams threats, calls, and message content |
| Identity | `IdentityInfo`, `IdentityLogonEvents`, `IdentityDirectoryEvents`, `IdentityQueryEvents`, `IdentityEvents`, `IdentityAccountInfo` | Domain logons, directory changes, AD reconnaissance, identity events, and account posture |
| Entra ID | `AADSignInEventsBeta`, `AADSpnSignInEventsBeta`, `EntraIdSignInEvents`, `EntraIdSpnSignInEvents` | Interactive and service principal sign-ins, risk, MFA, application access, and newer Entra table variants |
| Defender response telemetry | `DisruptionAndResponseEvents` | Response history, policy enforcement, and device action telemetry |
| Cloud and SaaS | `CloudAppEvents`, `CloudAuditEvents`, `CloudDnsEvents`, `CloudKeyVaultEvents`, `CloudPolicyEnforcementEvents`, `CloudProcessEvents`, `CloudStorageAggregatedEvents`, `GraphAPIAuditEvents`, `OAuthAppInfo` | OAuth, admin actions, storage, Graph API, cloud workloads |
| Cloud workload runtime | `CloudProcessEvents`, `CloudDnsEvents`, `CloudKeyVaultEvents`, `CloudPolicyEnforcementEvents`, `CloudAuditEvents` | Cloud and container process execution, DNS queries, key vault access, policy denials, and audit activity |
| Alerts and behaviors | `AlertInfo`, `AlertEvidence`, `BehaviorInfo`, `BehaviorEntities`, `CampaignInfo` | Detection context, evidence, behavior chains, campaigns |
| Behavior, campaign, and AI agent telemetry | `BehaviorInfo`, `BehaviorEntities`, `CampaignInfo`, `AgentsInfo` | Behavior-to-entity chains, campaign attribution, and AI agent identity posture |
| Data security and malicious content | `DataSecurityBehaviors`, `DataSecurityEvents`, `FileMaliciousContentInfo` | Data security behaviors, DLP and sensitive content events, and malicious files in cloud workloads |
| Exposure | `ExposureGraphNodes`, `ExposureGraphEdges` | Asset relationships and exposure context |

Snapshot caveat: several TVM, baseline, and exposure tables (`DeviceTvmSoftwareInventory`, `DeviceTvmSoftwareVulnerabilities`, `DeviceTvmSoftwareVulnerabilitiesKB`, `DeviceTvmBrowserExtensions`, `DeviceTvmBrowserExtensionsKB`, `DeviceTvmSoftwareEvidenceBeta`, `DeviceTvmSecureConfigurationAssessmentKB`, `DeviceTvmHardwareFirmware`, `DeviceTvmCertificateInfo`, `DeviceTvmInfoGatheringKB`, `DeviceBaselineComplianceAssessment`, `DeviceBaselineComplianceAssessmentKB`, `DeviceBaselineComplianceProfiles`, `ExposureGraphNodes`, `ExposureGraphEdges`) are snapshots or catalogs without a `Timestamp` column. Anchor them on `DeviceInfo`, `DeviceTvmInfoGathering`, or another timestamped table before joining, as files 13, 14, 18, 22, and 24 do.

The library uses 25 query files with 404 standalone queries and references all 66 tables in `schema/xdr_tables.json`.

Some tables are preview or license-dependent. Verify availability in the tenant before turning a query into an operational detection.

## 2. Retention and Time

- Standard Defender XDR Advanced Hunting retention is 30 days. Longer retention requires an export pipeline or Sentinel.
- All queries filter `Timestamp` first (or `ActivityTimestamp` for call activities). The default rolling window in this library is `ago(7d)` unless a longer window is needed for persistence or cloud audit review.
- Use UTC in findings and timelines. Local time zone conversions create scope errors.
- Custom Detections manage lookback in the rule configuration. Remove hard-coded date windows before enabling a detection; no `let` declarations are used in the library.

## 3. Known Telemetry Gaps

1. **No Windows Security Event ID passthrough.** Defender XDR device tables expose normalized process, logon, file, registry, and network events, not EID 4624 or 4688. Map behavior to `DeviceProcessEvents`, `DeviceLogonEvents`, and `DeviceFileEvents` instead.
2. **Read-only access is not recorded.** `DeviceFileEvents` and `DeviceRegistryEvents` cover creation, modification, rename, deletion, and related changes. They do not show every file read or registry read. Local SACL auditing or EDR telemetry is needed for read-only proof.
3. **No byte counts in `DeviceNetworkEvents`.** The table has connection metadata, process context, IP, port, protocol, and URL, not bytes sent or received. Use endpoint or proxy telemetry for volume.
4. **HTTPS URL visibility is partial.** `RemoteUrl` often reflects the hostname or SNI, not the full path. Pair network events with proxy, firewall, or web logs when full URL proof is required.
5. **No raw email body in `EmailEvents`.** Use `EmailEvents`, `EmailUrlInfo`, `EmailAttachmentInfo`, and `EmailPostDeliveryEvents` for metadata and post-delivery actions. Retrieve messages through the mailbox or email investigation tools when content proof is needed.
6. **`DeviceEvents` ActionType values vary by tenant and license.** Common values such as Defender and ASR events are usable, but verify tenant-specific action types with a 30-day probe before relying on them in a detection.
7. **Cloud coverage depends on connectors.** `CloudAppEvents`, `CloudAuditEvents`, `GraphAPIAuditEvents`, and storage tables only contain events from connected workloads and enabled audit sources.
8. **Identity table names are changing.** Microsoft Learn currently lists both `AADSignInEventsBeta` and `EntraIdSignInEvents` (and the service principal equivalents). Confirm which names exist in the tenant. Files 01 and 20 cover both generations; the newer names may require a tenant probe.
9. **Several TVM and exposure tables are snapshots.** `DeviceTvmSoftwareInventory`, `DeviceTvmSoftwareVulnerabilities`, `DeviceTvmSoftwareVulnerabilitiesKB`, `DeviceTvmBrowserExtensions`, `DeviceTvmBrowserExtensionsKB`, `DeviceTvmSoftwareEvidenceBeta`, `DeviceTvmSecureConfigurationAssessmentKB`, `DeviceTvmHardwareFirmware`, `DeviceTvmCertificateInfo`, `ExposureGraphNodes`, and `ExposureGraphEdges` have no `Timestamp` column. Anchor them on `DeviceInfo` or another timestamped source before joining, and do not expect install chronology from inventory alone.
10. **Preview and beta tables can change.** `AADSignInEventsBeta`, some cloud tables, and exposure tables are preview or subject to schema updates. Run a 24-hour validation before production use.

## 4. Tenant Schema Probe

Run this once per month or after a service onboarding change. It shows which tables currently return events and which action types are populated.

```kql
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
| where Timestamp >= ago(30d)
| summarize Events = count(), LastSeen = max(Timestamp) by TableName
| order by Events desc
```

Probe `DeviceEvents` action types:

```kql
DeviceEvents
| where Timestamp >= ago(30d)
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
- Remove comments and ordering clauses for near-real-time rules; queries already use inline time filters and no `let` declarations.
- Keep response actions off until the rule has been tuned against real tenant data.
