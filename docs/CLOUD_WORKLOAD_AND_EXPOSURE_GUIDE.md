# Cloud Workload and Exposure Guide

This guide documents `kql/18_cloud_workload_exposure_and_behavior_ir.kql`, the cloud workload, exposure, data security, and AI agent query file in the XDR incident response runbook. Schema references in this guide come from `schema/xdr_tables.json`; the query behavior comes from the file itself.

## What file 18 adds beyond files 06, 11, 13, and 15

File 18 does not replace the existing network, cloud app, vulnerability, or prevalence files. It adds workload-native and advanced telemetry that those files do not cover:

- File 06 (`06_command_and_control_network_ir.kql`) focuses on endpoint and network command-and-control behavior with tables such as `DeviceNetworkEvents`. File 18 adds cloud control-plane and container runtime telemetry: `CloudProcessEvents`, `CloudDnsEvents`, `CloudPolicyEnforcementEvents`, and `CloudAuditEvents`.
- File 11 (`11_cloud_and_saas_ir.kql`) focuses on cloud app and identity activity such as OAuth, Graph API, cloud app access, and key vault access. File 18 adds cloud workload process execution, cloud DNS, policy enforcement, behavior-to-entity correlation, campaign attribution, data security events, malicious file content, and agent identity posture.
- File 13 (`13_vulnerability_and_exploitation_ir.kql`) focuses on exposure, vulnerabilities, and exploitation alerts. File 18 adds secure configuration noncompliance, hardware and firmware prevalence, certificate weakness, and an exposure graph pivot over internet-facing devices.
- File 15 (`15_ioc_hunting_and_prevalence_ir.kql`) focuses on IOC sweeps and fleet prevalence. File 18 adds cloud-native, behavior, data security, agent, and exposure context that is not an IOC prevalence lookup.

In an incident, file 18 is the bridge between cloud control-plane findings, workload telemetry, posture gaps, and raw endpoint or identity telemetry.

## Table notes

Every query filters `Timestamp` on at least one timestamped table. Tables without a `Timestamp` column are never given a synthetic time filter. They are joined only after a timestamped anchor query has already reduced the time window.

| Table | Has Timestamp | Use in file 18 | Time anchor |
|---|---|---|---|
| `CloudProcessEvents` | Yes | Container and cloud workload process launches, paths, and command lines. | Direct `Timestamp` filter. |
| `CloudDnsEvents` | Yes | Cloud workload DNS queries, record types, response codes, and query bursts. | Direct `Timestamp` filter. |
| `CloudKeyVaultEvents` | Yes | Key vault secret, key, and certificate access volume and failures. | Direct `Timestamp` filter. |
| `CloudPolicyEnforcementEvents` | Yes | Cloud and Kubernetes policy denials and repeated enforcement events. | Direct `Timestamp` filter. |
| `CloudAuditEvents` | Yes | Cloud control-plane operations, proxy source, and privileged operation bursts. | Direct `Timestamp` filter. |
| `BehaviorInfo` | Yes | Behavior title, category, ATT&CK mapping, and owning device or account. | Direct `Timestamp` filter in the behavior subquery. |
| `BehaviorEntities` | Yes | Behavior entities such as files, processes, accounts, devices, and cloud resources. | Direct `Timestamp` filter in the entity subquery. |
| `AlertEvidence` | Yes | Alert process evidence for correlation with raw process telemetry. | Direct `Timestamp` filter in the alert subquery. |
| `DeviceProcessEvents` | Yes | Raw process telemetry for alert correlation. | Direct `Timestamp` filter in the process subquery. |
| `CampaignInfo` | Yes | Campaign name, type, subtype, message, and recipient records. | Direct `Timestamp` filter in the campaign subquery. |
| `EmailEvents` | Yes | Sender domain, sender IP, subject, delivery, and threat fields for campaigns. | Direct `Timestamp` filter in the email subquery. |
| `DeviceInfo` | Yes | Internet-facing device inventory, exposure level, public IP, and device role fields. | Direct `Timestamp` filter. |
| `DeviceTvmSecureConfigurationAssessment` | Yes | Noncompliant and applicable security configuration assessments. | Direct `Timestamp` filter. |
| `DeviceTvmSecureConfigurationAssessmentKB` | No | Static configuration names, categories, and risk descriptions. | Joined to assessment findings after the assessment query filters `Timestamp`. |
| `DeviceTvmInfoGathering` | Yes | Recently seen device list used as the time anchor for hardware and certificate inventory. | Direct `Timestamp` filter in the recent-device subquery. |
| `DeviceTvmHardwareFirmware` | No | Hardware and firmware component inventory for recently seen devices. | Joined to `recentDevices` derived from `DeviceTvmInfoGathering`. |
| `DeviceTvmCertificateInfo` | No | Certificate inventory for recently seen devices. | Joined to `recentDevices` derived from `DeviceTvmInfoGathering`. |
| `DataSecurityBehaviors` | Yes | Anomalous data security behavior records with policy and sensitivity context. | Direct `Timestamp` filter. |
| `DataSecurityEvents` | Yes | Risky AI usage, DLP matches, sensitive info types, and data movement events. | Direct `Timestamp` filter. |
| `FileMaliciousContentInfo` | Yes | Malicious file detections in cloud storage and collaboration workloads. | Direct `Timestamp` filter. |
| `AgentsInfo` | Yes | AI agent identity lifecycle, sharing, MCP, endpoint, tool, and permission metadata. | Direct `Timestamp` filter. |
| `ExposureGraphNodes` | No | Exposure graph node inventory and node properties. | Joined to `exposedDevices` derived from `DeviceInfo`. |
| `ExposureGraphEdges` | No | Exposure graph relationships from source nodes to target nodes. | Joined after the `DeviceInfo` anchor and node join. |

### Anchoring pattern for tables without Timestamp

The file uses three anchoring patterns:

1. `DeviceTvmSecureConfigurationAssessmentKB` is a static reference table. Query 18.16 times the assessment table first, then joins the KB by `ConfigurationId`.
2. `DeviceTvmHardwareFirmware` and `DeviceTvmCertificateInfo` are inventoried per device. Queries 18.17 and 18.18 first build `recentDevices` from `DeviceTvmInfoGathering` with a `Timestamp` filter, then join the inventory tables on `DeviceId`.
3. `ExposureGraphNodes` and `ExposureGraphEdges` are current-state snapshots. Query 18.24 first builds `exposedDevices` from `DeviceInfo` with a `Timestamp` filter and `IsInternetFacing == true`, then joins nodes by device name and edges by source node identifier.

This keeps the time boundary on timestamped telemetry while still allowing the static or snapshot tables to be used for enrichment.

## Query map

| Query | Tier | Classification | Purpose |
|---|---:|---|---|
| 18.1 | 2 | CustomDetection-Ready | Shells, downloaders, and network tools launched inside cloud workloads or containers. |
| 18.2 | 2 | CustomDetection-Ready | Cloud process launches from temporary paths or with encoded, pipe-to-shell, or permission-change command patterns. |
| 18.3 | 2 | CustomDetection-Ready | Suspicious cloud DNS query names, long encoded labels, high-risk TLDs, and tunnel-friendly record types. |
| 18.4 | 3 | Hunting-Only | Cloud DNS query bursts or NXDOMAIN-heavy behavior from one workload, container, or process. |
| 18.5 | 3 | Hunting-Only | High-volume key vault secret, key, or certificate operations by account, IP, and application. |
| 18.6 | 1 | CustomDetection-Ready | Failed key vault authentication or authorization responses. |
| 18.7 | 1 | CustomDetection-Ready | Cloud policy enforcement denials for cloud or Kubernetes resources. |
| 18.8 | 3 | Hunting-Only | Repeated policy denials or audit enforcement events per resource, namespace, and reason. |
| 18.9 | 2 | CustomDetection-Ready | Cloud audit operations originating from a known anonymous proxy address. |
| 18.10 | 3 | Hunting-Only | Burst of privileged, permission, audit, deletion, or tampering cloud audit operations from one IP. |
| 18.11 | 3 | Hunting-Only | Behavior records joined to behavior entities for full behavior-to-entity context. |
| 18.12 | 4 | Hunting-Only | Alert process evidence correlated with raw process telemetry on the same device by normalized file name within a 30 minute window. |
| 18.13 | 3 | Hunting-Only | Campaign records joined to email events for sender domain, IP, subject, and delivery attribution. |
| 18.14 | 2 | Hunting-Only | Internet-facing devices with medium or high exposure level. |
| 18.15 | 2 | CustomDetection-Ready | Applicable security configuration checks that are not compliant on devices. |
| 18.16 | 3 | Hunting-Only | Secure configuration noncompliance trend by configuration identifier with KB names. |
| 18.17 | 3 | Hunting-Only | Rare hardware or firmware component versions on recently seen devices. |
| 18.18 | 3 | Hunting-Only | Weak-signature, small-key, or soon-expiring certificates on recently seen devices. |
| 18.19 | 2 | CustomDetection-Ready | Data security behavior records flagged as anomalous. |
| 18.20 | 2 | CustomDetection-Ready | Risky AI usage or DLP matches involving sensitive content. |
| 18.21 | 1 | CustomDetection-Ready | Malicious files identified in cloud workloads with threat types, names, or detection methods. |
| 18.22 | 2 | Hunting-Only | Blocked, uninstalled, or deleted AI agent identities that remain in inventory. |
| 18.23 | 2 | Hunting-Only | Agent identities with broad sharing, MCP server configuration, or runtime endpoints. |
| 18.24 | 4 | Hunting-Only | Exposure graph pivot from internet-facing devices into connected nodes and edges. |

## How to use the file in an incident

### Basic checks first

Start with the Tier 1 and Tier 2 queries when scoping an alert:

- Tier 1 quick checks: 18.6 (key vault failures), 18.7 (policy denials), 18.21 (malicious files in cloud workloads).
- Tier 2 scoping checks: 18.1, 18.2, 18.3, 18.9, 18.14, 18.15, 18.19, 18.20, 18.22, 18.23.

These queries are single-table and suitable for fast triage or Custom Detection candidates where the classification allows it. They answer who, what, and where at the cloud workload or device level.

### Deeper pivots

Use Tier 3 and Tier 4 queries after the initial scope is known:

- Tier 3 behavioral and posture pivots: 18.4, 18.5, 18.8, 18.10, 18.11, 18.13, 18.16, 18.17, 18.18.
- Tier 4 correlation and graph pivots: 18.12 (alert to raw process telemetry) and 18.24 (internet-facing device to exposure graph).

### Suggested incident sequence

1. Identify the cloud resource, device, account, or workload from the alert.
2. Run 18.1 to 18.3 for cloud process and DNS behavior, and 18.6 to 18.10 for vault, policy, and audit tampering signals.
3. Pivot to file 11 for cloud app and identity context, and file 06 for endpoint network context.
4. Run 18.11 and 18.12 to connect behaviors and alerts to raw process or entity telemetry.
5. For exposure or posture cases, run 18.14 to 18.18 and then 18.24.
6. For data security or AI agent cases, run 18.19 to 18.23 and confirm the policy, label, sharing, and endpoint values in the tenant.

## Caveats and tenant validation

- Preview and connector dependence: Cloud workload, audit, policy, data security, malicious content, and agent tables may require specific Defender XDR connectors or preview features. Confirm each table is populated in the tenant before scheduling a query or enabling a detection.
- Dynamic field rendering: `AgentsInfo` fields such as `Permissions`, `SharedWith`, `McpServers`, `DeclaredTools`, `Endpoints`, and `DataSecurity` dynamic fields are rendered with `tostring` in queries 18.20 and 18.23. The output is JSON-like text and needs live value review before thresholds are tuned.
- Exposure graph matching: Query 18.24 joins `DeviceInfo.DeviceName` to `ExposureGraphNodes.NodeName`. Node naming can differ by connector, tenant, or resource type. Validate the match rate and add alternate identifiers if needed.
- AI agent telemetry: `AgentsInfo` lifecycle, sharing, and endpoint fields depend on agent identity telemetry being available and current. Treat missing rows as a telemetry gap, not proof of a clean estate.
- Thresholds: Threshold values in queries 18.4, 18.5, 18.8, 18.10, 18.16, 18.17, and 18.18 are starting points. Raise or lower them against tenant baselines and document the change in the query tuning line.
- Table availability: Several cloud and advanced tables are preview or connector-dependent in Defender XDR. Check `schema/xdr_tables.json` and the tenant Advanced Hunting schema before relying on a query result.
- Tenant validation: Every query was statically validated with `scripts/validate_kql.py`, which checks structure, headers, tables, and hygiene. It does not execute against live tenant data. Run each query in hunting mode over a short window before converting a CustomDetection-Ready query into a detection.
