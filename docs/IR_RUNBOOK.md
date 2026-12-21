# General Incident Response Runbook for Microsoft Defender XDR

This runbook tells an analyst how to use the KQL library in `kql/` during a real incident. It is a workflow and query-selection guide, not a replacement for legal, privacy, or executive incident command.

## 1. Operating Model

1. Confirm the trigger. Record who reported it, the time, the affected user, device, mailbox, cloud app, or alert ID.
2. Open an incident record. Capture the incident ID, analyst owner, severity, and notification list.
3. Scope first. Use device, user, mailbox, and IP pivots before containment. Attackers notice isolation and password resets.
4. Preserve volatile evidence. If a host shows credential access, C2, or fileless activity, collect memory and relevant logs before rebooting or reimaging.
5. Contain the confirmed blast radius. Disable sessions and tokens, isolate devices, block only high-confidence indicators, and remove malicious mailbox rules.
6. Hunt the full environment. Move from the vector to equivalent assets: same email campaign, same hash, same parent process, same identity, same cloud app, same vulnerability.
7. Eradicate and verify. Remove persistence, patch the entry point, rotate credentials and keys, and confirm the malicious activity is gone with fresh hunts.
8. Recover and watch. Restore from trusted backups, validate controls, and run the detection watches for at least 14 days.

## 2. Telemetry Prerequisites

The queries assume Microsoft Defender XDR Advanced Hunting tables are populated by the deployed services.

| Source | Primary tables | What it answers |
|---|---|---|
| Microsoft Defender for Endpoint | `DeviceProcessEvents`, `DeviceNetworkEvents`, `DeviceFileEvents`, `DeviceRegistryEvents`, `DeviceImageLoadEvents`, `DeviceEvents`, `DeviceLogonEvents`, `DeviceInfo` | Execution, persistence, credential access, lateral movement, C2, file drops, tampering |
| Microsoft Defender Vulnerability Management | `DeviceTvmSoftwareInventory`, `DeviceTvmSoftwareVulnerabilities`, `DeviceTvmSoftwareVulnerabilitiesKB`, `DeviceTvmBrowserExtensions`, `DeviceTvmSecureConfigurationAssessment` | Installed software, CVEs, EOL software, browser extensions, posture |
| Microsoft Defender for Office 365 | `EmailEvents`, `EmailAttachmentInfo`, `EmailUrlInfo`, `EmailPostDeliveryEvents`, `UrlClickEvents` | Phishing delivery, attachments, URLs, clicks, post-delivery actions |
| Microsoft Teams protection | `MessageEvents`, `MessageUrlInfo`, `MessagePostDeliveryEvents` | Teams message threats and links |
| Microsoft Defender for Identity | `IdentityLogonEvents`, `IdentityDirectoryEvents`, `IdentityQueryEvents`, `IdentityInfo` | Domain logons, directory changes, LDAP/AD reconnaissance, identity posture |
| Microsoft Entra ID | `AADSignInEventsBeta`, `AADSpnSignInEventsBeta` | Interactive and service principal sign-ins, risk, MFA, application access |
| Microsoft Defender for Cloud Apps | `CloudAppEvents`, `CloudAuditEvents`, `GraphAPIAuditEvents`, `CloudStorageAggregatedEvents`, `CloudKeyVaultEvents`, `CloudProcessEvents` | SaaS activity, OAuth, admin changes, cloud storage, Graph API, cloud workloads |
| Cloud workloads and exposure | `CloudProcessEvents`, `CloudDnsEvents`, `CloudKeyVaultEvents`, `CloudPolicyEnforcementEvents`, `CloudAuditEvents`, `ExposureGraphNodes`, `ExposureGraphEdges` | Cloud and container process, DNS, key vault, policy, audit, and exposure path activity |
| Behavior, data security, and agent telemetry | `BehaviorInfo`, `BehaviorEntities`, `CampaignInfo`, `AgentsInfo`, `DataSecurityBehaviors`, `DataSecurityEvents`, `FileMaliciousContentInfo`, `DeviceTvmHardwareFirmware`, `DeviceTvmCertificateInfo` | Behavior and campaign chains, AI agent identities, data security events, malicious cloud files, hardware and certificates |
| Microsoft Defender XDR alerts | `AlertInfo`, `AlertEvidence`, `BehaviorInfo`, `BehaviorEntities`, `CampaignInfo` | Alert context, evidence, behaviors, campaigns |

See `docs/XDR_TELEMETRY_AND_SCHEMA.md` for gaps and field limits.

## 3. First 15 Minutes: Triage

Run these in order and write down the answers.

| Question | Query file | First queries |
|---|---|---|
| What fired and what evidence is attached? | `17_triage_timeline_and_incident_scope_ir.kql` | `17.6`, `17.7`, `17.10` |
| Is this an identity, endpoint, email, or cloud problem? | `00_quick_simple_hunts.kql` | `0.1` to `0.12` |
| What happened on the device in the incident window? | `17_triage_timeline_and_incident_scope_ir.kql` | `17.1`, `17.3`, `17.4` |
| Which accounts and sessions are involved? | `01_identity_and_access_ir.kql`, `17_...` | `1.1` to `1.5`, `17.2` |
| Is there outbound C2 right now? | `06_command_and_control_network_ir.kql` | `6.1` to `6.6` |
| Did the attacker gain credentials or move laterally? | `04_credential_access_ir.kql`, `05_lateral_movement_and_remote_access_ir.kql` | `4.1` to `4.5`, `5.1` to `5.4` |
| Is there persistence that will survive containment? | `03_persistence_and_autoruns_ir.kql` | `3.1` to `3.6` |
| Is data leaving or being staged? | `09_exfiltration_and_data_access_ir.kql` | `9.1` to `9.5` |
| Is this a phishing or BEC incident? | `10_email_and_collaboration_ir.kql` | `10.1` to `10.6` |
| Is this a cloud or SaaS compromise? | `11_cloud_and_saas_ir.kql` | `11.1` to `11.6` |

## 4. Scope by Entity

Use the incident evidence to choose pivot keys. Do not pivot on free-text names alone.

| Entity | Pivot keys | Query files |
|---|---|---|
| Device | `DeviceId`, `DeviceName`, hostname | `17.1`, `02`, `03`, `05`, `06`, `07` |
| User | `AccountUpn`, `AccountObjectId`, `AccountSid`, `AccountName` | `17.2`, `01`, `11`, `12` |
| Mailbox or message | `NetworkMessageId`, `InternetMessageId`, `RecipientEmailAddress`, `SenderFromAddress` | `10`, `17.8` |
| File | `SHA256`, `SHA1`, `FileName`, `FolderPath` | `15`, `07`, `04` |
| Network | `RemoteIP`, `RemoteUrl`, domain, port | `06`, `15`, `05` |
| Cloud app | `ApplicationId`, `OAuthAppId`, `AccountObjectId`, `ObjectName` | `11`, `09` |
| Alert | `AlertId`, `Timestamp`, `DeviceId`, `AccountObjectId` | `17.6`, `17.7` |

## 5. Scenario Playbooks

### 5.1 Phishing, BEC, or Mailbox Compromise

1. Identify the campaign: `EmailEvents`, `EmailAttachmentInfo`, `EmailUrlInfo`, `UrlClickEvents` in `10`. Group by `NetworkMessageId`, sender, subject, URL, and attachment hash.
2. Find every recipient and every click: `10.1` to `10.4`. Pivot clicked user into `01` for sign-in activity and `11` for cloud actions.
3. Check mailbox abuse: forwarding, inbox rules, send bursts, and external reply activity in `10.5`, `10.6`, and `11`.
4. Check endpoint fallout: URL click followed by process execution in `10.11` and `16`. Hunt attachment hashes and domains with `15`.
5. Contain: remove malicious mailbox rules, revoke sessions and refresh tokens, reset credentials, quarantine the campaign, and block only confirmed indicators.
6. Hunt equivalent messages and clicks for 14 days.

### 5.2 Endpoint Malware and Command and Control

1. Establish process lineage: `02`, `17.3`, and `16.1`. Record parent, command line, hash, user, and network destination.
2. Check outbound activity: `6.1` to `6.8` for rare destinations, long-lived sessions, C2-like intervals, and process-specific egress.
3. Check payload and persistence: `7`, `3`, and `8`. Look for Temp/AppData drops, Run keys, services, scheduled tasks, and security control tampering.
4. Check credential access and lateral movement: `4.1` to `4.5`, `5.1` to `5.6`. If LSASS access is present, preserve memory before isolation and reboot.
5. Contain: isolate the device, block only high-confidence C2, revoke user sessions, and search all hosts for the same hash, parent process, and destination.
6. Eradicate: remove persistence, patch the initial vector, rotate credentials, and reimage when kernel or security control integrity is uncertain.

### 5.3 Credential Theft and Lateral Movement

1. Confirm credential access: `4.1` to `4.8` for LSASS dumps, registry hives, NTDS.dit, and credential tooling.
2. Identify stolen identity use: `01` for unusual sign-ins, MFA changes, token anomalies, and service principal use; `05` for remote logons.
3. Map lateral movement: `5.1` to `5.10` and `16.8`. Build the source-destination graph with timestamps.
4. Find persistence planted after movement: `03`, `08`, and `12`.
5. Contain: disable compromised accounts, revoke sessions and tokens, isolate reached hosts, reset privileged credentials twice where required, and rotate machine keys or service secrets exposed to the attacker.
6. Hunt for new administrative accounts, group changes, and remote access tooling.

### 5.4 Ransomware or Destructive Activity

1. Confirm destructive actions: `12.1` to `12.7` for shadow copy deletion, backup deletion, recovery disable, mass rename, and service stops.
2. Identify the entry and staging: `10`, `13`, `04`, `05`, `07`, and `09`.
3. Map the blast radius: `12.3`, `17.1`, `17.2`, and `16.10`.
4. Preserve evidence before remediation. Record encryption extension, ransom note path, and affected share paths.
5. Contain: isolate affected hosts, disable compromised accounts, block confirmed C2, and protect backups.
6. Recover: validate clean backups, rebuild where needed, reset credentials, and monitor for re-entry through the same vector.

### 5.5 Cloud and SaaS Compromise

1. Review sign-ins and risk: `1.5` to `1.12`, `AADSignInEventsBeta`, and `AADSpnSignInEventsBeta`.
2. Review OAuth and admin actions: `11.1` to `11.6` for consent grants, new apps, role assignments, MFA changes, and policy tampering.
3. Review data access and exfiltration: `09`, `11.7` to `11.10`, and `CloudStorageAggregatedEvents`.
4. Contain: revoke OAuth grants and sessions, disable compromised service principals, rotate secrets, remove malicious rules, and restrict the app.
5. Hunt for the same application ID, IP, user agent, and OAuth app across the tenant.

### 5.6 Software Inventory, Install, and Uninstall Investigation

1. Answer what is installed: `14.1` to `14.5`. Use `DeviceTvmSoftwareInventory`.
2. Answer how it arrived: `14.6` to `14.11` for `msiexec`, `winget`, `choco`, setup binaries, and install service activity. For uninstall, use `14.9` and `14.10`.
3. Find outliers: `14.2`, `14.3`, `14.12`. Rare software on one host is more interesting than ubiquitous software.
4. Correlate with vulnerable or EOL software: `14.4`, `14.5`, and `13.1`.
5. Verify the binary hash and signer before deletion. Do not remove software based on name alone.

### 5.7 IOC and Prevalence Investigation

1. Load the confirmed indicator set into `15.1` to `15.5`.
2. Check tenant prevalence before blocking: `15.6` to `15.10`. A hash on one host is an incident. A hash on 4,000 hosts is probably a signed vendor binary.
3. Pivot rare indicators into process, network, and persistence queries: `15.11` to `15.14`.
4. For any confirmed hit, pivot into `16` for the surrounding chain and `17` for the full timeline.
5. Record why an indicator is high confidence. Keep low-confidence scanner and shared-infrastructure indicators out of blocking rules.

### 5.8 Web or Public-Facing Service Exploitation

1. Identify vulnerable or internet-facing hosts: `13.1` to `13.4` and `DeviceInfo IsInternetFacing`.
2. Find exploitation behavior: `13.5` to `13.9` for web worker process children, compilers, web shells, and upload writes.
3. Check post-exploitation: `02`, `03`, `04`, `05`, and `06`.
4. Preserve logs and memory before recycling application pools or rebooting.
5. Patch the entry point, rotate secrets and machine keys, remove web shells, and hunt all equivalent hosts.

## 6. Containment and Evidence Rules

- Do not bulk-block all indicators from a feed. Block only confirmed high-confidence indicators with a known role.
- Isolate a device before resetting its user's password when the device is the likely credential theft source.
- Revoke sessions and refresh tokens, not just the password. Password reset alone does not invalidate stolen tokens.
- Collect memory before reboot on hosts with credential access, fileless execution, or kernel tampering.
- Preserve mailbox rules and forwarding configuration before deleting them.
- Record every containment action with timestamp, actor, target, and justification.

## 7. Detection Handoff

Convert only high-signal, single-table queries into Custom Detections after at least 7 days of hunting.

1. Run the query for 7 to 14 days.
2. Record baseline volume and false positive drivers.
3. Remove comments and ordering clauses per the conversion notes; no `let` declarations are present.
4. Add exclusions for known administrative tools and test tenants.
5. Map severity and incident owner.
6. Enable response actions only after the rule has a stable false positive rate.

## 8. Evidence and Reporting

For every confirmed finding, capture:

- Query ID, exact query text, and run window.
- Timestamp in UTC.
- Entity identifiers: device, user, mailbox, IP, hash, process, alert.
- Raw command lines or field values that prove the behavior.
- Why the activity is malicious or suspicious.
- Blast radius and affected accounts or hosts.
- Containment and eradication actions.

## 9. Post-Incident Review

1. Which query found the activity first?
2. Which telemetry source was missing or delayed?
3. Which query produced noise, and what tuning is needed?
4. Which detection should become continuous?
5. Which access control, patch, or architecture change closes the root cause?
6. Update this runbook and the query library with the lesson.

## 10. Additional coverage and companion guides

Use these companion documents with this runbook:

- `docs/QUERY_EXAMPLES.md`: ten worked investigations with ordered query IDs, fields to inspect, pivot keys, and containment decision points.
- `docs/KQL_OPERATOR_CHEATSHEET.md`: KQL syntax and shaping patterns used in this library.
- `docs/TUNING_AND_FALSE_POSITIVES.md`: baseline, threshold, exclusion, and noise-control guidance.
- `docs/IOC_AND_PREVALENCE_TRADECRAFT.md`: indicator confidence, prevalence analysis, and blocking decisions.
- `docs/INCIDENT_SCENARIO_MATRIX.md`: scenario-to-query paths and pivot keys.
- `docs/CLOUD_WORKLOAD_AND_EXPOSURE_GUIDE.md`: table notes, query map, and caveats for file 18 cloud workload, exposure, behavior, data security, and AI agent queries.
- `kql/18_cloud_workload_exposure_and_behavior_ir.kql`: file 18 covers cloud workloads, the exposure graph, behavior and campaign telemetry, secure configuration, hardware and certificates, data security, malicious file content, and AI agent identities.

For cloud workload, exposure, or AI agent incidents, start with file 18 and pair it with the scenario matrix and worked examples above.
