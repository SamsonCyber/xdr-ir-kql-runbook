# Incident Scenario Query Matrix

Use this matrix to move from an incident trigger to a scoped query path. Each path lists queries in the order an analyst should run them, not in file order. Query IDs map to the files in `kql/`.

Scope rules:

1. Start with the alert, message, user, device, or indicator that opened the incident.
2. Record the incident window in UTC before running broad queries.
3. Scope first. Contain only after the blast radius is mapped, except where active destructive activity requires immediate isolation.
4. Keep the runbook and this matrix current when domain files or query IDs change.

## Current file availability

All domain files named in this matrix are present, and every Query ID cited here was read from the current files. The full library now has 26 files and 421 queries and references all 66 schema tables. For the complete phase-by-phase scenario inventory, including telemetry gaps and status, use `docs/IR_SCENARIO_MASTER_LIST.md`. If a domain file changes during concurrent work, re-check the query ID before relying on this matrix.

---

## 1. Phishing, BEC, or mailbox compromise

**Ordered query path**

1. `17_triage_timeline_and_incident_scope_ir.kql` Query 17.8: email delivery, post-delivery, and click timeline for the message.
2. `10_email_and_collaboration_ir.kql` Query 10.1, Query 10.2, Query 10.3, Query 10.4, Query 10.5: high-risk attachment types, malicious attachment hashes, threat URLs, Safe Links clicks, and phishing verdicts with post-delivery actions and clicks.
3. `10_email_and_collaboration_ir.kql` Query 10.6, Query 10.7, Query 10.8, Query 10.15: first-contact senders, From and MAIL FROM domain mismatch, external reply or forwarding with weak authentication, and sender domain or IP prevalence outliers.
4. `10_email_and_collaboration_ir.kql` Query 10.9, Query 10.10, Query 10.11: inbox rule or mailbox forwarding activity, compromised account outbound send burst, and mass email to internal recipients.
5. `10_email_and_collaboration_ir.kql` Query 10.14, Query 10.16: threat URL click followed by host traffic and suspicious endpoint process, and email attachment hash observed and executed on an endpoint.
6. `16_advanced_correlation_and_anomaly_ir.kql` Query 16.5: link click followed by an endpoint process connecting to the clicked host.
7. `01_identity_and_access_ir.kql` Query 1.1, Query 1.3, Query 1.8, Query 1.13: failed sign-in spike, success after failures, MFA or authentication method changes, and suspicious OAuth consent or app registrations.
8. `11_cloud_and_saas_ir.kql` Query 11.4, Query 11.10: MFA or authentication changes and SharePoint, OneDrive, and Exchange web operations.
9. `09_exfiltration_and_data_access_ir.kql` Query 9.2, Query 9.7, Query 9.8: sensitive file paths touched, mass SharePoint, OneDrive, or Exchange access, and exfiltration tooling.
10. `02_endpoint_execution_and_process_ir.kql` Query 2.1, Query 2.26: Office spawning a shell, then the document or browser to shell to drop to egress chain.
11. `06_command_and_control_network_ir.kql` Query 6.12, Query 6.17: download or callback command lines and C2 candidate summary.
12. `10_email_and_collaboration_ir.kql` Query 10.12, Query 10.13, Query 10.17: Teams threat URLs, malicious URL context, and Teams post-delivery actions when the incident involves Teams.

**Expected evidence**

Message metadata and recipients, attachment type and hash, sender domain mismatch or first contact, URL clicks, post-delivery actions, inbox rule or forwarding changes, new sign-in geography or IP, MFA changes, endpoint process chain from the clicked host, dropped payload, and outbound C2.

**Pivot keys**

`NetworkMessageId`, `InternetMessageId`, `RecipientEmailAddress`, `SenderFromAddress`, `SenderFromDomain`, `Url`, `UrlDomain`, `AccountUpn`, `AccountObjectId`, `SessionId`, `IPAddress`, `DeviceId`, `SHA256`, `RemoteIP`, `RemoteUrl`.

**Containment checkpoint**

Preserve mailbox rules and forwarding configuration before removal. Revoke sessions and refresh tokens, reset credentials, quarantine the campaign, and isolate an endpoint only when execution or C2 is confirmed.

---

## 2. Malware or ransomware on one endpoint

**Ordered query path**

1. `17_triage_timeline_and_incident_scope_ir.kql` Query 17.1, Query 17.3: device timeline and process tree expansion.
2. `02_endpoint_execution_and_process_ir.kql` Query 2.14, Query 2.26: execution from user-writable paths and the document or browser launch to shell to drop to egress chain.
3. `07_payload_and_file_activity_ir.kql` Query 7.10, Query 7.11: dropped executable followed by execution and internet-origin download followed by execution.
4. `03_persistence_and_autoruns_ir.kql` Query 3.19, Query 3.1, Query 3.4, Query 3.6: persistence bundle per device and individual autorun, service, and task queries.
5. `04_credential_access_ir.kql` Query 4.1, Query 4.2, Query 4.3: LSASS telemetry, dump tooling, and dump file writes.
6. `06_command_and_control_network_ir.kql` Query 6.6, Query 6.17, Query 6.12: regular interval connections, C2 candidate summary, and download command lines.
7. `12_ransomware_and_destructive_ir.kql` Query 12.1, Query 12.3, Query 12.4, Query 12.11: shadow copy deletion, mass file changes, ransom note indicators, and the pre-ransomware chain.

**Expected evidence**

Parent and child process lineage, command lines, dropped file names and hashes, internet origin URL, autorun and service writes, LSASS access or dump files, C2 destinations, shadow copy deletion, mass rename activity, and ransom note names.

**Pivot keys**

`DeviceId`, `DeviceName`, `ProcessUniqueId`, `InitiatingProcessUniqueId`, `SHA256`, `LogonId`, `AccountUpn`, `RemoteIP`, `RemoteUrl`, `RegistryKey`, `FolderPath`.

**Containment checkpoint**

Isolate the host. Preserve memory before reboot when credential access, fileless execution, or kernel tampering is present. Block confirmed C2 only, protect backups, and do not delete ransom notes before collection.

---

## 3. Credential theft and lateral movement

**Ordered query path**

1. `04_credential_access_ir.kql` Query 4.1, Query 4.2, Query 4.3, Query 4.4, Query 4.5, Query 4.6: LSASS telemetry, dump tooling, dump files, hive export, NTDS.dit theft, and Mimikatz or Kerberos attack command lines.
2. `04_credential_access_ir.kql` Query 4.13, Query 4.14: credential dump followed by archive creation and archive followed by outbound connection.
3. `16_advanced_correlation_and_anomaly_ir.kql` Query 16.3: credential dumping, archive staging, and upload chain.
4. `05_lateral_movement_and_remote_access_ir.kql` Query 5.1, Query 5.2, Query 5.4, Query 5.5, Query 5.11: RDP, SMB, remote session execution, PsExec, and remote access tools.
5. `05_lateral_movement_and_remote_access_ir.kql` Query 5.15, Query 5.16: first-seen remote logon pairs and the lateral movement chain pivot.
6. `16_advanced_correlation_and_anomaly_ir.kql` Query 16.11: remote logon to process spawn to internal outbound connection.
7. `01_identity_and_access_ir.kql` Query 1.3, Query 1.8, Query 1.9: success after failures, MFA changes, and session reuse from multiple IPs.
8. `16_advanced_correlation_and_anomaly_ir.kql` Query 16.8, Query 16.9: first-seen process per device and rare parent-child pairs.

**Expected evidence**

LSASS access, dump files, registry hive exports, NTDS.dit staging, archive creation, remote logon events, PsExec or remote service artifacts, new account-to-device pairs, remote session processes, and SMB access.

**Pivot keys**

`AccountSid`, `AccountObjectId`, `AccountUpn`, `DeviceId`, `LogonId`, `RemoteIP`, `ProcessUniqueId`, `InitiatingProcessUniqueId`, `SHA256`, `FileName`, `FolderPath`.

**Containment checkpoint**

Isolate the credential theft source and reached hosts. Preserve memory on the source host. Disable compromised accounts, revoke sessions and tokens, reset privileged credentials twice where required, and rotate exposed machine or service secrets.

---

## 4. Outbound command and control or beaconing

**Ordered query path**

1. `17_triage_timeline_and_incident_scope_ir.kql` Query 17.4, Query 17.1, Query 17.3: network timeline, device timeline, and process tree.
2. `06_command_and_control_network_ir.kql` Query 6.1, Query 6.2, Query 6.3: rare remote IPs, first-seen domains, and low-prevalence destination per process.
3. `06_command_and_control_network_ir.kql` Query 6.5, Query 6.6, Query 6.17: time-bin beaconing, regular interval analysis, and C2 candidate summary.
4. `16_advanced_correlation_and_anomaly_ir.kql` Query 16.7: beacon-like connections and active-minute coverage.
5. `06_command_and_control_network_ir.kql` Query 6.7, Query 6.9, Query 6.10, Query 6.11, Query 6.13: uncommon ports, proxy or TOR ports, dynamic DNS, paste or tunnel domains, and DGA-like host names.
6. `06_command_and_control_network_ir.kql` Query 6.12, Query 6.19: download or callback command lines and PowerShell download records.
7. `02_endpoint_execution_and_process_ir.kql` Query 2.4, Query 2.24: PowerShell download cradles and suspicious process to network pivot.
8. `16_advanced_correlation_and_anomaly_ir.kql` Query 16.1: three-stage interpreter launch, outbound connection, and file drop.
9. `07_payload_and_file_activity_ir.kql` Query 7.10, Query 7.11: dropped executable execution and internet-origin download execution.

**Expected evidence**

Rare or first-seen destination, steady connection intervals, active-hour coverage, uncommon remote ports, proxy, TOR, dynamic DNS, or tunnel domains, downloading process command line, dropped payload, and process lineage.

**Pivot keys**

`DeviceId`, `InitiatingProcessUniqueId`, `RemoteIP`, `RemotePort`, `RemoteUrl`, `Protocol`, `SHA256`, `AccountUpn`, `ReportId`.

**Containment checkpoint**

Block only high-confidence C2. Isolate the device, preserve memory when C2 is active or fileless activity is suspected, and hunt the same `RemoteIP`, `RemoteUrl`, or hash across the fleet before broad blocking.

---

## 5. Cloud, SaaS, or OAuth compromise

**Ordered query path**

1. `17_triage_timeline_and_incident_scope_ir.kql` Query 17.9, Query 17.2: cloud app timeline and user identity timeline.
2. `11_cloud_and_saas_ir.kql` Query 11.1, Query 11.2, Query 11.3: risky OAuth apps, newly added or modified OAuth apps, and cloud admin role assignments.
3. `11_cloud_and_saas_ir.kql` Query 11.4, Query 11.12: MFA or authentication changes and cloud policy or audit tampering.
4. `01_identity_and_access_ir.kql` Query 1.13: suspicious OAuth consent grants or app registrations.
5. `16_advanced_correlation_and_anomaly_ir.kql` Query 16.6: risky identity sign-in followed by a cloud admin action.
6. `11_cloud_and_saas_ir.kql` Query 11.5, Query 11.10, Query 11.11, Query 11.13, Query 11.14: mass file downloads, SharePoint, OneDrive, and Exchange operations, Graph API anomalies, Key Vault anomalies, and storage mass reads.
7. `09_exfiltration_and_data_access_ir.kql` Query 9.4, Query 9.5, Query 9.6, Query 9.7, Query 9.11, Query 9.13: storage bulk operations, anonymous reads, anonymous proxy sessions, mass collaboration access, Graph bulk access, and personal cloud storage hosts.
8. `11_cloud_and_saas_ir.kql` Query 11.6, Query 11.7, Query 11.8, Query 11.9, Query 11.16: anonymous proxy, rare countries, unusual user agent, impossible travel, and cloud activity correlated with endpoint alert evidence.

**Expected evidence**

OAuth consent or app registration, privileged role assignment, MFA changes, anomalous source IP or user agent, mass file or Graph access, Key Vault operations, and cloud actions near an endpoint alert.

**Pivot keys**

`AccountObjectId`, `AccountUpn`, `ApplicationId`, `OAuthAppId`, `IPAddress`, `UserAgent`, `ObjectId`, `SessionId`, `ReportId`, `AlertId`.

**Containment checkpoint**

Revoke OAuth grants and sessions, disable the suspicious app or service principal, rotate client secrets, restrict the application, and remove role assignments after evidence capture.

---

## 6. Software install or uninstall investigation

**Ordered query path**

1. `14_software_inventory_and_change_ir.kql` Query 14.1, Query 14.2, Query 14.3, Query 14.4, Query 14.5: software inventory summary, fleet prevalence, rare software on one or two devices, end-of-support software, and vulnerable installed versions.
2. `14_software_inventory_and_change_ir.kql` Query 14.18: TVM inventory freshness per device before trusting snapshot answers.
3. `14_software_inventory_and_change_ir.kql` Query 14.7, Query 14.8, Query 14.9, Query 14.10, Query 14.12, Query 14.17: install and uninstall command lines, MSI product codes, installer-driven services, uninstall registry changes, and per-device change summary.
4. `14_software_inventory_and_change_ir.kql` Query 14.11, Query 14.13, Query 14.16: newly evidenced software per device, execution from temp or profile paths, and removal followed by reinstall.
5. `00_quick_simple_hunts.kql` Query 0.2: executable or script writes to temp or public paths.
6. `07_payload_and_file_activity_ir.kql` Query 7.1, Query 7.7, Query 7.13, Query 7.14: staging directory drops, DLL writes, double-extension names, and PerfLogs or ProgramData drops.
7. `02_endpoint_execution_and_process_ir.kql` Query 2.14, Query 2.16: execution from user-writable paths and .NET compiler or build tool execution.
8. `03_persistence_and_autoruns_ir.kql` Query 3.3, Query 3.4, Query 3.6: service registry values, service creation command lines, and scheduled task creation.
9. `05_lateral_movement_and_remote_access_ir.kql` Query 5.6, Query 5.7: suspicious sc.exe service creation and remote schtasks activity.
10. `07_payload_and_file_activity_ir.kql` Query 7.10, Query 7.11: dropped executable execution and internet-origin download execution.

**Expected evidence**

Installed product, version, and device spread, rare or end-of-support software, install and uninstall command lines, MSI product code, installer parent process, new service, task, or Run key, dropped files, uninstall registry changes, and reinstall history.

**Pivot keys**

`DeviceId`, `FileName`, `FolderPath`, `SHA256`, `InitiatingProcessFileName`, `ProcessCommandLine`, `RegistryKey`, `AccountName`, `ProcessUniqueId`, `SoftwareName`, `SoftwareVersion`.

**Containment checkpoint**

Verify the binary signature and hash before deletion. Remove unauthorized software through the approved change process. If a service or task was created, disable and remove it, and check fleet prevalence before mass action.

---

## 7. IOC, hash, or IP prevalence hit

**Ordered query path**

1. `15_ioc_hunting_and_prevalence_ir.kql` Query 15.1, Query 15.2, Query 15.3, Query 15.4: SHA-256 prevalence, rare or single-host hashes, file-name prevalence, and rare file names.
2. `15_ioc_hunting_and_prevalence_ir.kql` Query 15.5, Query 15.6, Query 15.7, Query 15.8, Query 15.9: public remote IP prevalence, rare remote IP connections, destination host prevalence, remote URL prevalence, and rare remote URL requests.
3. `15_ioc_hunting_and_prevalence_ir.kql` Query 15.10, Query 15.11, Query 15.15, Query 15.17: first-seen hash, first-seen remote IP or URL host, image-load hash prevalence, and prevalence by device and account.
4. `15_ioc_hunting_and_prevalence_ir.kql` Query 15.12, Query 15.13, Query 15.14: SHA-256 and SHA-1 IOC hits, IPv4, domain, and URL IOC hits, and multi-table IOC sweep across process, file, image, network, and events.
5. `17_triage_timeline_and_incident_scope_ir.kql` Query 17.10: hash, IP, and account pivot scope summary.
6. `16_advanced_correlation_and_anomaly_ir.kql` Query 16.13: IOC list pivoted across network, process, file, and email telemetry.
7. `17_triage_timeline_and_incident_scope_ir.kql` Query 17.11, Query 17.12: cross-table incident timeline and bounded event summary.
8. `16_advanced_correlation_and_anomaly_ir.kql` Query 16.8, Query 16.10: first-seen process per device and rare public destination per device.
9. `02_endpoint_execution_and_process_ir.kql` Query 2.23: process names observed on two or fewer hosts.
10. `07_payload_and_file_activity_ir.kql` Query 7.12: rare executable file names and paths.
11. `06_command_and_control_network_ir.kql` Query 6.1, Query 6.3: rare remote IPs and low-prevalence destination per process.
12. `05_lateral_movement_and_remote_access_ir.kql` Query 5.15: first-seen remote logon account and device pairs.
13. `15_ioc_hunting_and_prevalence_ir.kql` Query 15.16: high-confidence IOC hit correlated with rare process and outbound network.

**Expected evidence**

Hit counts per device, first and last seen timestamps, parent process and command line, file origin, network destination, loaded module hash, and whether the indicator is rare or common across the fleet.

**Pivot keys**

`SHA256`, `SHA1`, `RemoteIP`, `RemoteUrl`, `UrlDomain`, `DeviceId`, `AccountName`, `AccountUpn`, `ProcessUniqueId`, `NetworkMessageId`.

**Containment checkpoint**

Check prevalence before blocking. A hash on one host is an incident; a hash on thousands of hosts is likely a signed vendor binary. Block only high-confidence indicators and isolate rare-hit hosts.

---

## 8. Public-facing web exploitation

**Ordered query path**

1. `13_vulnerability_and_exploitation_ir.kql` Query 13.1, Query 13.2, Query 13.3, Query 13.4: high-exposure or internet-facing inventory, vulnerable host inventory, internet-facing hosts with critical or high CVEs, and vulnerable software with CVSS and public exploit status.
2. `13_vulnerability_and_exploitation_ir.kql` Query 13.15, Query 13.16: public-exploit CVEs on internet-facing hosts and end-of-support software on internet-facing hosts.
3. `13_vulnerability_and_exploitation_ir.kql` Query 13.5, Query 13.6, Query 13.13, Query 13.14: exploitation alerts overview, exploitation alert evidence, external host probing multiple devices and service ports, and active exploitation alerts correlated with host vulnerability and patch state.
4. `13_vulnerability_and_exploitation_ir.kql` Query 13.7, Query 13.8, Query 13.10: web server process spawning shells or compilers, web runtime anomalies, and public-facing service exploitation or reconnaissance commands.
5. `13_vulnerability_and_exploitation_ir.kql` Query 13.11: suspicious script file writes to web roots.
6. `00_quick_simple_hunts.kql` Query 0.10: web shell file drop in a web root.
7. `07_payload_and_file_activity_ir.kql` Query 7.2: web shell extensions dropped in web roots.
8. `02_endpoint_execution_and_process_ir.kql` Query 2.16, Query 2.17, Query 2.24: compiler and build tools, suspicious parent-child shell chains, and process to network pivot.
9. `13_vulnerability_and_exploitation_ir.kql` Query 13.9, Query 13.12: Office or browser exploit child processes and privilege escalation tool or UAC bypass helper execution.
10. `03_persistence_and_autoruns_ir.kql` Query 3.19: persistence bundle summary per device.
11. `04_credential_access_ir.kql` Query 4.1, Query 4.2: LSASS telemetry and credential dump tooling.
12. `05_lateral_movement_and_remote_access_ir.kql` Query 5.11: remote access and remote desktop tool usage.
13. `08_defense_evasion_and_tampering_ir.kql` Query 8.24: tampering timeline across process and registry events.
14. `12_ransomware_and_destructive_ir.kql` Query 12.11: pre-ransomware staging and encryption chain.

**Expected evidence**

Internet-facing exposure, critical or high CVEs, public exploit availability, exploitation alert evidence, external probing, web root script writes, web worker spawning shells or compilers, persistence, credential access, tampering, and outbound traffic.

**Pivot keys**

`DeviceId`, `FolderPath`, `FileName`, `SHA256`, `ProcessUniqueId`, `InitiatingProcessUniqueId`, `RemoteIP`, `RemoteUrl`, `AccountName`, `LogonId`, `CveId`.

**Containment checkpoint**

Preserve web logs and memory before recycling application pools or rebooting. Patch the entry point, remove web shells after hashing them, rotate application secrets and machine keys, and hunt the same web root artifact across equivalent hosts.

---

## 9. Insider or data exfiltration suspicion

**Ordered query path**

1. `17_triage_timeline_and_incident_scope_ir.kql` Query 17.2, Query 17.4, Query 17.9: user identity, network, and cloud app timelines.
2. `09_exfiltration_and_data_access_ir.kql` Query 9.2, Query 9.12: sensitive paths copied or modified and copy utilities targeting sensitive paths.
3. `09_exfiltration_and_data_access_ir.kql` Query 9.1, Query 9.3, Query 9.8, Query 9.9, Query 9.10: archive creation, bulk file changes, exfiltration tooling, large files, and archive followed by outbound connection.
4. `09_exfiltration_and_data_access_ir.kql` Query 9.4, Query 9.5, Query 9.6, Query 9.7, Query 9.11: cloud storage bulk operations, anonymous reads, anonymous proxy sessions, mass collaboration access, and Graph API bulk access.
5. `09_exfiltration_and_data_access_ir.kql` Query 9.13: outbound connections to personal cloud storage hosts.
6. `06_command_and_control_network_ir.kql` Query 6.16: high-volume outbound fan-out.
7. `11_cloud_and_saas_ir.kql` Query 11.5, Query 11.6, Query 11.14: mass cloud file downloads, anonymous proxy activity, and storage mass reads or anonymous access.
8. `16_advanced_correlation_and_anomaly_ir.kql` Query 16.3: credential dumping, archive staging, and upload chain when credentials are also suspect.

**Expected evidence**

Sensitive folder access or modification, archive creation and names, large file activity, copy or transfer command lines, consumer cloud and tunnel destinations, cloud bulk downloads, Graph volume, and anomalous account or source IP.

**Pivot keys**

`AccountUpn`, `AccountObjectId`, `DeviceId`, `FileName`, `FolderPath`, `FileSize`, `SHA256`, `RemoteIP`, `RemoteUrl`, `ApplicationId`, `ObjectName`, `IPAddress`.

**Containment checkpoint**

Coordinate with legal and HR before account or device actions. Preserve evidence, revoke sessions and tokens, disable accounts only on approved authority, and block consumer storage destinations when policy allows.

---

## 10. Identity password spray or MFA fatigue

**Ordered query path**

1. `01_identity_and_access_ir.kql` Query 1.1, Query 1.2, Query 1.3: failed sign-in spikes, password spray across accounts, and success after failures.
2. `04_credential_access_ir.kql` Query 4.11, Query 4.16: password spray against many accounts from one address and Entra sign-in failures per source address.
3. `01_identity_and_access_ir.kql` Query 1.14: identity logon failures and protocol summary.
4. `05_lateral_movement_and_remote_access_ir.kql` Query 5.17: identity logon failure burst against domain hosts.
5. `01_identity_and_access_ir.kql` Query 1.7, Query 1.8: MFA fatigue or denied MFA prompts and authentication method changes.
6. `01_identity_and_access_ir.kql` Query 1.6: legacy authentication and single-factor client sign-ins.
7. `01_identity_and_access_ir.kql` Query 1.9, Query 1.10, Query 1.11, Query 1.12, Query 1.15: session reuse from multiple IPs, risky sign-ins, guest or external users, service principal anomalies, and multiple logon protocols.
8. `01_identity_and_access_ir.kql` Query 1.13, Query 1.16: OAuth consent or app registrations and directory group, role, or user changes.
9. `16_advanced_correlation_and_anomaly_ir.kql` Query 16.6: risky identity sign-in followed by a cloud admin action.

**Expected evidence**

Many accounts failing from few IPs, success after failures, repeated denied or timed-out MFA prompts, new MFA method or registration, token reuse across IPs, risky sign-in events, and privileged directory changes.

**Pivot keys**

`AccountUpn`, `AccountObjectId`, `AccountSid`, `IPAddress`, `SessionId`, `ApplicationId`, `UserAgent`, `FailureReason`, `Country`.

**Containment checkpoint**

When spray succeeds, reset the password, revoke sessions and tokens, and block the source IP at the edge. Require MFA, revoke suspicious OAuth grants, and watch for MFA registration changes.

---

## 11. Alert-to-telemetry pivot

**Ordered query path**

1. `17_triage_timeline_and_incident_scope_ir.kql` Query 17.7: alert evidence timeline for one alert.
2. `16_advanced_correlation_and_anomaly_ir.kql` Query 16.12: alert evidence pivoted to process, network, and identity telemetry.
3. `16_advanced_correlation_and_anomaly_ir.kql` Query 16.14: incident scope summary by alerted device and account.
4. `17_triage_timeline_and_incident_scope_ir.kql` Query 17.12: bounded incident window event summary.
5. `17_triage_timeline_and_incident_scope_ir.kql` Query 17.1, Query 17.2, Query 17.3: device timeline, user identity timeline, and process tree.
6. `17_triage_timeline_and_incident_scope_ir.kql` Query 17.4, Query 17.5, Query 17.6: network, file, and logon timelines.
7. `17_triage_timeline_and_incident_scope_ir.kql` Query 17.8, Query 17.9: email timeline and cloud app timeline.
8. `17_triage_timeline_and_incident_scope_ir.kql` Query 17.10, Query 17.11: hash, IP, and account scope summary and cross-table timeline union.
9. `16_advanced_correlation_and_anomaly_ir.kql` Query 16.8, Query 16.10: first-seen process per device and rare public destination.

**Expected evidence**

Alert metadata and entities, surrounding process, network, logon, file, email, and cloud rows, unified timeline, and scope counts by device and account.

**Pivot keys**

`AlertId`, `DeviceId`, `AccountObjectId`, `AccountUpn`, `RemoteIP`, `RemoteUrl`, `FileName`, `SHA256`, `NetworkMessageId`, `ApplicationId`, `SessionId`.

**Containment checkpoint**

Define the incident window and scope before containment. Use the timeline and scope rows to set the blast radius, preserve volatile evidence on hosts with credential or fileless activity, then isolate confirmed devices and disable confirmed accounts.

---

## 12. Fleet-wide exposure or vulnerable host triage

**Ordered query path**

1. `13_vulnerability_and_exploitation_ir.kql` Query 13.1, Query 13.2, Query 13.3, Query 13.4, Query 13.15, Query 13.16: high-exposure inventory, vulnerable host inventory, internet-facing hosts with critical or high CVEs, vulnerable software with public exploit status, public-exploit CVEs on internet-facing hosts, and end-of-support software on internet-facing hosts.
2. `00_quick_simple_hunts.kql` Query 0.19: internet-facing hosts with critical or high vulnerabilities.
3. `14_software_inventory_and_change_ir.kql` Query 14.1, Query 14.2, Query 14.4, Query 14.5, Query 14.18: software inventory summary, fleet prevalence, end-of-support software, vulnerable installed versions, and inventory freshness.
4. `08_defense_evasion_and_tampering_ir.kql` Query 8.25: non-compliant Defender, ASR, firewall, and account controls.
5. `08_defense_evasion_and_tampering_ir.kql` Query 8.20: vulnerable or suspicious driver image loads.
6. `13_vulnerability_and_exploitation_ir.kql` Query 13.5, Query 13.6, Query 13.14: exploitation alerts overview, alert evidence, and active exploitation alerts correlated with host vulnerability and patch state.
7. `06_command_and_control_network_ir.kql` Query 6.20: uncommon egress from internet-facing devices.
8. `00_quick_simple_hunts.kql` Query 0.12: script or LOLBin process making a public outbound connection.
9. `16_advanced_correlation_and_anomaly_ir.kql` Query 16.8: first-seen process name on each device.

**Expected evidence**

CVE counts per device, public exploit status, internet-facing status, exposure level, end-of-support software, non-compliant control names, vulnerable driver loads, unusual egress from exposed hosts, and new process execution on exposed hosts.

**Pivot keys**

`DeviceId`, `DeviceName`, `CveId`, `SoftwareVendor`, `SoftwareName`, `SoftwareVersion`, `OSPlatform`, `OSVersion`, `IsInternetFacing`, `ExposureLevel`, `RemoteIP`.

**Containment checkpoint**

Prioritize internet-facing hosts with critical vulnerabilities and non-compliant security controls. Patch or isolate those hosts, verify controls after the change, and rerun Query 13.3 and Query 8.25 to confirm the fleet state.

---

## 13. Suspicious Teams call, message, or collaboration activity

**Ordered query path**

1. `21_collaboration_and_response_events_ir.kql` Query 21.1, Query 21.2, Query 21.3, Query 21.4: external or consumer call participants, failed calls, join links from unauthenticated initiators, and non-Entra call activity.
2. `21_collaboration_and_response_events_ir.kql` Query 21.5, Query 21.6, Query 21.7, Query 21.8: sensitive-message keyword sweep, consumer-domain senders, high-volume senders, and repeated credential or payment terms in threads.
3. `20_identity_events_and_entra_ir.kql` Query 20.4, Query 20.12: enabled users without MFA and high-criticality or external/linked accounts in the same window.
4. `10_email_and_collaboration_ir.kql` Query 10.12, Query 10.13, Query 10.17: Teams threat URLs, message context, and post-delivery actions.
5. `17_triage_timeline_and_incident_scope_ir.kql` Query 17.8: email delivery, post-delivery, and click timeline when the collaboration event crosses into email.
6. `21_collaboration_and_response_events_ir.kql` Query 21.9, Query 21.10: recent Defender response and policy events and failed or skipped response requests for that device.

**Expected evidence**

Call identity and tenant type, join URL origin, message snippet terms, sender domain, thread concentration, affected account posture, Teams message remediation, and response-action history.

**Pivot keys**

`CallId`, `ActivityInitiatorUpn`, `ActivityRecipientUpn`, `CallJoinUrl`, `ThreadId`, `TeamsMessageId`, `MessageSnippet`, `SenderEmailAddress`, `NetworkMessageId`, `AccountUpn`, `DeviceId`, `AlertId`.

**Containment checkpoint**

Collect message and call metadata before deleting items. Confirm endpoint execution or credential exposure before isolating a device; preserve thread and message IDs for the case record.

---

## 14. Network adapter, DNS, or certificate trust anomaly

**Ordered query path**

1. `19_network_infrastructure_and_certificate_ir.kql` Query 19.1, Query 19.2, Query 19.3: latest adapter inventory, multiple or tunnel adapters, and active VPN or tunnel adapters.
2. `19_network_infrastructure_and_certificate_ir.kql` Query 19.4, Query 19.5: unusual DNS resolver or gateway settings and DHCP-assigned or non-onboarded devices.
3. `19_network_infrastructure_and_certificate_ir.kql` Query 19.6, Query 19.7, Query 19.8, Query 19.9, Query 19.10: unsigned files, untrusted or non-Microsoft signers, expired certificates, rare issuer or signer combinations, and incomplete certificate metadata.
4. `06_command_and_control_network_ir.kql` Query 6.1, Query 6.3, Query 6.12: rare remote destinations, low-prevalence destination per process, and download or callback command lines.
5. `17_triage_timeline_and_incident_scope_ir.kql` Query 17.4: network activity timeline for the device or remote IP.

**Expected evidence**

Adapter name and type, tunnel and DHCP state, DNS and gateway values, certificate signer and issuer, trust and expiry status, associated process or file hash, and egress destination.

**Pivot keys**

`DeviceId`, `DeviceName`, `NetworkAdapterName`, `TunnelType`, `DnsAddresses`, `DefaultGateways`, `IPAddresses`, `SHA1`, `Signer`, `Issuer`, `CertificateExpirationTime`, `RemoteIP`, `RemoteUrl`.

**Containment checkpoint**

Do not remove a network adapter or certificate on a lone finding. Correlate with process execution, certificate file activity, or egress before device isolation. Preserve adapter and certificate snapshots for the incident record.

---

## 15. Baseline compliance or TVM telemetry gap review

**Ordered query path**

1. `22_baseline_compliance_and_posture_ir.kql` Query 22.1, Query 22.2, Query 22.3, Query 22.4: non-compliant applicable controls, devices with multiple failures, configuration failure counts, and OS platform breakdown.
2. `22_baseline_compliance_and_posture_ir.kql` Query 22.5, Query 22.6, Query 22.7, Query 22.8: remediation queue, missing KB configurations, benchmark profile compliance, and exempt or inapplicable controls.
3. `24_tvm_info_gathering_ir.kql` Query 24.1, Query 24.2, Query 24.3, Query 24.4: field coverage inventory, field prevalence with KB context, sparse telemetry rows, and security-relevant field review.
4. `08_defense_evasion_and_tampering_ir.kql` Query 8.25: non-compliant Defender, ASR, firewall, and account controls.
5. `14_software_inventory_and_change_ir.kql` Query 14.1, Query 14.18: software inventory summary and TVM inventory freshness.

**Expected evidence**

Control IDs and names, benchmark profile, non-compliant device counts, remediation text, TVM AdditionalFields coverage gaps, and software inventory freshness.

**Pivot keys**

`DeviceId`, `DeviceName`, `OSPlatform`, `OSVersion`, `ConfigurationId`, `ProfileId`, `IsCompliant`, `IsApplicable`, `IsExempt`, `FieldName`, `SoftwareVendor`, `SoftwareName`.

**Containment checkpoint**

Treat baseline failures and sparse TVM rows as exposure or telemetry gaps, not proof of compromise. Confirm active exploitation or control tampering before isolating a host.

---

## 16. Linux or macOS host investigation

**Ordered query path**

1. `23_cross_platform_linux_macos_ir.kql` Query 23.1, Query 23.2, Query 23.3, Query 23.4, Query 23.5: shells and interpreters from temporary paths, download tools, base64 or pipe-to-shell patterns, reverse-shell patterns, and cron/systemd/launchctl persistence commands.
2. `23_cross_platform_linux_macos_ir.kql` Query 23.6, Query 23.7, Query 23.8: script or executable drops, SSH authorized_keys writes, and cron or launch-agent file writes.
3. `23_cross_platform_linux_macos_ir.kql` Query 23.9, Query 23.10: public outbound connections from Unix shells or transfer tools and uncommon remote ports.
4. `23_cross_platform_linux_macos_ir.kql` Query 23.11, Query 23.12: failed remote and interactive logons and account failure breadth.
5. `17_triage_timeline_and_incident_scope_ir.kql` Query 17.1, Query 17.3: device timeline and process tree expansion for the host.

**Expected evidence**

Shell or interpreter path, command line, staging directory, dropped script or binary, persistence location, network destination and port, logon failures, and Unix account context.

**Pivot keys**

`DeviceId`, `DeviceName`, `AccountName`, `ProcessUniqueId`, `InitiatingProcessUniqueId`, `FolderPath`, `FileName`, `RemoteIP`, `RemotePort`, `LogonType`.

**Containment checkpoint**

Preserve volatile process and network state before reboot. Isolate the host only after confirming active execution, persistence, or egress; verify cron, systemd, launchd, and SSH key changes on a copy or read-only snapshot first.

---

## 17. Gap-fill edge scenarios

**Ordered query path**

1. `25_ir_scenario_gap_fill_ir.kql` Query 25.1, Query 25.2, Query 25.3, Query 25.4: USB or PnP device activity, cryptominer process command lines, mining pool or stratum connections, and HTML smuggling drops.
2. `25_ir_scenario_gap_fill_ir.kql` Query 25.5, Query 25.6, Query 25.7, Query 25.8: DCSync or replication tooling, AS-REP roasting tooling, PIM role activation or eligibility changes, and device-code authentication flow review.
3. `25_ir_scenario_gap_fill_ir.kql` Query 25.9, Query 25.10, Query 25.11, Query 25.12, Query 25.13: source-control or DevOps SaaS activity, external or anonymous sharing, mailbox delegation, service-principal credential additions, and QR-code email lures.
4. `25_ir_scenario_gap_fill_ir.kql` Query 25.14: Unix setuid, sudo, pkexec, capability, and privileged-group changes.
5. `25_ir_scenario_gap_fill_ir.kql` Query 25.15, Query 25.16, Query 25.17: mass cloud or mailbox deletion, Conditional Access or authentication-policy changes, and device enrollment or registration changes.
6. `docs/IR_SCENARIO_MASTER_LIST.md`: master status for all phases and explicit telemetry gaps such as clipboard capture, process-injection API calls, file time-stomping, named-pipe C2, DDoS volume, and leak-site activity.

**Expected evidence**

Device mount or PnP metadata, miner process and pool destination, HTML or script file origin, directory replication or AS-REP command line, PIM actor and role, authentication flow details, SaaS object and actor, sharing or mailbox permission, service-principal credential change, QR-lure subject and URL count, and Unix command line.

**Pivot keys**

`DeviceId`, `DeviceName`, `ActionType`, `FileName`, `FolderPath`, `ProcessCommandLine`, `RemoteIP`, `RemotePort`, `RemoteUrl`, `AccountUpn`, `AccountDisplayName`, `ActionType`, `ObjectName`, `ObjectId`, `IPAddress`, `SHA256`, `ReportId`.

**Containment checkpoint**

Do not block a mining pool, sharing domain, or source-control service from a single hit. Confirm payload execution, persistence, or data movement first; preserve process, network, audit, and file evidence before remediation.
