# XDR IR Worked Query Examples

This guide shows ten end-to-end analyst paths through the Microsoft Defender XDR query library in `kql/`. Each example gives the hypothesis, the ordered query IDs to run, the fields to inspect, the pivot key to the next query, interpretation clues, and a containment decision point.

All query IDs below were read from the current `kql/` files. Replace the `PASTE_...` parameters in scope and timeline queries before running. Replace the placeholder indicators in the 15.x IOC queries with tenant-vetted values. Record the incident window in UTC.

## Example 1: Phishing click to endpoint execution

**Hypothesis:** A recipient received a phishing email, clicked a tracked URL or opened an attachment, and a payload executed on the endpoint.

**Ordered query path:**

1. **Query 17.8** in `17_triage_timeline_and_incident_scope_ir.kql`. Set `incidentStart`, `incidentEnd`, `targetNetworkMessageId`, and `targetRecipient`. This builds the message delivery, post-delivery, and click timeline.
   - Inspect: `Timestamp`, `EventType`, `NetworkMessageId`, `Sender`, `Recipient`, `Action`, `Detail`, `ReportId`.
   - Pivot to next: `NetworkMessageId` into Query 10.5 and `Recipient` into the account pivot.
2. **Query 10.5** in `10_email_and_collaboration_ir.kql`. Confirm the phishing verdict, delivery location, post-delivery actions, and click rows.
   - Inspect: `MailTime`, `NetworkMessageId`, `InternetMessageId`, `SenderFromAddress`, `SenderFromDomain`, `SenderIPv4`, `RecipientEmailAddress`, `Subject`, `DeliveryAction`, `DeliveryLocation`, `ThreatTypes`, `ThreatNames`, `ConfidenceLevel`, `IsFirstContact`, `Action`, `ActionType`, `ActionResult`, `ClickUrl`, `AccountUpn`, `ClickIP`, `IsClickedThrough`, `Workload`.
   - Pivot to next: `AccountUpn` plus `ClickUrl` or `NetworkMessageId` into Query 10.14.
3. **Query 10.14** in `10_email_and_collaboration_ir.kql`. Correlate a threat URL click to endpoint network traffic and a suspicious browser or Office child process within 30 minutes.
   - Inspect: `ClickTime`, `ClickHost`, `ClickUrl`, `AccountUpn`, `ClickIP`, `ClickThreatTypes`, `NetTime`, `DeviceName`, `NetRemoteIP`, `NetRemotePort`, `NetRemoteUrl`, `NetAction`, `NetProcess`, `NetCommandLine`, `ProcTime`, `ProcFileName`, `ProcCommandLine`, `ProcParent`, `ProcParentCommandLine`.
   - Pivot to next: `DeviceName` plus `ProcTime` into Query 2.1, or `AccountUpn` plus `ClickHost` into Query 16.5.
4. **Query 16.5** in `16_advanced_correlation_and_anomaly_ir.kql`. Confirm the email click and endpoint connection to the clicked host within one hour.
   - Inspect: `ClickAccountUpn`, `Subject`, `SenderFromAddress`, `RecipientEmailAddress`, `ClickedUrl`, `ClickHost`, `ClickThreatTypes`, `EmailThreatTypes`, `EndpointDeviceName`, `EndpointTime`, `EndpointProcess`, `EndpointCommandLine`, `RemoteIP`, `RemotePort`, `RemoteUrl`.
   - Pivot to next: `EndpointDeviceName` plus `RemoteIP` or `RemoteUrl` into Query 17.4; `ClickAccountUpn` into Query 17.2.
5. **Query 2.1** in `02_endpoint_execution_and_process_ir.kql`. Check for Office or mail client processes spawning command shells, script hosts, or download utilities.
   - Inspect: `Timestamp`, `DeviceId`, `DeviceName`, `AccountName`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`, `FileName`, `FolderPath`, `ProcessCommandLine`, `ProcessUniqueId`, `InitiatingProcessUniqueId`, `ReportId`.
   - Pivot to next: `DeviceId` plus `ProcessUniqueId` into Query 17.3; `DeviceId` plus `FileName` and time into Query 7.10.
6. **Query 7.10** in `07_payload_and_file_activity_ir.kql`. Look for a dropped executable that later launched on the same device.
   - Inspect: `DropTime`, `ExecTime`, `DeviceId`, `FileName`, `FolderPath`, `SHA1`, `SHA256`, `ProcessCommandLine`, `AccountName`, `DropInitiator`, `ExecInitiator`, `DropReportId`, `ExecReportId`.
   - Pivot to next: `SHA256` plus `DeviceId` into Query 15.2 and Query 17.5.
7. **Query 7.11** in `07_payload_and_file_activity_ir.kql`. Confirm an internet-origin download followed by execution within 30 minutes.
   - Inspect: `DownloadTime`, `ExecTime`, `DeviceId`, `FileName`, `FolderPath`, `FileOriginUrl`, `FileOriginIP`, `ProcessCommandLine`, `AccountName`, `DownloadInitiator`, `ExecInitiator`.
   - Pivot to next: `FileOriginUrl` or `FileOriginIP` into Query 17.4 and Query 15.5.
8. **Query 17.1** in `17_triage_timeline_and_incident_scope_ir.kql`. Set `targetDeviceId` from Query 2.1 and the incident window. Review all endpoint activity around the execution.
   - Inspect: `Timestamp`, `EventType`, `DeviceId`, `DeviceName`, `AccountName`, `Action`, `Detail`, `InitiatingProcessFileName`, `ProcessUniqueId`, `ReportId`.
   - Pivot to next: `ProcessUniqueId` into Query 17.3; `SHA256` into Query 17.5.
9. **Query 17.3** in `17_triage_timeline_and_incident_scope_ir.kql`. Expand the process tree to three levels with `ProcessUniqueId` and `InitiatingProcessUniqueId`.
   - Inspect: `Depth`, `LineageRoot`, `FileName`, `FolderPath`, `ProcessCommandLine`, `ProcessCreationTime`, `ProcessUniqueId`, `InitiatingProcessUniqueId`, `InitiatingProcessFileName`, `SHA256`.
   - Pivot to next: no further query; hand off to containment or Query 17.11 for the cross-table timeline.

**Fields to inspect:** `NetworkMessageId`, `InternetMessageId`, `SenderFromAddress`, `SenderIPv4`, `RecipientEmailAddress`, `Subject`, `ThreatTypes`, `ThreatNames`, `ConfidenceLevel`, `ClickUrl`, `ClickHost`, `ClickIP`, `IsClickedThrough`, `AccountUpn`, `DeviceId`, `DeviceName`, `ProcFileName`, `ProcCommandLine`, `ProcParent`, `ProcessUniqueId`, `InitiatingProcessUniqueId`, `SHA256`, `FileOriginUrl`, `FileOriginIP`, `RemoteIP`, `RemoteUrl`, `ReportId`.

**Pivot key to the next query:** `NetworkMessageId` to message scope, then `AccountUpn` plus `ClickHost` to endpoint traffic, then `DeviceId` plus `ProcessUniqueId` to lineage, and `SHA256` to prevalence and file scope.

**Interpretation clues:** A phishing or malware verdict with `IsClickedThrough == true` raises priority. The strongest chain is a click, host traffic to the same `ClickHost` within 30 minutes, an Office or browser child shell, a dropped or downloaded file, then execution within 30 minutes. An attachment-only case without a click should move to Query 10.16 for attachment hash execution. Link scanners, security previews, and approved browser extensions can create benign single-step matches; require at least two linked stages before escalation.

**Containment decision point:** If delivery is confirmed but there is no click and no execution, remediate the mailbox and purge the campaign. If click plus host traffic plus suspicious process or execution is confirmed, isolate the endpoint, preserve memory and browser or email artifacts, block the clicked host only after confirming it is malicious, and reset the user credentials and sessions if credential entry is plausible.

## Example 2: Password spray to successful sign-in to cloud admin action

**Hypothesis:** One or a few source IPs sprayed passwords across many accounts, obtained a successful sign-in, and used the account for a privileged cloud action.

**Ordered query path:**

1. **Query 1.2** in `01_identity_and_access_ir.kql`. Find source IPs with failures against many distinct accounts.
   - Inspect: `IPAddress`, `FailedAccounts`, `Failures`, `Accounts`.
   - Pivot to next: `IPAddress` and the accounts in `Accounts` into Query 1.3.
2. **Query 1.3** in `01_identity_and_access_ir.kql`. Identify accounts that failed several times from one IP and then succeeded within one hour.
   - Inspect: `SuccessTime`, `AccountUpn`, `IPAddress`, `Application`, `Country`, `SessionId`, `FailureCount`, `FirstFailure`, `LastFailure`, `ReportId`.
   - Pivot to next: `AccountUpn` plus `SessionId` into Query 1.9 and `AccountUpn` plus `IPAddress` into Query 16.6.
3. **Query 1.9** in `01_identity_and_access_ir.kql`. Check whether the same session ID is used from multiple IPs in one hour.
   - Inspect: `AccountUpn`, `SessionId`, `IPs`, `Countries`, `Applications`, `IPList`, `CountryList`, hour bucket.
   - Pivot to next: `AccountUpn` plus `SessionId` into Query 16.6 and Query 17.2.
4. **Query 16.6** in `16_advanced_correlation_and_anomaly_ir.kql`. Look for a medium or high risk successful sign-in followed within 24 hours by an admin operation on the same account object.
   - Inspect: `SignTime`, `SignAccountUpn`, `SignIP`, `SignCountry`, `SignApp`, `RiskLevelAggregated`, `RiskState`, `CloudTime`, `CloudApp`, `CloudAction`, `CloudActivity`, `CloudObject`, `CloudObjectType`, `CloudIP`, `CloudCountry`, `CloudAccountDisplayName`.
   - Pivot to next: `SignAccountUpn` plus `SignIP` into Query 11.3 and Query 11.17.
5. **Query 11.3** in `11_cloud_and_saas_ir.kql`. Review cloud role and member assignment activity.
   - Inspect: `ActionType`, `ActivityType`, `AccountObjectId`, `AccountDisplayName`, `IPAddress`, `CountryCode`, `Events`, `Targets`, `FirstSeen`, `LastSeen`.
   - Pivot to next: `AccountObjectId` plus `IPAddress` into Query 11.17 and Query 17.9.
6. **Query 11.17** in `11_cloud_and_saas_ir.kql`. Review recent administrative cloud operations in the last 24 hours.
   - Inspect: `Timestamp`, `ActionType`, `ActivityType`, `Application`, `AccountObjectId`, `AccountDisplayName`, `IPAddress`, `CountryCode`, `ObjectName`, `ReportId`.
   - Pivot to next: `AccountObjectId` plus `IPAddress` into Query 11.4.
7. **Query 11.4** in `11_cloud_and_saas_ir.kql`. Check for MFA or authentication method changes by the same account.
   - Inspect: `ActionType`, `ActivityType`, `AccountObjectId`, `AccountDisplayName`, `IPAddress`, `CountryCode`, `ObjectName`, `Events`, `Targets`, `FirstSeen`, `LastSeen`.
   - Pivot to next: `AccountObjectId` plus `IPAddress` into Query 17.2 and Query 17.9.
8. **Query 17.2** in `17_triage_timeline_and_incident_scope_ir.kql`. Set `targetUserUpn`. Review the full identity timeline across Entra and Defender for Identity.
   - Inspect: `Timestamp`, `EventType`, `AccountUpn`, `Action`, `Detail`, `IPAddress`, `DeviceName`, `Application`, `ReportId`.
   - Pivot to next: `AccountUpn` plus `IPAddress` into Query 17.11 for the cross-table incident timeline.

**Fields to inspect:** `IPAddress`, `FailedAccounts`, `Failures`, `Accounts`, `AccountUpn`, `SuccessTime`, `SessionId`, `FailureCount`, `Country`, `Application`, `RiskLevelAggregated`, `RiskState`, `CloudAction`, `CloudActivity`, `CloudObject`, `AccountObjectId`, `IPAddress`, `IsAdminOperation`, `ActionType`, `ObjectName`, `UserAgent`, `ReportId`.

**Pivot key to the next query:** `IPAddress` from the spray summary, then `AccountUpn` plus `SessionId` from the first successful sign-in, then `AccountObjectId` plus `IPAddress` for cloud admin and MFA changes.

**Interpretation clues:** Many accounts failing from one IP, followed by a success from the same IP, is the core spray signal. A medium or high risk state, session reuse across IPs, a new country or user agent, an admin role assignment, or an MFA method change on the same account strongly supports compromise. Corporate NAT ranges, password reset workflows, shared proxy egress, and legitimate travel can create some of the same rows; verify the account baseline and whether the source IP is a known corporate gateway.

**Containment decision point:** If a successful sign-in is confirmed from the spray IP and Query 16.6 or Query 11.3 shows an admin action, disable the account, revoke sessions and refresh tokens, reset the password, remove unexpected role assignments, revert unauthorized MFA changes, and block the source IP at the edge. Preserve the Entra and cloud audit logs first. If spray attempts exist but no account succeeded, block or throttle the source and monitor without disabling users.

## Example 3: Outbound C2 beaconing and process lineage

**Hypothesis:** A host process is beaconing to an external command and control endpoint on a regular schedule, and its parent process chain reveals the execution path.

**Ordered query path:**

1. **Query 6.5** in `06_command_and_control_network_ir.kql`. Find steady connections spread across many 5 minute bins to one destination.
   - Inspect: `DeviceId`, `DeviceName`, `InitiatingProcessFileName`, `RemoteIP`, `RemotePort`, `ActiveBins`, `Connections`, `FirstSeen`, `LastSeen`, `ConnectionsPerBin`.
   - Pivot to next: `DeviceId`, `InitiatingProcessFileName`, `RemoteIP`, and `RemotePort` into Query 6.6.
2. **Query 6.6** in `06_command_and_control_network_ir.kql`. Measure average interval, standard deviation, and min or max intervals for the candidate.
   - Inspect: `DeviceId`, `DeviceName`, `InitiatingProcessFileName`, `RemoteIP`, `RemotePort`, `Connections`, `AvgInterval`, `StdevInterval`, `MinInterval`, `MaxInterval`.
   - Pivot to next: the same device, process, IP, and port tuple into Query 16.7 and Query 6.17.
3. **Query 16.7** in `16_advanced_correlation_and_anomaly_ir.kql`. Check active-minute coverage and connection density for the process.
   - Inspect: `DeviceId`, `DeviceName`, `RemoteIP`, `InitiatingProcessFileName`, `ConnCount`, `ActiveMinutes`, `SpanMinutes`, `ActiveRatio`, `ConnPerActiveMinute`, `Ports`, `SampleUrl`.
   - Pivot to next: `DeviceId` plus `InitiatingProcessFileName` into Query 6.17 and Query 2.22.
4. **Query 6.17** in `06_command_and_control_network_ir.kql`. Rank beacon candidates that target rare destinations and originate from suspicious egress processes.
   - Inspect: `LastSeen`, `DeviceId`, `DeviceName`, `InitiatingProcessFileName`, `RemoteIP`, `RemotePort`, `Connections`, `AvgInterval`, `StdevInterval`, `DeviceCount`, `TargetConnections`, `FirstSeen`, `SuspiciousConnections`, `SuspiciousUrls`.
   - Pivot to next: `DeviceId` plus `InitiatingProcessFileName` into Query 2.22; `RemoteIP` into Query 15.6.
5. **Query 15.6** in `15_ioc_hunting_and_prevalence_ir.kql`. Confirm whether the destination is rare across public IP connections.
   - Inspect: `Timestamp`, `DeviceId`, `DeviceName`, `RemoteIP`, `RemotePort`, `RemoteUrl`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`, `InitiatingProcessAccountName`, `DeviceCount`.
   - Pivot to next: `DeviceId` plus `RemoteIP` or `RemoteUrl` into Query 17.4 and Query 15.13.
6. **Query 2.22** in `02_endpoint_execution_and_process_ir.kql`. Resolve the suspicious process parent and grandparent with `ProcessUniqueId` and `InitiatingProcessUniqueId`.
   - Inspect: `Timestamp`, `DeviceId`, `DeviceName`, `AccountName`, `FileName`, `FolderPath`, `ProcessCommandLine`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`, `ParentFileName`, `ParentCommandLine`, `GrandParentFileName`, `GrandParentCommandLine`, `ProcessUniqueId`, `InitiatingProcessUniqueId`.
   - Pivot to next: `DeviceId` plus `ProcessUniqueId` of the beaconing process into Query 17.3.
7. **Query 17.3** in `17_triage_timeline_and_incident_scope_ir.kql`. Set `targetDeviceId` and `rootProcessUniqueId`. Expand the root process and its children to three levels.
   - Inspect: `Depth`, `LineageRoot`, `DeviceId`, `DeviceName`, `AccountName`, `FileName`, `FolderPath`, `ProcessCommandLine`, `ProcessCreationTime`, `ProcessUniqueId`, `InitiatingProcessUniqueId`, `InitiatingProcessFileName`, `SHA256`, `ReportId`.
   - Pivot to next: `DeviceId` plus `ProcessUniqueId` or time window into Query 17.1; `SHA256` into Query 15.2.
8. **Query 17.4** in `17_triage_timeline_and_incident_scope_ir.kql`. Set `targetDeviceId` and `targetRemoteIP`. Review all network activity around the beacon window.
   - Inspect: `Timestamp`, `DeviceId`, `DeviceName`, `ActionType`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`, `InitiatingProcessAccountName`, `RemoteIP`, `RemotePort`, `RemoteUrl`, `LocalIP`, `LocalPort`, `Protocol`, `InitiatingProcessUniqueId`, `ReportId`.
   - Pivot to next: no further query; use Query 17.1 for the device timeline and Query 15.13 for IOC list matching.

**Fields to inspect:** `DeviceId`, `DeviceName`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`, `ProcessCommandLine`, `ProcessUniqueId`, `InitiatingProcessUniqueId`, `ParentFileName`, `GrandParentFileName`, `RemoteIP`, `RemotePort`, `RemoteUrl`, `Protocol`, `Connections`, `ActiveBins`, `AvgInterval`, `StdevInterval`, `ActiveMinutes`, `ActiveRatio`, `ConnPerActiveMinute`, `DeviceCount`, `SampleUrl`, `SHA256`.

**Pivot key to the next query:** `DeviceId` plus `InitiatingProcessFileName` plus `RemoteIP` plus `RemotePort`, then `ProcessUniqueId` into the process tree, then `RemoteIP` or `RemoteUrl` into prevalence and IOC queries.

**Interpretation clues:** Regular intervals with low `StdevInterval` relative to `AvgInterval`, sustained active-minute coverage, high connection count per bin, and a rare destination from a scripting or system binary strongly suggest beaconing. A rare destination alone is weak in small tenants because CDN and cloud edge addresses can appear rare. A signed updater or backup agent making regular connections is a common benign match; confirm process signer, parent lineage, command line, and destination reputation. Beacon-like activity plus a decoded or download command line plus a dropped file is a confirmed multi-stage pattern.

**Containment decision point:** Isolate the device once regular beaconing is confirmed together with suspicious process lineage or a rare destination from a scripting host. Preserve memory before reboot if the process is fileless or a scripting interpreter. Block the destination only after Query 6.6, Query 16.7, Query 15.6, and Query 2.22 agree; hunt the same `RemoteIP`, `RemoteUrl`, and hash across the fleet with Query 15.13 and Query 15.14 before broad blocking.

## Example 4: Credential dumping to archive staging to external upload

**Hypothesis:** An attacker dumped credentials on a host, archived the dump or related files, and moved the archive to an external destination.

**Ordered query path:**

1. **Query 4.1** in `04_credential_access_ir.kql`. Review LSASS credential theft telemetry from Attack Surface Reduction events.
   - Inspect: `Timestamp`, `DeviceId`, `DeviceName`, `ActionType`, `FileName`, `FolderPath`, `ProcessId`, `ProcessCommandLine`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`, `InitiatingProcessAccountName`, `ReportId`.
   - Pivot to next: `DeviceId` plus time and `ProcessCommandLine` into Query 4.2.
2. **Query 4.2** in `04_credential_access_ir.kql`. Identify credential dump command lines such as procdump, comsvcs.dll MiniDump, createdump, or lsass.dmp references.
   - Inspect: `Timestamp`, `DeviceId`, `DeviceName`, `FileName`, `FolderPath`, `ProcessCommandLine`, `AccountName`, `SHA256`, `ProcessId`, `ReportId`.
   - Pivot to next: `DeviceId` plus `AccountName` into Query 4.3 and Query 4.4.
3. **Query 4.3** in `04_credential_access_ir.kql`. Check for dump file writes with LSASS, memory, or dump-capable process context.
   - Inspect: `Timestamp`, `DeviceId`, `DeviceName`, `ActionType`, `FileName`, `FolderPath`, `FileSize`, `SHA256`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`, `InitiatingProcessAccountName`, `ReportId`.
   - Pivot to next: `DeviceId` plus `FolderPath` and `FileName` into Query 17.5.
4. **Query 4.4** in `04_credential_access_ir.kql`. Check for SAM, SYSTEM, or SECURITY hive exports with reg save.
   - Inspect: `Timestamp`, `DeviceId`, `DeviceName`, `FileName`, `ProcessCommandLine`, `AccountName`, `ProcessId`, `ReportId`.
   - Pivot to next: `DeviceId` plus time into Query 4.13. Add Query 4.5 if the host is a domain controller or NTDS.dit staging is suspected.
5. **Query 4.13** in `04_credential_access_ir.kql`. Find a dump tool run followed by archive creation on the same device within 30 minutes.
   - Inspect: `Timestamp`, `DeviceId`, `DeviceName`, `DumpProcess`, `DumpCommand`, `DumpAccount`, `ArchiveName`, `ArchiveFolder`, `ArchiveTime`, `ArchiveProcess`, `ArchiveAccount`.
   - Pivot to next: `DeviceId` plus `ArchiveFolder` and `ArchiveName` into Query 4.14 and Query 9.10.
6. **Query 4.14** in `04_credential_access_ir.kql`. Find dump tooling, then an archive, then a non-private outbound connection within one hour.
   - Inspect: `Timestamp`, `DeviceId`, `DeviceName`, `DumpTime`, `DumpCommand`, `ArchiveName`, `ArchiveFolder`, `ArchiveProcess`, `EgressTime`, `RemoteIP`, `RemotePort`, `RemoteUrl`, `EgressProcess`, `EgressAccount`.
   - Pivot to next: `DeviceId` plus `RemoteIP` or `RemoteUrl` into Query 17.4; `ArchiveName` into Query 17.5.
7. **Query 16.3** in `16_advanced_correlation_and_anomaly_ir.kql`. Validate the same chain at process level: credential access process, archiver process, then public connection from the archiver process.
   - Inspect: `Timestamp`, `DeviceName`, `CredAccount`, `CredProcess`, `CredCommandLine`, `ArchTime`, `ArchiverProcess`, `ArchiverCommandLine`, `UploadTime`, `RemoteIP`, `RemotePort`, `RemoteUrl`.
   - Pivot to next: `RemoteIP` or `RemoteUrl` into Query 15.6 and Query 15.13; `DeviceName` into Query 17.1.
8. **Query 9.10** in `09_exfiltration_and_data_access_ir.kql`. Check archive or large file writes followed by network activity from the same process within 30 minutes.
   - Inspect: `ArchiveTime`, `NetworkTime`, `DeviceId`, `DeviceName`, `FileName`, `FolderPath`, `FileSize`, `FileInitiator`, `RemoteIP`, `RemotePort`, `RemoteUrl`, `Protocol`, `InitiatingProcessFileName`, `FileReportId`, `NetworkReportId`.
   - Pivot to next: `DeviceId` plus `FileName` or `FolderPath` into Query 17.5; `RemoteIP` into Query 17.4.

**Fields to inspect:** `DeviceId`, `DeviceName`, `AccountName`, `ProcessCommandLine`, `FileName`, `FolderPath`, `FileSize`, `SHA256`, `ActionType`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`, `InitiatingProcessAccountName`, `ArchiveName`, `ArchiveFolder`, `ArchiveTime`, `ArchiveProcess`, `UploadTime`, `RemoteIP`, `RemotePort`, `RemoteUrl`, `ReportId`.

**Pivot key to the next query:** `DeviceId` plus timestamp from the dump event, then `ArchiveName` or `FolderPath` from the archive event, then `RemoteIP` or `RemoteUrl` from the egress event.

**Interpretation clues:** An LSASS ASR block or audit event, a procdump or comsvcs MiniDump command line, a new `.dmp` file, a hive save, an archive created minutes later, and a public connection from the archive or archive host form a high-confidence chain. Approved crash dump collection, backup software, and support tooling can produce individual stages; check the process signer, folder, and whether the archive and egress align on the same device and time window. A dump without an archive or egress is still a credential theft investigation.

**Containment decision point:** If credential dumping is confirmed, isolate the source host, preserve memory before reboot, and treat all credentials that were present on the host as compromised. Rotate privileged credentials twice where required, revoke sessions and refresh tokens, and rotate machine or service secrets. If Query 4.14 or Query 16.3 confirms external upload, preserve evidence and scope other hosts with the same archive hash, destination, or account before blocking the destination. Block only high-confidence network indicators.

## Example 5: Ransomware shadow copy deletion and mass file changes

**Hypothesis:** Destructive activity has begun: shadow copies or backups were deleted, a ransom note or encrypted extension appeared, and mass file changes followed.

**Ordered query path:**

1. **Query 12.1** in `12_ransomware_and_destructive_ir.kql`. Identify shadow copy deletion through vssadmin, wmic, or PowerShell.
   - Inspect: `Timestamp`, `DeviceId`, `DeviceName`, `AccountName`, `FileName`, `ProcessCommandLine`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`, `SHA1`, `SHA256`, `ReportId`.
   - Pivot to next: `DeviceId` plus timestamp into Query 12.2 and Query 12.3.
2. **Query 12.2** in `12_ransomware_and_destructive_ir.kql`. Check backup catalog deletion and recovery disable commands.
   - Inspect: `Timestamp`, `DeviceId`, `DeviceName`, `AccountName`, `FileName`, `ProcessCommandLine`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`, `SHA1`, `SHA256`, `ReportId`.
   - Pivot to next: `DeviceId` into Query 12.3 and Query 12.11.
3. **Query 12.3** in `12_ransomware_and_destructive_ir.kql`. Confirm mass rename or modification across multiple folders in a five minute bucket.
   - Inspect: `DeviceId`, `DeviceName`, time bucket, `Files`, `Folders`, `Events`, `FirstSeen`, `LastSeen`, `SampleFiles`, `SampleProcesses`.
   - Pivot to next: `DeviceId` plus `SampleProcesses` or `FirstSeen` into Query 12.4 and Query 12.11.
4. **Query 12.4** in `12_ransomware_and_destructive_ir.kql`. Check for ransom note names and encrypted file extensions.
   - Inspect: `Timestamp`, `DeviceId`, `DeviceName`, `FileName`, `FolderPath`, `FileSize`, `SHA1`, `SHA256`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`, `ReportId`.
   - Pivot to next: `DeviceId` plus `FileName` or `FolderPath` into Query 17.1 and Query 17.5.
5. **Query 12.11** in `12_ransomware_and_destructive_ir.kql`. Correlate recovery or backup sabotage, a ransom note, and mass file changes on one device.
   - Inspect: `DeviceId`, `PrepTime`, `PrepProcess`, `PrepCommand`, `NoteTime`, `NoteName`, `NoteFolder`, `ChangedFiles`, `EncryptionStart`, `EncryptionEnd`, `PrepReportId`, `NoteReportId`.
   - Pivot to next: `DeviceId` plus `PrepTime` or `NoteTime` into Query 17.1.
6. **Query 0.25** in `00_quick_simple_hunts.kql`. Run the quick multi-stage recovery inhibition check as a second opinion.
   - Inspect: `DestructTime`, `FirstRename`, `LastRename`, `Renames`, `DeviceId`, `DeviceName`, `AccountName`, `DestructTool`, `DestructCommand`, `ReportId`.
   - Pivot to next: `DeviceId` plus `FirstRename` into Query 17.1.
7. **Query 17.1** in `17_triage_timeline_and_incident_scope_ir.kql`. Set `targetDeviceId` and the incident window. Review the full device timeline before and during encryption.
   - Inspect: `Timestamp`, `EventType`, `DeviceId`, `DeviceName`, `AccountName`, `Action`, `Detail`, `InitiatingProcessFileName`, `ProcessUniqueId`, `ReportId`.
   - Pivot to next: `ProcessUniqueId` into Query 17.3; `AccountName` into Query 17.2; `SHA256` into Query 15.2.

**Fields to inspect:** `Timestamp`, `DeviceId`, `DeviceName`, `AccountName`, `FileName`, `FolderPath`, `ProcessCommandLine`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`, `SHA1`, `SHA256`, `DestructTool`, `DestructCommand`, `PrepProcess`, `PrepCommand`, `NoteName`, `NoteFolder`, `Files`, `Folders`, `SampleFiles`, `SampleProcesses`, `ChangedFiles`, `EncryptionStart`, `EncryptionEnd`, `ReportId`.

**Pivot key to the next query:** `DeviceId` plus time of the shadow copy or backup command, then `SampleProcesses` or `PrepProcess`, then `FileName` or `FolderPath` from the ransom note and mass change results.

**Interpretation clues:** Shadow copy or backup deletion followed within minutes or hours by 100 or more renamed or modified files across multiple folders and a ransom note or encrypted extension is confirmed destructive activity. Backup or imaging software, storage migrations, and bulk update tools can create high file counts; the destructive command plus a ransom note or encrypted extension closes the gap. Query 12.11 adds the note and change count, and Query 0.25 adds the recovery inhibition plus mass rename correlation.

**Containment decision point:** Treat active mass encryption as an immediate isolation event. Isolate the device from the network, preserve memory before reboot if credential access or kernel tampering is possible, protect backups, and capture the ransom note and sample encrypted files before cleanup. Disable compromised accounts and revoke sessions. Block confirmed command and control destinations only after evidence capture, and check other hosts for the same `SHA256`, note name, and destructive command.

## Example 6: New service or Run key persistence on one endpoint

**Hypothesis:** A binary or script established persistence through a Run key or a new Windows service on one endpoint, and the persisted binary may have executed.

**Ordered query path:**

1. **Query 3.1** in `03_persistence_and_autoruns_ir.kql`. Review Run, RunOnce, and Policies Run writes.
   - Inspect: `Timestamp`, `DeviceId`, `DeviceName`, `ActionType`, `RegistryKey`, `RegistryValueName`, `RegistryValueData`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`, `InitiatingProcessAccountName`, `ReportId`.
   - Pivot to next: `DeviceId` plus `RegistryValueData` and `RegistryValueName` into Query 16.4.
2. **Query 3.3** in `03_persistence_and_autoruns_ir.kql`. Review service registry writes for ImagePath, ServiceDll, or FailureCommand.
   - Inspect: `Timestamp`, `DeviceId`, `DeviceName`, `ActionType`, `RegistryKey`, `RegistryValueName`, `RegistryValueData`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`, `InitiatingProcessAccountName`, `ReportId`.
   - Pivot to next: `DeviceId` plus `RegistryKey` and `RegistryValueData` into Query 3.4 and Query 5.6.
3. **Query 3.4** in `03_persistence_and_autoruns_ir.kql`. Confirm sc create, sc config, or New-Service execution.
   - Inspect: `Timestamp`, `DeviceId`, `DeviceName`, `FileName`, `FolderPath`, `ProcessCommandLine`, `AccountName`, `SHA256`, `ProcessId`, `ReportId`.
   - Pivot to next: `DeviceId` plus time and `ProcessCommandLine` into Query 17.1.
4. **Query 3.6** in `03_persistence_and_autoruns_ir.kql`. Check companion scheduled task creation with schtasks or Register-ScheduledTask.
   - Inspect: `Timestamp`, `DeviceId`, `DeviceName`, `FileName`, `ProcessCommandLine`, `AccountName`, `ProcessId`, `ReportId`.
   - Pivot to next: `DeviceId` plus time into Query 17.1 and Query 3.19.
5. **Query 16.4** in `16_advanced_correlation_and_anomaly_ir.kql`. Check whether the Run key image was executed on the same device within seven days.
   - Inspect: `Timestamp`, `DeviceName`, `PersistAccount`, `RegistryKey`, `RegistryValueName`, `RegistryValueData`, `PersistProcess`, `PersistCommandLine`, `ExecTime`, `ExecProcess`, `ExecParent`, `ExecCommandLine`, `ExecAccount`.
   - Pivot to next: `DeviceId` plus `ExecProcess` or `ExecCommandLine` into Query 17.1 and Query 17.3.
6. **Query 3.19** in `03_persistence_and_autoruns_ir.kql`. Review the persistence bundle summary for multiple mechanisms on the same device and day.
   - Inspect: `DeviceId`, `DeviceName`, time bucket, `PersistenceEvents`, `PersistenceTypes`, `SampleDetail`.
   - Pivot to next: `DeviceId` plus `PersistenceTypes` into Query 17.1.
7. **Query 17.1** in `17_triage_timeline_and_incident_scope_ir.kql`. Set `targetDeviceId` and the incident window. Review process, registry, file, and logon events around the persistence write.
   - Inspect: `Timestamp`, `EventType`, `DeviceId`, `DeviceName`, `AccountName`, `Action`, `Detail`, `InitiatingProcessFileName`, `ProcessUniqueId`, `ReportId`.
   - Pivot to next: `ProcessUniqueId` into Query 17.3; `AccountName` into Query 17.2; `SHA256` into Query 15.2.
8. **Query 17.3** in `17_triage_timeline_and_incident_scope_ir.kql`. Set `targetDeviceId` and the root process ID from the persistence write. Expand the process tree.
   - Inspect: `Depth`, `LineageRoot`, `DeviceId`, `DeviceName`, `AccountName`, `FileName`, `FolderPath`, `ProcessCommandLine`, `ProcessCreationTime`, `ProcessUniqueId`, `InitiatingProcessUniqueId`, `InitiatingProcessFileName`, `SHA256`, `ReportId`.
   - Pivot to next: no further query; hand off to containment or Query 17.11.

**Fields to inspect:** `Timestamp`, `DeviceId`, `DeviceName`, `ActionType`, `RegistryKey`, `RegistryValueName`, `RegistryValueData`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`, `InitiatingProcessAccountName`, `FileName`, `FolderPath`, `ProcessCommandLine`, `AccountName`, `SHA256`, `PersistenceTypes`, `PersistenceEvents`, `SampleDetail`, `ExecTime`, `ExecProcess`, `ExecParent`, `ExecCommandLine`, `ProcessUniqueId`, `InitiatingProcessUniqueId`.

**Pivot key to the next query:** `DeviceId` from the registry or service write, then `RegistryValueData` for Query 16.4 and `RegistryKey` for Query 3.4, then `ProcessUniqueId` for Query 17.3.

**Interpretation clues:** A Run key pointing to a temp, public, or user profile executable, or a service ImagePath pointing outside standard program files, is suspicious. A new service created by sc create or New-Service and then a matching process making a network connection is a strong chain. Query 16.4 is especially useful when the Run value image later executes. Legitimate software deployment and update tools write Run keys and create services; verify the binary signature, path, publisher, and change ticket. Query 3.19 reveals whether the device has multiple persistence types on the same day.

**Containment decision point:** If the Run value or service points to an unsigned or user-writable binary and Query 16.4 shows execution, isolate the device if the binary is active or communicating. Export the registry key, service configuration, and binary hash before removal. Disable and delete the service or scheduled task, remove the Run value, and rotate credentials that were present on the host. Hunt other devices for the same `RegistryValueData`, service name, and `SHA256`.

## Example 7: Software install or uninstall command investigation

**Hypothesis:** An unexpected software install, uninstall, or reinstall occurred, and the analyst needs to identify the installer, the product, the command line, and any service or registry changes it made.

**Ordered query path:**

1. **Query 14.18** in `14_software_inventory_and_change_ir.kql`. Check TVM inventory freshness before trusting inventory snapshots.
   - Inspect: `DeviceId`, `DeviceName`, `LastGathered`, `HoursSinceGather`, `GatherRows`, `Platforms`, `LastDeviceInfo`.
   - Pivot to next: `DeviceId` into Query 14.1 and Query 14.7.
2. **Query 14.1** in `14_software_inventory_and_change_ir.kql`. Confirm the licensed or installed product exists in the current inventory.
   - Inspect: `SoftwareVendor`, `SoftwareName`, `DeviceCount`, `VersionCount`, `Platforms`.
   - Pivot to next: `SoftwareName` and `SoftwareVendor` into Query 14.2 or Query 14.3 for prevalence context.
3. **Query 14.7** in `14_software_inventory_and_change_ir.kql`. Review install command lines for MSI, winget, choco, and setup executables.
   - Inspect: `Timestamp`, `DeviceId`, `DeviceName`, `AccountName`, `FileName`, `ProcessCommandLine`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`, `ReportId`.
   - Pivot to next: `DeviceId` plus `ProcessCommandLine` into Query 14.9 and Query 14.10.
4. **Query 14.8** in `14_software_inventory_and_change_ir.kql`. Review uninstall command lines, especially for security agents and management tools.
   - Inspect: `Timestamp`, `DeviceId`, `DeviceName`, `AccountName`, `FileName`, `ProcessCommandLine`, `InitiatingProcessFileName`, `ReportId`.
   - Pivot to next: `DeviceId` plus `ProcessCommandLine` into Query 14.9 and Query 14.12.
5. **Query 14.9** in `14_software_inventory_and_change_ir.kql`. Recover MSI product codes from command lines and uninstall registry keys.
   - Inspect: `ProductCode`, `FirstSeen`, `LastSeen`, `DeviceCount`, `Devices`, `Operations`, `Source`.
   - Pivot to next: `ProductCode` into Query 14.16; `DeviceId` or `Devices` into Query 14.12.
6. **Query 14.10** in `14_software_inventory_and_change_ir.kql`. Check whether the installer spawned service creation or registration utilities.
   - Inspect: `Timestamp`, `DeviceId`, `DeviceName`, `AccountName`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`, `FileName`, `ProcessCommandLine`, `ReportId`.
   - Pivot to next: `DeviceId` plus service command line into Query 3.3, Query 3.4, and Query 5.6.
7. **Query 14.12** in `14_software_inventory_and_change_ir.kql`. Review uninstall registry key creation, deletion, and value writes.
   - Inspect: `Timestamp`, `DeviceId`, `DeviceName`, `ActionType`, `RegistryKey`, `RegistryValueName`, `RegistryValueData`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`, `InitiatingProcessAccountName`, `ReportId`.
   - Pivot to next: `DeviceId` plus `RegistryKey` into Query 17.1; `InitiatingProcessFileName` into Query 17.3.
8. **Query 14.16** in `14_software_inventory_and_change_ir.kql`. Check for an MSI uninstall followed by a reinstall of the same product code on the same host within seven days.
   - Inspect: `DeviceName`, `ProductCode`, `UninstallTime`, `InstallTime`, `HoursBetween`, `UninstallCommand`, `InstallCommand`.
   - Pivot to next: no further query; cross-check the product code and command lines in Query 14.7, Query 14.8, and Query 17.1.

**Fields to inspect:** `DeviceId`, `DeviceName`, `AccountName`, `FileName`, `ProcessCommandLine`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`, `ProductCode`, `UninstallCommand`, `InstallCommand`, `SoftwareVendor`, `SoftwareName`, `SoftwareVersion`, `VersionCount`, `DeviceCount`, `RegistryKey`, `RegistryValueName`, `RegistryValueData`, `ActionType`, `HoursBetween`, `LastGathered`, `HoursSinceGather`.

**Pivot key to the next query:** `DeviceId` from the install or uninstall event, then `ProcessCommandLine` into product code discovery, then `ProductCode` from Query 14.9 into Query 14.16 and the uninstall registry queries.

**Interpretation clues:** A known installer running under a service account during a change window is expected. High-priority clues are an installer spawning `sc.exe`, `cmd.exe`, `powershell.exe`, or `regsvr32.exe`; a product installed and removed repeatedly; an uninstall of a security agent, backup agent, or management tool; or a product code seen on one device only. Queries 14.18 and 14.1 show whether the inventory snapshot is fresh and whether the product is actually present. Verify the installer hash and signer before treating it as malicious.

**Containment decision point:** Verify the binary signature, hash, publisher, and change approval before deleting anything. If the install is unauthorized and created a service or scheduled task, disable and remove the service or task, remove the installer artifacts, and rotate any credentials the installer touched. If a security or management agent was uninstalled or a product was repeatedly removed and reinstalled, escalate as potential defense evasion and isolate the host if tampering continues. Check fleet prevalence with Query 14.3 and Query 14.2 before mass action.

## Example 8: Web shell or public-facing service exploitation

**Hypothesis:** An internet-facing host was exploited through a vulnerable service, a web worker spawned a shell or compiler, and a web shell was written to the web root.

**Ordered query path:**

1. **Query 13.5** in `13_vulnerability_and_exploitation_ir.kql`. Check for exploitation, vulnerability, or CVE alerts first if an alert opened the incident.
   - Inspect: `Timestamp`, `AlertId`, `Title`, `Category`, `Severity`, `DetectionSource`, `ServiceSource`, `AttackTechniques`.
   - Pivot to next: `AlertId` into Query 13.6; `DeviceName` or `DeviceId` from evidence into Query 13.1.
2. **Query 13.6** in `13_vulnerability_and_exploitation_ir.kql`. Review the exploitation alert evidence with devices, users, processes, files, URLs, and network indicators.
   - Inspect: `AlertTime`, `AlertId`, `AlertTitle`, `Category`, `AlertSeverity`, `DetectionSource`, `ServiceSource`, `AlertTechniques`, `EvidenceTime`, `EntityType`, `EvidenceRole`, `DeviceId`, `DeviceName`, `AccountName`, `AccountUpn`, `RemoteIP`, `RemoteUrl`, `FileName`, `FolderPath`, `ProcessCommandLine`, `SHA256`, `NetworkMessageId`.
   - Pivot to next: `DeviceId` plus `EvidenceTime` into Query 13.7 and Query 17.1; `SHA256` into Query 15.2.
3. **Query 13.1** in `13_vulnerability_and_exploitation_ir.kql`. Confirm internet-facing or high-exposure status for the device.
   - Inspect: `Timestamp`, `DeviceId`, `DeviceName`, `IsInternetFacing`, `ExposureLevel`, `PublicIP`, `OSPlatform`, `OSVersion`, `SensorHealthState`.
   - Pivot to next: `DeviceId` into Query 13.3.
4. **Query 13.3** in `13_vulnerability_and_exploitation_ir.kql`. Review critical and high vulnerabilities on internet-facing hosts.
   - Inspect: `Timestamp`, `DeviceId`, `DeviceName`, `ExposureLevel`, `PublicIP`, `OSPlatform`, `OSVersion`, `Vulns`, `CVEs`, `Software`.
   - Pivot to next: `DeviceId` plus `CVEs` into Query 13.15; `DeviceId` into Query 13.7.
5. **Query 13.15** in `13_vulnerability_and_exploitation_ir.kql`. Identify public-exploit CVEs on the exposed host.
   - Inspect: `Timestamp`, `DeviceId`, `DeviceName`, `ExposureLevel`, `PublicIP`, `SoftwareVendor`, `SoftwareName`, `SoftwareVersion`, `CveId`, `VulnerabilitySeverityLevel`, `CveScore`, `PublishedDate`, `RecommendedSecurityUpdateId`, `CveTags`.
   - Pivot to next: `CveId` and `DeviceId` into patch planning and Query 13.6 for exploitation evidence.
6. **Query 13.7** in `13_vulnerability_and_exploitation_ir.kql`. Check for a web server or application runtime process spawning shells, compilers, or download utilities.
   - Inspect: `Timestamp`, `DeviceId`, `DeviceName`, `AccountName`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`, `FileName`, `FolderPath`, `ProcessCommandLine`, `ProcessIntegrityLevel`, `ReportId`.
   - Pivot to next: `DeviceId` plus time into Query 17.1; `ProcessCommandLine` into Query 2.22 if the process is a script host or LOLBin.
7. **Query 13.11** in `13_vulnerability_and_exploitation_ir.kql`. Review script or web shell file writes to web roots.
   - Inspect: `Timestamp`, `DeviceId`, `DeviceName`, `FileName`, `FolderPath`, `FileExtension`, `ActionType`, `SHA256`, `FileSize`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`, `InitiatingProcessAccountUpn`, `ReportId`.
   - Pivot to next: `DeviceId` plus `SHA256` and `FolderPath` into Query 7.2 and Query 17.5.
8. **Query 7.2** in `07_payload_and_file_activity_ir.kql`. Confirm web shell extension creation or modification under web roots.
   - Inspect: `Timestamp`, `DeviceId`, `DeviceName`, `FileName`, `FolderPath`, `SHA1`, `SHA256`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`, `ReportId`.
   - Pivot to next: `SHA256` into Query 15.2 and Query 15.14; `DeviceId` plus time into Query 17.1.
9. **Query 17.1** in `17_triage_timeline_and_incident_scope_ir.kql`. Set `targetDeviceId` and the incident window. Review the full device timeline around exploitation and web shell write.
   - Inspect: `Timestamp`, `EventType`, `DeviceId`, `DeviceName`, `AccountName`, `Action`, `Detail`, `InitiatingProcessFileName`, `ProcessUniqueId`, `ReportId`.
   - Pivot to next: `ProcessUniqueId` into Query 17.3; `AccountName` into Query 17.2.

**Fields to inspect:** `AlertId`, `AlertTitle`, `AlertSeverity`, `AttackTechniques`, `EvidenceRole`, `DeviceId`, `DeviceName`, `IsInternetFacing`, `ExposureLevel`, `PublicIP`, `OSPlatform`, `OSVersion`, `CveId`, `CveScore`, `SoftwareVendor`, `SoftwareName`, `SoftwareVersion`, `CveTags`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`, `FileName`, `FolderPath`, `FileExtension`, `ProcessCommandLine`, `ProcessIntegrityLevel`, `SHA256`, `RemoteIP`, `RemoteUrl`.

**Pivot key to the next query:** `AlertId` to alert evidence, then `DeviceId` plus evidence timestamp to web server process activity, then `FolderPath` and `SHA256` to web shell file events, then `DeviceId` plus `ProcessUniqueId` to process lineage.

**Interpretation clues:** A web worker such as `w3wp.exe`, `httpd.exe`, `nginx.exe`, `java.exe`, or `node.exe` spawning `cmd.exe`, `powershell.exe`, `sh`, or a compiler is a strong exploitation signal on a production web host. A new script file in a web root with a command line from the web worker, immediately followed by outbound traffic or new local accounts, closes the chain. Build servers and development hosts can spawn compilers from runtimes; check host role and change windows. Public exploit availability in Query 13.15 raises priority but is not proof of exploitation without Query 13.6, Query 13.7, or Query 13.11.

**Containment decision point:** Preserve web server logs and memory before recycling application pools or rebooting. Isolate the host if a web shell or web-worker-to-shell chain is confirmed, block the offending public path or source IP at the edge, hash and remove the web shell after collection, rotate application secrets and machine keys, and patch the entry vulnerability. Hunt other equivalent hosts for the same `SHA256`, web root file name, and worker-to-shell command line.

## Example 9: OAuth app or SaaS compromise

**Hypothesis:** A risky or newly consented OAuth application, or a compromised cloud account, gained access to SaaS data or performed privileged administrative actions.

**Ordered query path:**

1. **Query 11.1** in `11_cloud_and_saas_ir.kql`. Review risky OAuth apps with high privilege or tenant-wide admin consent.
   - Inspect: `AppName`, `OAuthAppId`, `ServicePrincipalId`, `AppStatus`, `VerifiedPublisher`, `RiskScore`, `PrivilegeLevel`, `ConsentedUsers`, `LastUsed`, `Owners`, `PermissionSet`, `Apps`.
   - Pivot to next: `OAuthAppId` and `ServicePrincipalId` into Query 11.2 and Query 1.13.
2. **Query 11.2** in `11_cloud_and_saas_ir.kql`. Check whether the app was newly added or modified in the last 30 days.
   - Inspect: `Timestamp`, `OAuthAppId`, `ServicePrincipalId`, `AppName`, `AddedOnTime`, `LastModifiedTime`, `AppStatus`, `VerifiedPublisher`, `PrivilegeLevel`, `Permissions`, `ConsentedUsersCount`, `IsAdminConsented`, `AppOrigin`, `AppOwnerTenantId`, `RiskScore`, `AssignedRoles`.
   - Pivot to next: `OAuthAppId` or `AppName` into Query 1.13; `AccountObjectId` from consent events into Query 17.2.
3. **Query 1.13** in `01_identity_and_access_ir.kql`. Review OAuth consent grants and app registration events.
   - Inspect: `ActionType`, `ActivityType`, `AccountObjectId`, `AccountDisplayName`, `IPAddress`, `CountryCode`, `Events`, `Actors`, `Targets`, `FirstSeen`, `LastSeen`.
   - Pivot to next: `AccountObjectId` plus `IPAddress` into Query 17.2 and Query 17.9.
4. **Query 16.6** in `16_advanced_correlation_and_anomaly_ir.kql`. Check for a risky sign-in followed by a cloud admin action on the same account.
   - Inspect: `SignTime`, `SignAccountUpn`, `SignIP`, `SignCountry`, `SignApp`, `RiskLevelAggregated`, `RiskState`, `CloudTime`, `CloudApp`, `CloudAction`, `CloudActivity`, `CloudObject`, `CloudObjectType`, `CloudIP`, `CloudCountry`, `CloudAccountDisplayName`.
   - Pivot to next: `SignAccountUpn` plus `SignIP` into Query 11.3 and Query 11.17.
5. **Query 11.3** in `11_cloud_and_saas_ir.kql`. Review cloud role and member assignments.
   - Inspect: `ActionType`, `ActivityType`, `AccountObjectId`, `AccountDisplayName`, `IPAddress`, `CountryCode`, `Events`, `Targets`, `FirstSeen`, `LastSeen`.
   - Pivot to next: `AccountObjectId` plus `IPAddress` into Query 11.17.
6. **Query 11.17** in `11_cloud_and_saas_ir.kql`. Review recent administrative cloud operations for the affected account or application.
   - Inspect: `Timestamp`, `ActionType`, `ActivityType`, `Application`, `AccountObjectId`, `AccountDisplayName`, `IPAddress`, `CountryCode`, `ObjectName`, `ReportId`.
   - Pivot to next: `AccountObjectId` plus `IPAddress` into Query 11.4 and Query 11.5.
7. **Query 11.4** in `11_cloud_and_saas_ir.kql`. Check for MFA or authentication method changes.
   - Inspect: `ActionType`, `ActivityType`, `AccountObjectId`, `AccountDisplayName`, `IPAddress`, `CountryCode`, `ObjectName`, `Events`, `Targets`, `FirstSeen`, `LastSeen`.
   - Pivot to next: `AccountObjectId` plus `IPAddress` into Query 17.2 and Query 11.5.
8. **Query 11.5** in `11_cloud_and_saas_ir.kql`. Check for mass cloud file downloads or access by the account or application.
   - Inspect: `AccountObjectId`, `AccountDisplayName`, `Application`, `IPAddress`, `CountryCode`, `Events`, `Objects`, `IPs`, `FirstSeen`, `LastSeen`.
   - Pivot to next: `AccountObjectId` plus `Application` and `IPAddress` into Query 9.7 and Query 11.14.
9. **Query 11.14** in `11_cloud_and_saas_ir.kql`. Review storage account mass reads and anonymous access.
   - Inspect: `StorageAccount`, `StorageContainer`, `ServiceType`, `AuthenticationType`, `AccountUpn`, `IpAddress`, `Location`, `Events`, `Successful`, `Failed`, `Reads`, `Anonymous`, `Bytes`, `FirstSeen`, `LastSeen`.
   - Pivot to next: `StorageAccount` and `AccountUpn` or `IpAddress` into Query 17.9; `AccountObjectId` into Query 17.2.
10. **Query 17.9** in `17_triage_timeline_and_incident_scope_ir.kql`. Set `targetAccountObjectId` and `targetIP`. Review the cloud app activity timeline.
   - Inspect: `Timestamp`, `ActionType`, `Application`, `AccountDisplayName`, `AccountObjectId`, `IPAddress`, `CountryCode`, `UserAgent`, `IsAdminOperation`, `ObjectName`, `ObjectType`, `AdditionalFields`, `ReportId`.
   - Pivot to next: no further query; use Query 17.2 for the identity timeline and Query 17.11 for the cross-table view.

**Fields to inspect:** `OAuthAppId`, `ServicePrincipalId`, `AppName`, `AppStatus`, `VerifiedPublisher`, `RiskScore`, `PrivilegeLevel`, `Permissions`, `IsAdminConsented`, `ConsentedUsersCount`, `AppOrigin`, `AppOwnerTenantId`, `AssignedRoles`, `AddedOnTime`, `LastModifiedTime`, `AccountObjectId`, `AccountDisplayName`, `AccountUpn`, `IPAddress`, `CountryCode`, `UserAgent`, `ActionType`, `ActivityType`, `IsAdminOperation`, `ObjectName`, `ObjectType`, `Events`, `Objects`, `Anonymous`, `Bytes`, `ReportId`.

**Pivot key to the next query:** `OAuthAppId` or `ServicePrincipalId` to app registration and consent events, then `AccountObjectId` plus `IPAddress` to admin actions and file access, then `StorageAccount` or `Application` for the SaaS data timeline.

**Interpretation clues:** A newly added app with high privilege, tenant-wide admin consent, an unverified publisher, or a high risk score is high priority. A consent event followed by an admin role assignment, MFA method change, or mass download from the same account and IP closes an account or app compromise chain. Legitimate app onboarding, publisher verification gaps, and admin automation can create individual hits; check change records, publisher identity, permission set, and whether the account used a new device, IP, or user agent. Query 11.6 can add anonymous proxy context, and Query 1.13 corroborates consent with the account identity.

**Containment decision point:** If a risky or newly consented app is confirmed, disable the service principal or app, revoke OAuth consent and user sessions, rotate client secrets and certificates, and remove unauthorized role assignments. Capture app permissions, consent events, and object access evidence first. If the account is compromised, reset its credentials, revoke refresh tokens, and remove unauthorized MFA methods. Restrict the application and hunt for the same `OAuthAppId`, `IPAddress`, and `UserAgent` across the tenant.

## Example 10: IOC hash or IP prevalence hit

**Hypothesis:** A supplied file hash or IP indicator matched in the environment, and the analyst must decide whether it is rare and malicious or common and benign before containment.

**Ordered query path:**

1. **Query 15.12** in `15_ioc_hunting_and_prevalence_ir.kql`. Replace the placeholder hashes in the indicator lists. Check process creation hits for SHA-256 and SHA-1.
   - Inspect: `Timestamp`, `DeviceId`, `DeviceName`, `AccountName`, `FileName`, `FolderPath`, `SHA256`, `SHA1`, `ProcessCommandLine`, `InitiatingProcessFileName`, `ReportId`.
   - Pivot to next: `SHA256` into Query 15.1 and Query 15.2.
2. **Query 15.1** in `15_ioc_hunting_and_prevalence_ir.kql`. Measure how many devices and executions share the hash across the tenant.
   - Inspect: `SHA256`, `DeviceCount`, `ExecutionCount`, `FirstSeen`, `LastSeen`, `Names`, `FleetDevices`.
   - Pivot to next: `SHA256` into Query 15.2; if the hash is new to the tenant, run Query 15.10.
3. **Query 15.2** in `15_ioc_hunting_and_prevalence_ir.kql`. Review rare hash executions with full process detail.
   - Inspect: `Timestamp`, `DeviceId`, `DeviceName`, `AccountName`, `FileName`, `FolderPath`, `SHA256`, `ProcessCommandLine`, `InitiatingProcessFileName`, `DeviceCount`.
   - Pivot to next: `DeviceId` plus `SHA256` into Query 15.16; `DeviceId` plus time into Query 17.1.
4. **Query 15.10** in `15_ioc_hunting_and_prevalence_ir.kql`. Check whether the hash first appeared in the last seven days against a 90-day baseline.
   - Inspect: `SHA256`, `FirstSeen`, `DeviceCount`, `Names`, `Paths`.
   - Pivot to next: `SHA256` into Query 15.16 and `DeviceId` from Query 15.2 into Query 17.1.
5. **Query 15.13** in `15_ioc_hunting_and_prevalence_ir.kql`. Replace placeholder IPv4, domain, and URL indicators. Check network event hits.
   - Inspect: `Timestamp`, `DeviceId`, `DeviceName`, `ActionType`, `RemoteIP`, `RemotePort`, `RemoteUrl`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`, `InitiatingProcessAccountName`, `ReportId`.
   - Pivot to next: `RemoteIP` into Query 15.5 and Query 15.6; `DeviceId` plus `RemoteIP` into Query 17.4.
6. **Query 15.5** in `15_ioc_hunting_and_prevalence_ir.kql`. Measure public remote IP prevalence across devices.
   - Inspect: `RemoteIP`, `DeviceCount`, `ConnectionCount`, `Ports`, `Processes`.
   - Pivot to next: `RemoteIP` into Query 15.6.
7. **Query 15.6** in `15_ioc_hunting_and_prevalence_ir.kql`. Review rare public IP connections with process context.
   - Inspect: `Timestamp`, `DeviceId`, `DeviceName`, `RemoteIP`, `RemotePort`, `RemoteUrl`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`, `InitiatingProcessAccountName`, `DeviceCount`.
   - Pivot to next: `DeviceId` plus `RemoteIP` into Query 17.4; `DeviceId` plus process into Query 6.5.
8. **Query 15.14** in `15_ioc_hunting_and_prevalence_ir.kql`. Replace the placeholder indicators and run the multi-table IOC sweep across process, file, image, network, and events.
   - Inspect: `Timestamp`, `DeviceId`, `DeviceName`, `Source`, `Evidence`, `Detail`, `Actor`.
   - Pivot to next: `DeviceId` plus `Source` and `Evidence` into Query 17.1; `SHA256` or `RemoteIP` into Query 15.16.
9. **Query 15.16** in `15_ioc_hunting_and_prevalence_ir.kql`. Confirm the high-confidence chain: rare IOC process followed by public outbound connection within one hour.
   - Inspect: `DeviceName`, `FileName`, `FolderPath`, `SHA256`, `DeviceCount`, `HashTime`, `NetTime`, `RemoteIP`, `RemotePort`, `RemoteUrl`, `MatchesIocNetwork`, `ProcessCommandLine`.
   - Pivot to next: `DeviceName` or `DeviceId` from Query 15.2 into Query 17.10; `RemoteIP` into Query 17.4.
10. **Query 17.10** in `17_triage_timeline_and_incident_scope_ir.kql`. Set `targetSHA256`, `targetIP`, and `targetAccount`. Review the hash, IP, and account scope summary.
   - Inspect: `PivotType`, `DeviceId`, `DeviceName`, `AccountName`, `ObjectDetail`, `Hits`, `FirstSeen`, `LastSeen`.
   - Pivot to next: no further query; run Query 15.17 to rank accounts and devices by rare-hash executions, then Query 17.1 for each rare host.

**Fields to inspect:** `SHA256`, `SHA1`, `FileName`, `FolderPath`, `ProcessCommandLine`, `InitiatingProcessFileName`, `AccountName`, `DeviceId`, `DeviceName`, `DeviceCount`, `ExecutionCount`, `FirstSeen`, `LastSeen`, `Names`, `Paths`, `RemoteIP`, `RemotePort`, `RemoteUrl`, `InitiatingProcessCommandLine`, `InitiatingProcessAccountName`, `Hits`, `FleetDevices`, `MatchesIocNetwork`, `ReportId`.

**Pivot key to the next query:** `SHA256` from process creation into hash prevalence and first-seen queries, then `RemoteIP` into IP prevalence and connection detail, then `DeviceId` into the device timeline and scope summary. Use `DeviceName` from Query 15.16 to reconnect to `DeviceId` when needed.

**Interpretation clues:** A hash on one or two devices with a user-writable path, an unsigned or unusual process, a suspicious command line, and a public outbound connection is high confidence. A hash on hundreds of devices is likely a signed vendor binary until proven otherwise. A public IP seen on one or two devices can still be a CDN or cloud edge; check the process, URL, port, and regularity. Query 15.10 separates a genuinely new hash from an old low-prevalence hash. Query 15.16 adds the rare-process plus outbound connection test, and Query 15.17 shows which accounts run rare binaries.

**Containment decision point:** Do not block an indicator from prevalence alone. If Query 15.2 and Query 15.16 confirm a rare hash with suspicious lineage and outbound activity, isolate the rare-hit hosts, preserve memory and the binary, and block the hash, IP, or URL only after high-confidence confirmation. If the indicator is common and signed, record the false positive and tune the indicator list. After containment, use Query 15.17 and Query 15.14 to confirm the blast radius and check whether other accounts or hosts executed the same indicator.
