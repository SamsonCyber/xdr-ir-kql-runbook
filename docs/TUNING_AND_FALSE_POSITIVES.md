# Tuning and False Positives

This guide is the operator companion to `docs/IR_RUNBOOK.md` and `docs/QUERY_AUTHORING_STANDARD.md`. It explains how to baseline a query before it becomes a detection, which telemetry patterns in this library produce the most noise, and how to tune each one without hollowing it out.

All numbers in this document are starting points to test against your own baseline. None of them come from live tenant measurements. Replace every starting point with evidence from your own environment.

## 1. Baseline Before You Enable

A query is not a detection until you know what it returns on a normal day. Run it in hunting mode first, unchanged except for the time window.

| Stage | Window | What to record | Question to answer |
|---|---|---|---|
| Sanity check | 24 hours | Row count, error, empty-result signal | Does the query run against the current schema and return anything at all? |
| Short baseline | 7 days | Daily row count, top 15 rows, top noise fields | What repeats every day, and what is a once-only outlier? |
| Long baseline | 14 days | Row count trend, weekday/weekend split, first-seen dates | Is the noise stable, seasonal, or a rolling deployment wave? |
| Gap check | After 14 days | Rows that had no evidence field worth triaging | Is the query answering a real question or just counting? |

Record one row per day per query in the tuning worksheet in Section 9. Do not skip the short baseline because the first run looks quiet: a query that returns zero rows can be broken, not clean.

Baseline rules:

1. Run the query exactly as written. Do not add exclusions while you are still measuring noise; you will not know what you removed.
2. Keep the window in the query body during baseline. Custom Detections replace the lookback with the rule configuration.
3. Baseline the query at the scope you intend to deploy it. A fleet summary and a per-device rule have different noise floors.
4. Sample the top rows by volume and by rarity. The loud rows are the ones to exclude. The rare rows are the ones the detection exists for.
5. Record the field that makes each noisy row benign. "Exchange health service" is not a reason. `InitiatingProcessFolderPath` plus signer plus parent process is a reason.

## 2. Noisy Telemetry Patterns

The table lists the patterns most likely to swamp an analyst. Each section below gives concrete levers.

| Pattern | Query families | Main noise source |
|---|---|---|
| Rare IP and domain prevalence | 6.1, 6.2, 6.3, 15.6 to 15.10, 16.10 | CDNs, update services, telemetry, short retention windows |
| LOLBin command lines | 0.1, 2.6 to 2.10, 2.14, 2.16 | Installer and management scripts calling the same binaries |
| PowerShell | 0.3, 0.13, 2.4, 2.5, 2.21, 6.19 | Endpoint management, monitoring agents, helpdesk scripts |
| Scheduled tasks | 0.8, 3.5, 3.6, 3.20, 5.7 | Software deployment and updater tasks |
| Service creation | 3.3, 3.4, 5.5, 5.6 | Agent installs, patch cycles, driver updates |
| Remote logons | 5.1, 5.2, 5.4, 5.14, 5.15, 5.17 | Admin servers, jump hosts, scanners, backup accounts |
| Cloud action type contains filters | 9.4, 9.5, 11.1 to 11.17 | Broad substring matches on action names |
| Email URL clicks | 10.x family, 16.5 | Safe-link rewrites, newsletters, marketing redirects |
| Software inventory | 14.x family | Snapshot tables with no time filter and long tails of stale software |
| Vulnerability queries | 0.19, 13.x family | Internet-facing host inventory and patch lag |
| Threshold and rate queries | 1.1, 1.2, 4.10 to 4.12, 4.16, 5.13, 9.3, 12.3 | Fixed thresholds that do not match tenant size |

### 2.1 Rare IP and Domain Prevalence

Queries: 6.1, 6.2, 6.3, 16.10, and the prevalence queries in 15.

Why it is noisy:

- `Devices <= 2` in 6.1 and 6.3 matches infrastructure that is normal but rarely contacted in a 7-day window: vendor telemetry, update endpoints, regional CDN nodes, certificate services.
- 6.2 compares one day against a baseline and catches new CDN edges and first-visit sites.
- Short baseline windows make almost everything rare on a small fleet.

Levers:

1. Threshold. Treat `Devices <= 2` as a starting point. On fleets under 100 devices, move to a percentage rule or compare against the count of devices contacting the destination's parent domain. On large fleets, a fixed count of 5 to 10 is often calmer.
2. Window. Baseline first-seen queries on 14 to 30 days before you trust the "new" label. Run 6.2 against `ago(30d)` retention, not 7 days.
3. Entity scoping. Scope to devices and accounts in scope, not the whole fleet, when you are hunting an incident. Fleet-wide prevalence belongs in 15.
4. Split. Split behavioral signal from infrastructure reputation. "Rare process to rare IP" (6.3, 16.10) is a different detection from "rare IP alone" (6.1). Publish the first as a detection if you must; keep the second as a hunting query.
5. Allowlist by behavior. Exclude a destination only for a named process, signer, or port. Excluding an IP everywhere removes the evidence when an attacker uses the same hosting provider.

### 2.2 LOLBin Command Lines

Queries: 0.1, 0.2, 2.6, 2.7, 2.8, 2.9, 2.10, 2.14, 2.16.

Why it is noisy:

- msiexec, rundll32, regsvr32, certutil, bitsadmin, curl, tar, and cmd.exe are used by legitimate installers, device management, and drivers.
- Command-line regex patterns match substrings, so an argument list can hit by coincidence.

Levers:

1. Threshold. Do not threshold these. Threshold the summary, not the per-event row.
2. Argument specificity. Keep the flags that define abuse: `-enc`, `-urlcache`, `-decode`, `regsvr32 /s /u /i`, `msbuild` on a `.proj`, `mshta` on a remote URL. Drop the bare binary name unless paired with a parent.
3. Parent and path. Add `InitiatingProcessFileName` and `InitiatingProcessFolderPath` conditions. The same command from `C:\Program Files\Vendor\` and from `C:\Users\Public\` is not the same event.
4. Signer. For process rows, `ProcessVersionInfoCompanyName` and `InitiatingProcessSignerType` are stronger than file name. Prefer a signer allowlist over a name allowlist where both are available.
5. Split. Publish an allowed-admin-script rule separately from the general hunt. When a helpdesk script becomes noisy, exclude that exact script hash and account in the rule, and keep the broader query in hunting for the next script.
6. Time window. For install waves, restrict the rule to `ago(1d)` lookback and let the deployment window pass before judging noise.

### 2.3 PowerShell

Queries: 0.3, 0.13, 2.4, 2.5, 2.21, 6.19.

Why it is noisy:

- Encoded commands appear in endpoint management, monitoring, and remote support products.
- AMSI and script block queries can return large volumes of management content.

Levers:

1. Threshold. None on the event row. For 2.21 and 0.13, require at least one abuse indicator (download cradle, credential path, `FromBase64String`, `iex`, `Invoke-WebRequest`) before the encoded flag matters.
2. Scope by process and account. `powershell.exe` from a management agent context is different from `powershell.exe` spawned by `winword.exe` or `outlook.exe` (0.1, 2.1, 2.2).
3. Account scoping. Exclude named service accounts only after reviewing their full command-line history for the 14-day baseline.
4. Time window. For 2.21, use a short window and summarize per device and account; raw AMSI rows are not a detection.
5. Split. Separate "encoded PowerShell from an interactive user session" from "encoded PowerShell from a service or management context". Publish the first; hunt the second.

### 2.4 Scheduled Tasks

Queries: 0.8, 3.5, 3.6, 3.20, 5.7.

Why it is noisy:

- TaskCache registry writes (3.5) fire for every task update, including updater and telemetry tasks.
- `schtasks /create` appears in deployment tools and imaging scripts.

Levers:

1. Threshold. Do not threshold per event. Use 3.20 as the correlation layer and require a matching task file write within minutes.
2. Task path. Add `RegistryKey` path filters for the task folder if your noisy vendor tasks live in a known folder. Prefer excluding a named task path over excluding a parent process.
3. Account scoping. SYSTEM task creation by a known management binary is lower value than a user-created task. Keep user-context task creation at higher tier.
4. Entity scoping. On servers, restrict to the server scope where scheduled task creation by unfamiliar accounts is rare.
5. Split. Publish "scheduled task created by a non-standard account" on `AccountName` and `InitiatingProcessFileName`, and keep `schtasks /s` remote task creation (5.7) as its own rule.

### 2.5 Service Creation

Queries: 3.3, 3.4, 5.5, 5.6.

Why it is noisy:

- Patch cycles create and modify services constantly.
- `sc.exe config` and `New-Service` appear in normal agent installs.

Levers:

1. Threshold. Event-level, no threshold. Use 3.19 or 5.16 to judge combinations.
2. Value filtering. 3.3 already limits to `ImagePath`, `ServiceDll`, and `FailureCommand`. Add a path filter on `RegistryValueData`: a service whose image is in System32 versus one in Temp or AppData.
3. Change detection. Compare `RegistryValueData` against the classic path prefixes; a service install whose `ImagePath` points outside a known software folder is the signal.
4. Account scoping. Exclude the deployment accounts and their parent processes after a 14-day review, not before.
5. Split. Keep "service registry value written" (3.3) separate from "service install command line" (3.4) so you can tune them independently. They fail for different reasons.

### 2.6 Remote Logons

Queries: 5.1, 5.2, 5.4, 5.14, 5.15, 5.17, 4.11, 4.12.

Why it is noisy:

- Jump hosts, backup servers, vulnerability scanners, and admin workstations generate the bulk of type 3 and type 10 logons.
- First-seen pairs (5.15) fire during normal staff movement.

Levers:

1. Threshold. For failure bursts (5.14, 5.17), start where the query sits and raise it after you see the daily top talkers. Rank by source IP before you pick a number.
2. Entity scoping. Exclude management subnets with a comment naming the team. Scope by device set for server tiers.
3. Logon type. Type 3 SMB is the loudest. Type 10 RDP from a non-admin subnet is more interesting.
4. Account scoping. Service and backup accounts need their own rule rather than a global exclusion.
5. Split. Separate interactive remote logons (5.1) from service-style logons (5.2). Keep the failure-burst query (5.14) as a summary with a per-hour threshold.

### 2.7 Cloud Action Type Contains Filters

Queries: 9.4, 9.5, 11.x family, and any query using `ActionType contains`.

Why it is noisy:

- Substring matches on action names catch both benign admin work and noisy sync activity.
- Cloud tables vary by connector, so the action strings you match depend on what your tenant emits.

Levers:

1. Threshold. Require volume or a per-entity count when the action name is broad.
2. Action list. Replace `contains` with an explicit `in~ (...)` list once you have seen the exact `ActionType` strings in your tenant for 7 days. Keep the exact string list in a comment in the query for the next reviewer.
3. Entity scoping. Scope to OAuth app, target user, or resource id, rather than tenant wide.
4. Time window. Sync and migration jobs are seasonal. Compare 14-day periods, not one day.
5. Split. Publish high-signal explicit actions (consent grant, role assignment, key vault access) as detections and keep broad contains filters as hunting queries.

### 2.8 Email URL Clicks

Queries: 10.x family, 16.5.

Why it is noisy:

- Safe-link rewriting changes the URL that appears in the click table.
- Newsletters, marketing redirects, and link tracking services produce clicks on rarely clicked domains.

Levers:

1. Threshold. No threshold per click. Use the delivery table to judge reputation, not the click count.
2. Join on the right key. Correlate clicks to `NetworkMessageId` and recipient before deciding, not just the domain.
3. Domain hygiene. Allowlist internal redirectors and known marketing domains by exact hostname, with a comment and review date.
4. Scope to campaign. When hunting a campaign, scope to the sender, subject, and URL set from the incident.
5. Split. Publish "click followed by a process or network event to the same host" (16.5) as the detection, and keep raw click volume in hunting.

### 2.9 Software Inventory

Queries: 14.x family.

Why it is noisy:

- `DeviceTvmSoftwareInventory` is a current snapshot with no per-event time flow.
- Rare software on a snapshot list is often old and unrelated to the incident.

Levers:

1. Threshold. Rank by `DeviceCount` and read the tail. Use a rarity tag rather than a hard filter.
2. Time. Use snapshot inventory for scope, not for chronology. Pair it with `DeviceProcessEvents` and `DeviceRegistryEvents` when you need install timing.
3. Entity scoping. Scope to the incident device set or a server tier.
4. Split. Keep "what is installed" and "how it arrived" as separate queries and separate reports.

### 2.10 Vulnerability Queries

Queries: 0.19, 13.x family.

Why it is noisy:

- The inventory of vulnerable and internet-facing hosts is large and changes with patch cycles.
- Severity alone does not tell you whether exploitation is present.

Levers:

1. Threshold. Rank by exploit availability and internet exposure rather than CVE severity alone.
2. Scope. Publish detection on exploitation behavior (13.x behavior queries), not on the existence of a vulnerability.
3. Time window. Re-run after patch windows rather than daily.
4. Split. Exposure inventory stays a report. Exploitation behavior becomes the detection.

## 3. Tuning Levers in Order

Apply levers in this order. Earlier levers preserve more evidence.

| Order | Lever | Why first | Risk if skipped |
|---|---|---|---|
| 1 | Time window | Cheapest change, no loss of meaning | You judge a deployment wave as chronic noise |
| 2 | Entity scope | Removes whole benign populations | You exclude a field instead of a population |
| 3 | Field specificity | Add parent, signer, path, account conditions | A broad substring match survives |
| 4 | Explicit allowlist | Exclude exact process, signer, host, or account | You exclude a shared infrastructure provider |
| 5 | Threshold | Raise after you know the distribution | A fixed number misfits your fleet size |
| 6 | Split the detection | Two narrow detections beat one broad one | Every new vendor re-opens the same alert |

Exclusion hygiene rules:

1. Exclude the narrowest field possible. Prefer `SHA256` over `FileName`, `FolderPath` over `FileName`, `InitiatingProcessFileName` plus parent over the reaction alone.
2. Never exclude a field that is also evidence. Do not exclude a command-line substring that the query exists to find.
3. Every exclusion gets a comment with the reason and the date it was added.
4. Re-check exclusions after 7 days. An exclusion that no longer fires can go.
5. Keep temporary incident exclusions in a separate rule, not in the shared query, and delete them when the incident closes.
6. Never exclude a whole table, device, or domain as a blanket rule without an owner and a review date.

## 4. False Positive Classes That Must Never Be Auto-Blocked

The query library is read-only by design. When you turn a query into a Custom Detection, keep automatic response actions off until the class below has been reviewed by a person.

| Class | Typical queries | Why it is dangerous to auto-block | Minimum action |
|---|---|---|---|
| Vulnerability scanners and asset inventory | 5.13, 5.14, 5.17, 11.x | Scanners sweep every host and every account by design | Allowlist by scanner service account and source IP, comment and review date |
| CDNs and cloud edge | 6.1, 6.2, 6.3, 16.10 | Shared hosting changes IPs daily; blocking one breaks many | No block from prevalence alone; require process and hash context |
| Shared proxies and egress gateways | 6.7, 6.8, 6.9 | One IP fronts many users and apps | Scope to process, never block a shared egress IP |
| Management and remote support tools | 2.5, 2.7, 5.4, 5.11, 8.15 | Admin tooling legitimately runs the same binaries | Allowlist by managed device tag and admin account |
| Backup software | 12.1, 12.2, 12.6, 12.12 | Shadow copy and service operations are normal for backup | Identify by product process path and service account |
| Approved admin scripts | 0.1, 2.4, 2.6, 2.10 | Scheduled scripts run encoded or chained commands | Allowlist by script hash and hosting account, keep the path |
| Identity and mail provisioning systems | 1.8, 1.16, 11.3 | Bulk changes are normal for HR-driven workflows | Allowlist by source IP and service principal |
| Security tooling and pen tests | 8.x family | Security operations disable controls and test rules | Require ticket reference; never auto-block the test account |

Rule of thumb: the response action requires a stronger evidence bar than the alert. An alert that fires on infrastructure reputation alone never gets an automatic block.

## 5. Tuning Without Turning a Detection Into a Rubber Stamp

Noise reduction is not the goal. A rule that returns nothing is useless. Protect the evidence while you tune.

1. Keep evidence fields in the projection. Do not trim `ProcessCommandLine`, `RegistryKey`, `RegistryValueData`, `AccountName`, or `SHA256` because they are wide. Trim `Timestamp` ordering and unused metadata instead.
2. Preserve a sample before you add an exclusion. Export five rows of the noisy class and store them with the tuning record. If the exclusion later looks wrong, you still have the evidence.
3. Record the reason. Every threshold or exclusion carries a reason, a date, and the query ID. "Added by analyst" is not a reason.
4. Review after 7 days. Re-run the tuned query at the original baseline window and compare row counts against the pre-tune baseline.
5. Check that the rule still catches the case it was written for. Keep a regression sample: one confirmed malicious row from an incident, or a known synthetic test. If the tuned rule no longer fires on it, the exclusion is too broad.
6. Do not delete a query because it is noisy. Demote it to Hunting-Only and write down why.
7. Change one lever at a time. Two simultaneous changes make the 7-day review worthless.

Signs a detection has become a rubber stamp:

- The exclusion list is longer than the query.
- The rule has never fired since it was tuned.
- Every exclusion says "known good" with no field, hash, or owner.
- The threshold was raised repeatedly without a baseline record.
- The projection no longer shows the field the rule is named for.
- The rule is only reviewed after an incident, never before.

## 6. Query-Specific Starting Points

Read each row as "start here and verify from your baseline".

| Query | Noise driver | Starting point | First lever |
|---|---|---|---|
| 6.1, 6.3 | Rare remote IP per device count | `Devices <= 2` | Raise count or add process/parent context |
| 6.2 | New domain against short baseline | 1 day recent against 29 days prior | Confirm 14 day minimum baseline |
| 6.4, 6.5, 6.6 | Long-lived or periodic connections | Active hours and connection counts as written | Require process context, then interval stability |
| 6.7 | Uncommon ports | Port allowlist | Add approved application ports |
| 0.3, 2.4, 2.5 | Encoded or hidden PowerShell | No threshold | Require abuse indicator or non-management parent |
| 2.6 to 2.10 | LOLBins | Regex flags as written | Add path, signer, or account condition |
| 3.3, 3.4 | Service creation | All writes | Filter by `RegistryValueData` path and account |
| 3.5, 3.6 | Task creation | All creates | Correlate with 3.20; exclude named task folders |
| 4.10, 4.11, 4.12, 4.16 | Failure summaries | 20 failures per account per hour; 6 to 8 accounts per IP | Rank top talkers before setting the number |
| 5.13, 5.14, 5.17 | Sweep and failure bursts | As written | Scope to non-scanner subnets |
| 9.3, 12.3 | Mass file rename | Per device counts | Raise with share scope in mind |
| 11.1, 11.3 | Consent and role changes | All events | Exclude approved provisioning principal |
| 10.x, 16.5 | URL click volume | All clicks | Correlate by `NetworkMessageId` and post-click host |
| 14.x | Inventory tail | Rarity ranking | Snapshot scope, not detection |
| 13.x, 0.19 | Vulnerability exposure | All vulnerable hosts | Separate exposure report from exploitation detection |

## 7. From Hunting Query to Custom Detection

1. Confirm the query is `CustomDetection-Ready` in its header. If it is `Hunting-Only`, do not convert it; either split a single-table detection out of it or keep hunting.
2. Run the short and long baselines in Section 1.
3. Remove the trailing `order by` per the standard; queries already have inline ago()/datetime() windows and no let declarations.
4. Keep the evidence projection. Do not replace it with a count-only summary.
5. Add approved exclusions with reasons and review dates.
6. Record the baseline, the threshold, and the sample rows in the tuning worksheet.
7. Enable with response actions off for the first 7 days.
8. Review at day 7 and day 14. Record whether it was promoted, retuned, demoted, or retired.

## 8. Review Cadence and Rollback

| Interval | Check | Action |
|---|---|---|
| Day 1 | Query runs, no schema errors | Fix before proceeding |
| Day 7 | Row count versus baseline, top noise class | Retune one lever or promote |
| Day 14 | Stability, false positive class, evidence quality | Promote, demote, or retire |
| Monthly | Exclusions still needed, table availability, connector health | Clean up stale exclusions |
| After incident | Did the query find the incident first, or miss it? | Record the lesson in the tuning worksheet |

Rollback is cheap. If a tuned rule misses a confirmed case, restore the prior threshold from the worksheet, re-run the regression sample, and reopen the tuning item.

## 9. Tuning Worksheet Template

Copy this into the change record for each query you tune.

| Field | Value |
|---|---|
| Query ID and file | |
| Classification and tier | |
| Owner | |
| Baseline window and dates | |
| Baseline row count | |
| Top noise class and evidence field | |
| Threshold before and after | |
| Exclusions added | |
| Reason for the change | |
| Sample rows preserved | |
| Regression case still fires | |
| Review date | |
| Outcome | |

Daily baseline row for the 7 to 14 day window:

| Date | Query ID | Window | Rows | Top noise source | Notes |
|---|---|---|---|---|---|
| | | | | | |

## 10. Ground Rules

- Thresholds and allowlists are starting points, not standards.
- No automatic response action on a query whose alert can be satisfied by infrastructure reputation alone.
- Every exclusion has a field, a reason, an owner, and a review date.
- Prefer two narrow detections to one broad detection.
- A tuned rule that never fires is a failed rule. Re-check it against the case it was written for.
