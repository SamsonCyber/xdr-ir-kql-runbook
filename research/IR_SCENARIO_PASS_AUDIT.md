# IR Scenario Coverage Pass Audit

- Repo: `C:/Code/xdr-ir-kql-runbook`
- Audit type: independent IR scenario coverage and edge-case audit (read-only on repo files; wrote only this report; no commit or push)
- Note: the body of this report describes the prior 418-query pass. The current 421-query state is recorded in "Final Recheck" at the end.
- Snapshot: frozen copy of `kql/`, `docs/`, `scripts/`, `schema/xdr_tables.json`, `README.md`; SHA-256 over `kql/*.kql`, `docs/*.md`, `schema/xdr_tables.json`: `b164c77f5046f9d68536b2e494e4f300e700c19b0550746b6a60663a5878de04`
- Drift check at end of audit: `diff -rq kql <snapshot>/kql` and `diff -rq docs <snapshot>/docs` show no drift.

## Verdict: PASS

All counts and claims verified: 26 KQL files, 418 queries, 225 CustomDetection-Ready, 193 Hunting-Only, 110 named sections, 0 `let` declarations, 0 `materialize`/`externaldata`/`evaluate` usage, 0 validator errors, 0 warnings, all 66 schema tables referenced in query code, generated docs fresh. File `kql/25_ir_scenario_gap_fill_ir.kql` has 14 queries (25.1-25.14), 6 CustomDetection-Ready and 8 Hunting-Only, 4 sections, all tables and columns valid, no `let`, no `@@`, no doubled pipes, all regex literals compile. `docs/IR_SCENARIO_MASTER_LIST.md` has 250 scenario rows (230 Covered, 14 Partial, 6 Telemetry gap, 0 Gap); all 360 unique cited query IDs exist and none are wrong; all prior audit fixes are present.

No blocking fixes. Three non-blocking items are listed at the end: a symbolic `chmod` regex nuance in 25.14, a missing tenant-probe tuning note on 25.1 ActionType values, and three IR categories not yet represented in the master list.

## 1. Command results and counts

| Command | Result |
|---|---|
| `python scripts/validate_kql.py --quiet` | `files=26 queries=418 cd_ready=225 hunting=193 errors=0 warnings=0`, exit 0 |
| `python scripts/catalog.py` | `25_ir_scenario_gap_fill_ir.kql: 14 queries, 6 CD, 8 hunting`; `TOTAL: 418 queries, 225 CD, 193 hunting` |
| `python scripts/check_repo.py` | `RESULT: PASS (0 failures, 0 warnings)`; 10/10 required files; generated docs freshness PASS for `QUERY_INDEX.md`, `MITRE_COVERAGE.md`, `QUERY_PROGRESSION.md`, `kql/README.md`; ASCII punctuation 50 markdown and KQL files clean; links 0 checked; all 418 IDs present in the three generated index files |
| `grep -E '^[[:space:]]*let'` over `kql/*.kql` | 0 |
| `grep -E 'materialize\|externaldata\|evaluate'` over `kql/*.kql` | 0 |
| `grep '@@'` over `kql/*.kql` | 0 |
| Table coverage (code-only, string literals and comments stripped) | 66 of 66 tables referenced; none missing |
| Section count | 110, matching README, `kql/README.md`, and banners |
| README claims | 418 / 26 / 225 / 193 / 110 all match; "short triage sweeps" wording corrected |

## 2. New file column audit (kql/25_ir_scenario_gap_fill_ir.kql)

Every identifier in queries 25.1-25.14 was tokenized with string literals and comments removed and compared with the columns of the tables referenced in that query (plus aliases and operator keywords). Unknown identifiers: none; the only flagged token was `SourceTable`, the `union withsource` alias in 25.8.

| Query | Table(s) | Specific columns verified against schema | Result |
|---|---|---|---|
| 25.1 | DeviceEvents | `ActionType`, `RemoteDeviceName` (string), `AdditionalFields` (string), `FileName`, `FolderPath`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`, `ReportId` | all exist |
| 25.2 | DeviceProcessEvents | `FileName`, `ProcessCommandLine`, `ProcessUniqueId`, `InitiatingProcess*`, `SHA256`, `AccountName` | all exist |
| 25.3 | DeviceNetworkEvents | `RemotePort` (int), `RemoteUrl`, `InitiatingProcessFileName`, `InitiatingProcessCommandLine`, `InitiatingProcessAccountName`, `LocalIP`, `LocalPort`, `ActionType` | all exist |
| 25.4 | DeviceFileEvents | `ActionType`, `FileName`, `FolderPath`, `FileSize`, `SHA256`, `FileOriginUrl`, `FileOriginIP`, `InitiatingProcess*` | all exist |
| 25.5, 25.6 | DeviceProcessEvents | `ProcessCommandLine`, `FileName`, `ProcessUniqueId`, `SHA256`, `InitiatingProcessCommandLine` | all exist |
| 25.7 | CloudAppEvents | `ActionType`, `IsAdminOperation` (bool, compared with `== true`), `AccountDisplayName`, `AccountObjectId`, `ObjectName`, `ObjectType`, `IPAddress`, `CountryCode`, `UserAgent`, `ReportId` | all exist |
| 25.8 | AADSignInEventsBeta, EntraIdSignInEvents | all 13 projected columns exist in both tables with the same types (`AuthenticationProcessingDetails` string, `LogonType` string, `SessionId` string, `ErrorCode` int, `AuthenticationRequirement` string, `ClientAppUsed` string, `UserAgent` string) | valid union |
| 25.9-25.12 | CloudAppEvents | `ActionType`, `Application`, `AccountDisplayName`, `AccountId` (string), `ObjectName`, `ObjectType`, `IPAddress`, `CountryCode`, `UserAgent`, `IsAdminOperation`, `AdditionalFields` (dynamic, projected only) | all exist |
| 25.13 | EmailEvents | `Subject`, `UrlCount` (int), `AttachmentCount` (int), `SenderFromDomain`, `DeliveryAction`, `DeliveryLocation`, `ThreatTypes` (string), `ThreatNames`, `IsFirstContact` (int), `NetworkMessageId`, `ReportId` | all exist |
| 25.14 | DeviceProcessEvents | `FileName`, `ProcessCommandLine`, `ProcessUniqueId`, `SHA256`, `InitiatingProcess*`, `AccountName` | all exist |

## 3. Syntax, logic, classification, and tuning review of 25.1-25.14

- No `let`, `@@`, or doubled pipe. 18 `matches regex` literals all compile with Python `re`. No invalid rounding or membership syntax; all `in`/`in~` lists are string or int literals matching the column type (`RemotePort` int list in 25.3, strings elsewhere).
- 25.1: USB and PnP action filter is `in~` plus `contains` fallback; standard-compliant and robust to action-name drift. Tuning covers docking-station noise. Non-blocking note: `UsbDriveMounted`, `UsbDriveUnmounted`, `PnpDeviceConnected`, `PnpDeviceDisconnected` are tenant/connector dependent and should be pinned by a 30-day ActionType probe; the Tuning line does not say so yet.
- 25.2: miner binary regex anchored (`^...$`), argument regex uses `--donate-level`, `--coin`, `--pool`, `--algo`, `stratum+tcp`/`stratum+ssl`; case-insensitive. Tuning adequate. CustomDetection-Ready shape correct.
- 25.3: two `where` lines each with `or` (ANDed across stages), so port/pool matches require miner process or miner arguments. `RemoteUrl` regex includes `pool\.`; wrong-capture risk is low. Tuning explicitly says not to alert on port alone. Correct.
- 25.4: anchored extension regex with `html?`, `hta`, `mhtml`, `mht`, `svg`, `shtml`, `xhtml`, `wsf`, `jse`, `vbe`, `js`, `vbs`; staging paths include Windows temp/Downloads/AppData/Public/PerfLogs and Linux `/tmp/`, `/var/tmp/`. Tuning mentions browser caches. Correct.
- 25.5: `lsadump::dcsync`, `dcsync`, `secretsdump ... -just-dc`, replication API terms; Tuning covers directory sync and backup products. Correct.
- 25.6: file names (`rubeus.exe`, `getnpusers.py`, `kerbrute.exe`, `kerbrute`) and AS-REP command terms. Correct.
- 25.7: Tier 3, Hunting-Only; 4 inline comments; regex on `ActionType` for PIM/eligible/activation/role assign; second `where` keeps admin operations or PIM-specific actions. Tuning covers normal admin activity. Correct.
- 25.8: Tier 3, Hunting-Only; 2 inline comments; union of both Entra table generations with `withsource = SourceTable`; `tostring(AuthenticationProcessingDetails)` then regex for device code; Tuning notes the tenant probe. Correct.
- 25.9-25.12: all Tier 2, Hunting-Only (CloudAppEvents ActionType values are tenant dependent and these are broad regex sweeps). Tuning on each explains the noise and the triage fields. Correct classification.
- 25.13: Tier 2, Hunting-Only; subject regex plus `UrlCount > 0 or AttachmentCount > 0`. Correct.
- 25.14: Tier 3, Hunting-Only; 2 inline comments; command-line regex covers `chmod +s`, numeric SUID/SGID modes (`4xxx`, `2755`, `6755`), `chown root`, `setcap cap_setuid`, `pkexec`, `sudo`, `su -`/`su root`, `newgrp`, `usermod -aG sudo|wheel|root`, `visudo`. See non-blocking note below on symbolic `chmod u+s`/`g+s`.
- Banner on file 25: `Classification summary: 6 CD, 8 Hunting-Only` and `Tier summary: T1=0, T2=10, T3=4, T4=0` match the actual headers (validator and independent parse agree). Section Covers lists match placed queries.

## 4. Prior audit fixes verified

| Item | Verified state |
|---|---|
| 13.11 FileExtension | `DeviceFileEvents` query now filters `FileName matches regex @"(?i)\.(aspx\|asp\|...\|asa)$"` and no longer projects `FileExtension` |
| 15.13 | `replace`-free literal regex `(?i)(^|[^a-z0-9-])(example\.invalid\|malicious\.example)($|[^a-z0-9.-])`; dots escaped; Tuning now says dots are escaped and label boundaries enforced |
| 15.14 | URL/domain branches use the same escaped `(^|[^a-z0-9-])(example\.invalid)($|[^a-z0-9.-])` pattern |
| 15.16 | `MatchesIocNetwork` uses the escaped boundary pattern |
| 1.17 | `Protocol has_any ("LDAP", "SAMR", "DNS") or QueryType in~ ("QueryGroup", "QueryUser", "EnumerateUsers") or Query contains ...` |
| 10.9 | All four `RawEventData` tests wrapped in `tostring(RawEventData)` |
| README wording | "from short triage sweeps" (no "3-line" claim) |
| Validator unicode | `scripts/validate_kql.py` contains no non-ASCII characters; no literal em or en dash remains |

## 5. Master list cross-check (docs/IR_SCENARIO_MASTER_LIST.md)

- 250 scenario rows across 15 sections. Status totals: Covered 230, Partial 14, Telemetry gap 6, Gap 0.
- Cited query IDs: 360 unique after expanding ranges (`X.Y-X.Z`, `X.Y-Z` and comma lists); all resolve to existing query headers; zero unresolved IDs; no row repeats an ID inside its own coverage cell.
- All 14 IDs 25.1-25.14 are cited; rows citing 25.x are Covered, except three removable-media rows (3.15 execution, 10.8 collection, 12.10 exfiltration) marked Partial with the explicit reason "no reliable removable-write or removable-drive path indicator". That matches the telemetry limitation and is not a Gap row.
- Spot-checked citations match query intent: 2.12 -> 1.7 (MFA fatigue), 2.13 -> 1.9/20.6 (session reuse), 4.17 -> 11.3/11.17/20.12, 4.18 -> 10.9 (inbox rule), 5.12 -> 25.7 (PIM), 7.14 -> 1.8/11.4 (MFA method change), 8.8 -> 5.11 (remote access tools), 11.17 -> 10.12/10.17/21.1-21.8, 12.13 -> 21.5-21.8/11.5, 13.12 -> 10.9/10.11/21.5-21.8, 15.12 -> 21.9/21.10.
- Summary block in the master list matches the library: 26 files, 418 queries, 225 CD, 193 Hunting.
- Partial rows (14): 2.21 supply-chain, 2.26 QR/consumer call join, 3.15 removable-media execution, 3.23 DLL sideloading, 3.24 fileless execution, 4.21 rootkit/bootkit, 6.16 anti-forensic deletion, 7.13 cookie/token theft, 7.17 AI-agent secret discovery, 9.15 pass-the-hash/NTLM relay, 10.8 removable-media collection, 10.10 browser history/bookmark collection, 12.10 removable-media exfiltration, 12.11 DNS/HTTP exfiltration.
- Telemetry gap rows (6): 3.22 process injection APIs, 6.15 file time-stomping, 10.9 clipboard/screenshot capture, 11.13 named-pipe C2, 13.15 DDoS/flow volume, 13.16 leak-site or negotiation activity. Each matches a real schema limitation checked in `schema/xdr_tables.json` (no relevant column or table).

## 6. Categories not yet in the master list (observable in schema)

1. **Cloud or mailbox mass deletion / sabotage** (Impact). No row covers mass deletion of SharePoint, OneDrive, Exchange, or cloud objects. `CloudAppEvents` exposes file and mailbox delete/recycle actions via `ActionType`; 11.10 summarizes SharePoint/OneDrive/Exchange action types and 11.12 covers generic policy/audit/delete on `CloudAuditEvents`, so adjacent coverage exists only as broad summaries. Suggested: add a row citing 11.10 as Partial and add a dedicated CloudAppEvents mass-delete query (threshold on delete actions per actor and object count).
2. **Conditional Access or authentication-policy modification** (Defense evasion / Identity). No row names CA policy changes. Adjacent: 11.12 (CloudAuditEvents OperationName/ActionType contains policy) and 7.14 (MFA method changes). Suggested: add a row with 11.12 as Partial, or a new CloudAppEvents query for conditional-access policy add/update/delete by actor and IP.
3. **Device enrollment, Entra join, or management-state change** (Persistence / Initial access). No row covers a new device registration, join, or Intune enrollment. Telemetry: `CloudAppEvents` audit actions for device enrollment and `AADSignInEventsBeta`/`EntraIdSignInEvents` device fields; no dedicated query exists. Suggested: new scenario row with new query on CloudAppEvents device enrollment or registration actions.

Not gaps: email authentication failures (10.8), From/MAIL FROM mismatch (10.7), post-delivery action changes (10.5, 10.17), MFA method registration (1.8, 11.4), transport and inbox rules (10.9), and conditional-access-adjacent cloud policy tampering (11.12) are all represented.

## 7. Non-blocking observations

- **25.14 regex:** the command-line alternation matches `chmod +s` and numeric modes (`chmod 4755`, `2755`, `6755`) but not symbolic `chmod u+s`, `g+s`, or `o+s`, because the first character class is `[+0-7]` and excludes `u`, `g`, `o`, `a`. Recommended pattern addition: `chmod\s+[ugoa]*[+=][rwxXst]*s`. Not a syntax error; a false-negative gap only.
- **25.1 ActionType values:** add a tenant-probe note to the Tuning line for the four exact action names, as 10.9 does for cloud action names.
- **Master list note:** the three missing categories above are suggestions; the audit made no file edits.

## 8. Git scope and secrets

- `git status --short`: expected modified tracked files (KQL domain files, docs, schema, scripts, README, two research files) and untracked new artifacts only: `docs/IR_SCENARIO_MASTER_LIST.md`, `docs/QUERY_PROGRESSION.md`, `kql/19` through `kql/25`, `research/NO_LET_AND_COVERAGE_AUDIT.md`, `research/STRUCTURE_AUDIT.md`. No temporary, editor, backup, or credential files.
- Files written by this audit: `research/IR_SCENARIO_PASS_AUDIT.md` only. No commit or push.

## Final Recheck (421-query set)

- **Verdict: PASS. No blocking fixes.**
- Scope note: the sections above record the prior PASS for the 418-query set. This recheck covers the current 421-query set after `kql/25_ir_scenario_gap_fill_ir.kql` gained 25.15, 25.16, and 25.17, Section 5, the symbolic `chmod` pattern, and the 25.1 tenant-probe Tuning note; master list rows 4.22, 6.17, and 13.17 were added.
- Snapshot hash for the 421-query set (kql, docs, schema): `e69dbfd4101cde5446db9c58ac6c2766a711f253db358a780d19389ca92d1fee`.

### Commands

| Command | Result |
|---|---|
| `python scripts/validate_kql.py --quiet` | `files=26 queries=421 cd_ready=225 hunting=196 errors=0 warnings=0` |
| `python scripts/catalog.py` | `25_ir_scenario_gap_fill_ir.kql: 17 queries, 6 CD, 11 hunting`; `TOTAL: 421 queries, 225 CD, 196 hunting` |
| `python scripts/check_repo.py` | PASS, 0 failures, 0 warnings; generated docs fresh for `QUERY_INDEX.md`, `MITRE_COVERAGE.md`, `QUERY_PROGRESSION.md`, `kql/README.md`; ASCII 51 markdown and KQL files clean; all 421 IDs present in the three generated index files |

### Counts and file 25 structure

- Library: 26 KQL files, 421 queries, 225 CustomDetection-Ready, 196 Hunting-Only, 111 named sections (banner section count and README agree).
- File 25 banner: `Classification summary: 6 CustomDetection-Ready, 11 Hunting-Only`; `Tier summary: T1=0, T2=13, T3=4, T4=0`, matching the 17 query headers.
- Five sections with exact Covers: Section 1 (25.1-25.4), Section 2 (25.5-25.8), Section 3 (25.9-25.13), Section 4 (25.14), Section 5 (25.15, 25.16, 25.17); the banner `Sections:` list includes Section 5.
- 25.15-25.17 are all Tier 2, Hunting-Only, with two inline comments each; all columns exist in `CloudAppEvents` (`ObjectId`, `ObjectName`, `ObjectType`, `AccountId`, `AccountDisplayName`, `Application`, `ActionType`, `IsAdminOperation` bool, `IPAddress`, `CountryCode`, `UserAgent`, `ReportId`); the column audit over 25.1-25.17 returned zero unknown columns (only the `SourceTable` alias in 25.8).
- All 26 `matches regex` literals in file 25 compile; 0 `||`; 0 `let`; no `@@`.

### Prior observations closed

- 25.14 now includes `chmod\s+[ugoa]*[+=][rwxXst]*s` and matches symbolic `chmod u+s` and `g+s`; numeric modes and `chmod +s` patterns retained.
- 25.1 Tuning now includes the 30-day ActionType probe note for the USB/PnP action names.

### Master list and docs counts

- Master list: 253 rows, 233 Covered, 14 Partial, 6 Telemetry gap, 0 Gap rows. 363 unique cited query IDs resolve; no bad IDs.
- New rows: 4.22 Device enrollment, Entra join, or management-state change -> 25.17 Covered; 6.17 Conditional Access or authentication-policy modification -> 25.16 Covered; 13.17 Cloud or mailbox mass deletion or sabotage -> 11.10, 25.15 Covered. All 17 IDs 25.1-25.17 are cited.
- Summary block matches: 26 KQL files, 421 queries, 225 CustomDetection-Ready, 196 Hunting-Only, and "adds 17 queries".
- Docs counts: README 421/225/196/111; `kql/README.md` 421/225/196/111; `QUERY_INDEX.md` 421; `QUERY_PROGRESSION.md` and `MITRE_COVERAGE.md` regenerated and fresh per `check_repo.py`; no stale "418" remains in README, `kql/README.md`, `QUERY_INDEX.md`, `QUERY_PROGRESSION.md`, or `MITRE_COVERAGE.md`.

### Scope

- Only `research/IR_SCENARIO_PASS_AUDIT.md` was updated. No KQL, docs, scripts, schema, README, or git state changes; no commit or push.
