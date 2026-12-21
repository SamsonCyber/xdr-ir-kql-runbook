# No-Let and Coverage Audit

- **Repo:** `C:/Code/xdr-ir-kql-runbook`
- **Audit type:** Independent no-let, coverage, and structural verification (read-only on repo files; wrote only this report; no commit or push)
- **Snapshot:** frozen copy of `kql/`, `docs/`, `schema/xdr_tables.json` taken before analysis; SHA-256 over `kql/*.kql`, `docs/*.md`, `schema/xdr_tables.json`: `706fa9b5c459e4b7670e087092ea77baa62819349289f7dec3c7181a1dd0b094`
- **Drift check:** `diff -rq kql <snapshot>/kql` and `diff -rq docs <snapshot>/docs` at end of audit: no drift.

## Verdict: PASS

All claims in the task were verified independently: 25 KQL files, 404 queries, 219 CustomDetection-Ready, 185 Hunting-Only, 106 sections, zero `let` declarations, zero `materialize`/`externaldata`/`evaluate` usage, zero validator errors and warnings, and all 66 schema tables referenced in query code. Original query IDs and order are unchanged from HEAD; all new IDs exist; section Covers lists and banner summaries match actual placement and counts; generated docs are fresh; doc query references resolve; no secrets or unexpected files.

One pre-existing schema defect (13.11) and two pre-existing tuning defects (15.13/15.16, 1.17) are recorded below as required fixes. None were introduced by the let-elimination rewrite.

## 1. Exact command results

| Command | Result |
|---|---|
| `python scripts/validate_kql.py --quiet` | `files=25 queries=404 cd_ready=219 hunting=185 errors=0 warnings=0`, exit 0 |
| `python scripts/catalog.py` | `TOTAL: 404 queries, 219 CD, 185 hunting`; `24_tvm_info_gathering_ir.kql: 4 queries, 0 CD, 4 hunting` |
| `python scripts/check_repo.py` | `RESULT: PASS (0 failures, 0 warnings)`, exit 0; required files 10/10; validator line same as above; generated docs freshness PASS for `QUERY_INDEX.md`, `MITRE_COVERAGE.md`, `QUERY_PROGRESSION.md`, `kql/README.md`; ASCII punctuation 47 markdown and KQL files clean; markdown links 0 relative links checked; coverage lines confirm all 404 query IDs present in `QUERY_INDEX.md`, `MITRE_COVERAGE.md`, `QUERY_PROGRESSION.md` |

## 2. Zero-let, zero-materialize outcome

| Check | Result |
|---|---|
| `grep -nE '^[[:space:]]*let[[:space:]]+' kql/*.kql` | 0 matches |
| `grep -nE '\blet\b' kql/*.kql` minus comment lines | 0 matches (the word `let` does not appear anywhere in `kql/`) |
| `grep -nE '\b(materialize\|externaldata\|evaluate)\s*\(' kql/*.kql` | 0 matches |
| `grep -n '@@' kql/*.kql` | 0 matches |

## 3. Query IDs, order, sections, banners

- Total query headers: 404; unique IDs: 404; no duplicates.
- Original files `00` to `18`: per-file `// Query X.Y` sequences compared with `git show HEAD:kql/<file>`: identical for all 19 files (0 files with ID change). Counts: 00=30, 01=18, 02=26, 03=20, 04=16, 05=17, 06=20, 07=15, 08=26, 09=13, 10=17, 11=17, 12=12, 13=16, 14=18, 15=17, 16=14, 17=12, 18=24.
- New files: `19_network_infrastructure_and_certificate_ir.kql` 19.1-19.10 (10); `20_identity_events_and_entra_ir.kql` 20.1-20.12 (12); `21_collaboration_and_response_events_ir.kql` 21.1-21.10 (10); `22_baseline_compliance_and_posture_ir.kql` 22.1-22.8 (8); `23_cross_platform_linux_macos_ir.kql` 23.1-23.12 (12); `24_tvm_info_gathering_ir.kql` 24.1-24.4 (4). Total new: 56.
- Sections: 106 total. Every section has a `Focus:` line; every `Covers:` list equals the placed query IDs (0 mismatches); every file banner `Sections:` list equals its section headings; every banner `Classification summary` and `Tier summary` equals the actual per-query header values (0 mismatches).
- Tier totals: T1=69, T2=207, T3=95, T4=33; sum 404, and matches the four tier counts in `docs/QUERY_PROGRESSION.md`.

## 4. Table coverage

- `schema/xdr_tables.json`: 66 tables. Tables referenced in executable query code: 66. Missing: none. Referenced only in comments/banners (dictionary-only): none.
- First used in new files 19-24 (13 tables): `CallActivityEvents`, `MessageContents`, `DisruptionAndResponseEvents`, `DeviceNetworkInfo`, `DeviceFileCertificateInfo`, `EntraIdSignInEvents`, `EntraIdSpnSignInEvents`, `IdentityEvents`, `IdentityAccountInfo`, `DeviceBaselineComplianceAssessment`, `DeviceBaselineComplianceAssessmentKB`, `DeviceBaselineComplianceProfiles`, `DeviceTvmInfoGatheringKB`.
- Single-query tables (38): `AADSpnSignInEventsBeta`, `AgentsInfo`, `BehaviorEntities`, `BehaviorInfo`, `CallActivityEvents`, `CampaignInfo`, `CloudDnsEvents`, `CloudPolicyEnforcementEvents`, `CloudProcessEvents`, `DataSecurityBehaviors`, `DataSecurityEvents`, `DeviceBaselineComplianceAssessment`, `DeviceBaselineComplianceAssessmentKB`, `DeviceBaselineComplianceProfiles`, `DeviceFileCertificateInfo`, `DeviceNetworkInfo`, `DeviceTvmBrowserExtensions`, `DeviceTvmBrowserExtensionsKB`, `DeviceTvmCertificateInfo`, `DeviceTvmHardwareFirmware`, `DeviceTvmInfoGatheringKB`, `DeviceTvmSoftwareEvidenceBeta`, `DisruptionAndResponseEvents`, `EmailAttachmentInfo`, `EntraIdSignInEvents`, `EntraIdSpnSignInEvents`, `ExposureGraphEdges`, `ExposureGraphNodes`, `FileMaliciousContentInfo`, `IdentityAccountInfo`, `IdentityEvents`, `IdentityInfo`, `IdentityQueryEvents`, `MessageContents`, `MessageEvents`, `MessagePostDeliveryEvents`, `MessageUrlInfo`, `OAuthAppInfo`.
- Time anchors for the 17 tables that have no `Timestamp` column:
  - `CallActivityEvents`: 21.1-21.4 filter `ActivityTimestamp >= ago(...)` and project `Timestamp = ActivityTimestamp`.
  - `IdentityInfo`: 1.18 is an inventory report; the 7-day time bound is on the joined `AADSignInEventsBeta` subquery and the Tuning line documents the inventory treatment.
  - TVM and baseline snapshot tables: anchored through `DeviceInfo | where Timestamp >= ago(...)` in 0.19, 13.2-13.4, 13.14, 13.15, 14.1-14.5, 14.11, 14.14, 14.15, 18.16-18.18, 18.24, 22.1-22.8; `DeviceTvmInfoGatheringKB` is read only inside 24.2/24.4 whose parent `DeviceTvmInfoGathering` has a `Timestamp` filter.
  - `DeviceTvmInfoGathering` does have `Timestamp`; `DeviceTvmInfoGatheringKB` has no time column and no direct filter is claimed.

## 5. Semantic spot review of rewrites

| Query | Result |
|---|---|
| 16.12 | `materialize`/`let` removed; three `union` branches inline `AlertInfo`+`AlertEvidence` and project the same 10 columns; device and identity pivots keep one-hour windows. Sane. |
| 16.13 | Inline regex built with `replace_string(..., ".", "\\.")` and `(^|[^a-z0-9-])` boundaries (scheme URLs now match); four branches project Timestamp, TelemetryTable, DeviceName, AccountName, IOC, Detail, ReportId. Sane. |
| 16.8 | Leftanti baseline moved inline; same keys `DeviceId, FileName`; 24h vs 29-day windows correct. Sane. |
| 17.1, 17.2, 17.3, 17.10, 17.11, 17.12 | Union branches project identical column sets (checked line by line); 17.12 uses `union withsource = Source` over five tables, which yields null columns where a table lacks them. Sane. |
| 13.4, 13.14 | CvssScore cast with `todouble`; `IsExploitAvailable` is boolean in schema and compared with `== true`; `DeviceInfo` anchors the snapshot joins. Sane. |
| 1.3 | Failure baseline inlined in an inner join; `FailureCount >= 5` and one-hour window preserved. Sane. |
| 1.18 | Snapshot inventory report; `IdentityInfo` joined left outer with 7-day risky/failed sign-ins; risk columns compared numerically (`RiskLevelAggregated in (50, 100)`). Sane. |
| 18.11 | `BehaviorInfo` now filters and projects its own `Timestamp`; `StartTime` scalar collision removed; join on `BehaviorId` keeps matching columns. Sane. |
| 18.12 | Join on normalized `DeviceId, JoinFileName` with 30-minute window; identical keys and projections. Sane. |
| 0.19 | Anchored on `DeviceInfo` with `arg_max(Timestamp, *)`; vulnerability subquery has no time filter, as the Tuning line states. Sane. |
| 14.1, 14.11, 14.16 | Duplicate `DeviceName`/`OSPlatform` join aliases resolved; single alias per joined column; `LastSeenTime` cast from string to datetime. Sane. |
| 24.2, 24.4 | `mv-apply FieldName = bag_keys(AdditionalFields) to typeof(string)`; KB join on `FieldName`; `Categories` is dynamic and is wrapped with `tostring(Categories)` before `contains`. Sane. |

## 6. New-file column audit (files 19-24)

All 56 new queries were tokenized with string literals and comments removed, and every identifier was compared with the columns of the tables referenced in that query (plus aliases defined by `=`, `extend`, `summarize ... by`, and operator keywords). Result: zero unknown columns and zero invalid time anchors in files 19-24. Columns checked include `DeviceNetworkInfo`, `DeviceFileCertificateInfo`, `EntraIdSignInEvents`, `EntraIdSpnSignInEvents`, `IdentityEvents`, `IdentityAccountInfo`, `CallActivityEvents` (`ActivityTimestamp`, `ActivityInitiatorAccountType`, `ActivityInitiatorPlatform*`, `CallJoinUrl`), `MessageContents` (8 columns), `DisruptionAndResponseEvents` (`ReportType`, `IsPolicyOn`, `ActionType`, `PolicyName`, `FailureReason`, `TargetDeviceName`), `DeviceBaselineCompliance*`, `DeviceTvmInfoGathering`/`KB`, and the Linux/macOS columns used in 23.x (`contains_cs`/`startswith_cs`/`endswith_cs` are operators, not columns).

## 7. Findings and required fixes

### 13.11 (schema error, pre-existing, not from the rewrite)
- **Issue:** `kql/13_vulnerability_and_exploitation_ir.kql` filters and projects `FileExtension` on `DeviceFileEvents`. `DeviceFileEvents` has no `FileExtension` column in `schema/xdr_tables.json` or on the Microsoft Learn `advanced-hunting-devicefileevents-table` page (fetched and checked: page lists `FolderPath` and `FileSize`, no `FileExtension`). `FileExtension` exists only on `EmailAttachmentInfo`. The query will fail in Advanced Hunting with an unresolved column error.
- **Present at HEAD:** yes, identical at `git show HEAD:kql/13_vulnerability_and_exploitation_ir.kql`.
- **RequiredFix:** either compute the extension inline (`| extend FileExtension = tostring(extract(@"\.([A-Za-z0-9]+)$", 1, FileName))` before the filter/project), or filter on `FileName` with a case-insensitive regex such as `FileName matches regex @"(?i)\.(aspx|asp|ashx|asmx|php|php5|phtml|jsp|jspx|cfm|py|pl|cgi|shtml|cer|asa)$"` and drop `FileExtension` from the project list. Keep single-table CustomDetection-Ready shape.

### 15.13 and 15.16 (regex correctness and inaccurate tuning text, pre-existing)
- **Issue:** both use a domain allow regex of the form `@"(?i)(^|\.)(example.invalid|malicious.example)($|[/:?#])"`. Dots in the alternation are unescaped, so they match any character, and the `(^|\.)` left boundary does not match hosts inside URLs such as `https://example.invalid/path` (the character before the host is `/`). 15.13 Tuning also says "Domain matching treats dots literally", which is false as written. 16.13 already uses the corrected `(^|[^a-z0-9-])` + `replace_string(..., ".", "\\.")` form.
- **RequiredFix:** use the 16.13 form for the domain regex in 15.13 and 15.16, and correct the 15.13 Tuning sentence.

### 1.17 (field mismatch, pre-existing)
- **Issue:** `IdentityQueryEvents | where QueryType has_any ("LDAP", "SAMR", "DNS") or Query contains ...`. Schema description for `QueryType`: "Type of query, such as QueryGroup, QueryUser, or EnumerateUsers"; `Protocol` is the column for LDAP/SAMR/DNS. The `Query contains` branch still returns rows, so the query works but under-catches.
- **RequiredFix:** move protocol values to `Protocol has_any ("LDAP", "SAMR")` or filter `QueryType` on real values (`QueryGroup`, `QueryUser`, `EnumerateUsers`), and update the title if needed.

### 10.9 (low risk, dynamic string operator, pre-existing)
- **Issue:** `RawEventData contains "ForwardTo"` on `CloudAppEvents.RawEventData`, which is `dynamic`. `tostring(RawEventData)` makes the coercion explicit.
- **RequiredFix:** wrap with `tostring(RawEventData)` in the three `contains` tests (optional hardening; the Tuning line already says field names are tenant and connector dependent).

### Minor notes (no query impact)
- `README.md` line 3 says "from 3-line triage sweeps"; the smallest queries (0.11, 15.12, 15.13) have 4 executable lines. Wording nit only.
- `scripts/validate_kql.py` line 383 contains a literal em dash and en dash; `check_repo.py` ASCII check covers markdown and KQL files only, so 47 files pass while the script holds non-ASCII punctuation.
- `check_repo.py` reports "0 relative link(s) checked" because docs reference paths in inline code rather than markdown links; the link checker is effectively a no-op for this repo.
- `kql/21` banner and queries were authored in this session and validated; no changes were made to it during this audit.

## 8. New-file column audit summary and git scope

- `git status --short`: 36 modified tracked files (KQL, docs, schema, scripts, README, two research files) plus 8 untracked paths: `docs/QUERY_PROGRESSION.md`, `kql/19` through `kql/24`, and `research/STRUCTURE_AUDIT.md`. No temporary, editor, or credential files; secret-pattern grep of `kql/` and `docs/` returned only prose tuning text.
- Files written by this audit: `research/NO_LET_AND_COVERAGE_AUDIT.md` only. No commit, no push.
