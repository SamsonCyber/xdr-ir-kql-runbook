# AUDIT ROUND 2 (FINAL): XDR IR KQL Runbook

Independent round-2 audit of `C:/Code/xdr-ir-kql-runbook/kql/` after the builder fix pass that followed round 1. Re-audited from scratch against `docs/QUERY_AUTHORING_STANDARD.md`, `schema/xdr_tables.json`, `docs/XDR_TELEMETRY_AND_SCHEMA.md`, Microsoft Learn table pages, and the schema column descriptions.

Audit date: 2026-12-21. Read-only for queries, docs, schema, and scripts: no kql file, README, doc, script, schema, or git state was changed. Written: `research/AUDIT_ROUND2.md`, `research/AUDIT_ROUND2_LEDGER.csv`, and a frozen-snapshot note at the top of `research/AUDIT_ROUND1.md`.

## 1. Final Status

**ALL 348 QUERIES ACCEPTED. 0 TUNE, 0 REJECT remain.**

| Verdict | Count |
|---|---:|
| ACCEPT | 348 |
| TUNE | 0 |
| REJECT | 0 |

All 36 items that were TUNE or REJECT in the frozen round-1 snapshot are resolved: 4 REJECT and 32 TUNE moved to ACCEPT, either by fixing the query or by reclassifying it with an explicit Tuning note.

`research/AUDIT_ROUND1.md` and `research/AUDIT_LEDGER.csv` are a frozen pre-fix snapshot. They describe the earlier files and must not be used for release status.

## 2. Snapshot and Scope

- 19 KQL files, 00 through 18, 348 queries, 348 unique query IDs.
- Snapshot taken 2026-12-21 13:30 local. Builders last wrote `kql/` at 13:24.
- Drift check at report write: all 19 files still match the audited SHA-256 values.

| File | SHA-256 (first 16) | Queries | CD | Hunting | Verdict |
|---|---|---:|---:|---:|---|
| `00_quick_simple_hunts.kql` | `1d054472abb02047` | 30 | 18 | 12 | ACCEPT |
| `01_identity_and_access_ir.kql` | `3727b9fb21e14520` | 18 | 12 | 6 | ACCEPT |
| `02_endpoint_execution_and_process_ir.kql` | `919bd73994b90099` | 26 | 20 | 6 | ACCEPT |
| `03_persistence_and_autoruns_ir.kql` | `fed8f5e638df6425` | 20 | 17 | 3 | ACCEPT |
| `04_credential_access_ir.kql` | `c4853ec666e06a6e` | 16 | 9 | 7 | ACCEPT |
| `05_lateral_movement_and_remote_access_ir.kql` | `d3e911a0fc7e5189` | 17 | 11 | 6 | ACCEPT |
| `06_command_and_control_network_ir.kql` | `51963003af00a6ae` | 20 | 8 | 12 | ACCEPT |
| `07_payload_and_file_activity_ir.kql` | `3c8afc1bfe170906` | 15 | 11 | 4 | ACCEPT |
| `08_defense_evasion_and_tampering_ir.kql` | `ab8ea862c4539658` | 26 | 23 | 3 | ACCEPT |
| `09_exfiltration_and_data_access_ir.kql` | `4d9f3ac3a9144c18` | 13 | 8 | 5 | ACCEPT |
| `10_email_and_collaboration_ir.kql` | `5e768745798c5735` | 17 | 11 | 6 | ACCEPT |
| `11_cloud_and_saas_ir.kql` | `59c3691d3dd8a06a` | 17 | 6 | 11 | ACCEPT |
| `12_ransomware_and_destructive_ir.kql` | `d9e5c81069ddb621` | 12 | 10 | 2 | ACCEPT |
| `13_vulnerability_and_exploitation_ir.kql` | `777402c715d23c20` | 16 | 7 | 9 | ACCEPT |
| `14_software_inventory_and_change_ir.kql` | `9ee4c58b436bc371` | 18 | 5 | 13 | ACCEPT |
| `15_ioc_hunting_and_prevalence_ir.kql` | `a62027296eef5d8e` | 17 | 2 | 15 | ACCEPT |
| `16_advanced_correlation_and_anomaly_ir.kql` | `63607d4304f50fb1` | 14 | 0 | 14 | ACCEPT |
| `17_triage_timeline_and_incident_scope_ir.kql` | `8590a5140c4c6c97` | 12 | 0 | 12 | ACCEPT |
| `18_cloud_workload_exposure_and_behavior_ir.kql` | `29427840035f7c8e` | 24 | 10 | 14 | ACCEPT |
| **Total** | | **348** | **188** | **160** | **348 ACCEPT** |

## 3. Tool Output

`python scripts/validate_kql.py`:

```
16_advanced_correlation_and_anomaly_ir.kql [Query 16.12]: WARN ADVANCED_OP: Uses a non-basic operator; verify Defender XDR support
files=19 queries=348 cd_ready=188 hunting=160 errors=0 warnings=1
```

Exit code 0. The one warning is `materialize()` in 16.12, supported in Defender XDR Advanced Hunting.

`python scripts/catalog.py` (last line):

```
TOTAL: 348 queries, 188 CD, 160 hunting
```

`python scripts/check_repo.py`: `RESULT: PASS (0 failures, 0 warnings)`, 6 PASS lines, including `[PASS] ASCII punctuation: 37 markdown and KQL files clean` and query ID coverage for both generated docs.

## 4. Fixes Verified

### Round-1 REJECT (4) to ACCEPT

| Query | Was | Now verified |
|---|---|---|
| 1.10 | `RiskLevelAggregated in~ ("medium","high")`, `RiskState =~ "atRisk"` | `RiskLevelAggregated in (50, 100) or RiskState == 4`; `Timestamp = max(Timestamp)` added |
| 1.11 | `IsExternalUser == true` | `IsExternalUser == 1`; `Timestamp = max(Timestamp)` added |
| 1.18 | `RiskLevelAggregated in~ ("medium","high")` | `RiskLevelAggregated in (50, 100)` in where and countif |
| 11.11 | `ResponseStatusCode >= 400` on string column | `toint(ResponseStatusCode) >= 400` in where and countif; `Timestamp = max(Timestamp)` added |

### Round-1 TUNE (32) to ACCEPT

- `CD_OUTPUT_NO_TIMESTAMP` (23): summarize outputs now alias `Timestamp = max(Timestamp)` (1.x, 10.x, 11.10, 11.11, 11.14, 11.15), or the query was reclassified Hunting-Only (11.1 to 11.6, 11.12, 11.13).
- `CD_SNAPSHOT_SOURCE` (5) plus 13.1: 11.1, 11.2, 13.1, 18.14, 18.22, 18.23 are Hunting-Only in their headers; inventory tables are no longer labeled CustomDetection-Ready.
- `ACTIONTYPE_VALUES_UNVERIFIED` (11): 1.8, 1.13, 1.16, 4.15, 10.9, 11.3, 11.4, 11.5, 11.6, 11.12, 11.13 are Hunting-Only with a Tuning line documenting the 30-day tenant probe and the `in~` pinning step. Accepted per round-2 rule for documented tenant-probe tuning notes.
- `PLACEHOLDER_IOC` (5): 15.12, 15.13, 15.14, 15.16, 16.13 carry explicit Tuning lines stating the IOC lists are placeholders and must be replaced with incident values. Accepted per round-2 rule for documented placeholder IOCs.
- `HAS_TOKEN_MISS` (1.14): now `ActionType in~ ("LogonFailed")`, no longer `has_any` on lowercase substrings; Tuning line tells the analyst to confirm the enum.
- `JOIN_KEY_FRAGILE` (18.12): join moved from raw `ProcessCommandLine` to `DeviceId, JoinFileName` (lowercased file name) with a 30-minute time window; command lines are display columns.

### Regression checks run on the current snapshot

- Column existence per query branch against `schema/xdr_tables.json`: no unknown columns found (only join-projected aliases, expected).
- Predicate literal vs schema column type: 0 mismatches, down from 4.
- CustomDetection-Ready rules: single table, no join/union, Timestamp filter, Timestamp in the projection; all pass.
- Time filters: every event-table branch filters Timestamp. Snapshot tables without a Timestamp column (DeviceTvm*, IdentityInfo, ExposureGraph*, KB tables) are bounded through DeviceInfo or DeviceTvmInfoGathering, or documented in a Tuning line.
- Headers, tiers, MITRE format, non-ASCII, duplicate query text: clean (validator plus `check_repo.py`).
- `has`/`has_any` on dotted values: none remain; 16.13 now builds host-boundary regexes from the IOC lists and escapes dots.
- Over-broad `RemoteIP startswith "172."`: removed; 4.14, 15.5, 15.6, 15.16, 16.1, 16.2, 16.3, 16.10 use `RemoteIPType == "Public"` or the 172.16-31 regex.

## 5. Remaining TUNE / REJECT

None. No query needs a further change to be accepted in the library. The following carry documented operator follow-ups that do not block acceptance:

- 1.8, 1.13, 1.16, 4.15, 10.9, 11.3, 11.4, 11.5, 11.6, 11.12, 11.13: run the 30-day tenant ActionType/IPCategory probe and pin exact values before promoting from Hunting-Only.
- 15.12, 15.13, 15.14, 15.16, 16.13: replace placeholder IOCs before use; both 15.12 and 15.13 are CustomDetection-Ready templates with that Tuning line.

## 6. Release-Doc Blockers Outside Query Scope

These are not query defects and were not modified by this audit (docs/README are outside the audit write scope):

1. `docs/QUERY_INDEX.md` is stale against `scripts/generate_docs.py`: summary total shows 207 CD / 141 Hunting-Only instead of 188 / 160, 8 file summary rows are stale (01, 02, 04, 06, 10, 11, 13, 18), 19 query rows still show CustomDetection-Ready for queries now Hunting-Only (1.8, 1.13, 1.16, 2.21, 4.15, 6.19, 10.9, 11.1 to 11.6, 11.12, 11.13, 13.1, 18.14, 18.22, 18.23), and 2 description cells (5.1, 5.2 LogonType wording) are outdated. Regenerate with `python scripts/generate_docs.py`; `docs/MITRE_COVERAGE.md` is already byte-identical to generator output.
2. `README.md` line 89 says "0 errors, 2 warnings (both are expected materialize() advisories)". Actual validator output is 0 errors, 1 warning, on 16.12 only.
3. `docs/IR_RUNBOOK.md` lines 80, 82, 88, 90, 106 use zero-padded query IDs (`06.1` to `06.8`, `04.1` to `04.5`, `05.1` to `05.6`, `04.1` to `04.8`, `05.1` to `05.10`, `01.5` to `01.12`); canonical IDs drop the leading zero.

## 7. Acceptance Statement

Every current query in `kql/` (19 files, 348 queries) is ACCEPTED for the library as written, including the documented placeholder-IOC templates and the documented tenant-probe hunts. No query is TUNE or REJECT.

Ledger: `research/AUDIT_ROUND2_LEDGER.csv` (columns: QueryID, File, Verdict, IssueClass, RequiredFix, Evidence; 348 rows, 348 ACCEPT).
