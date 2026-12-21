**FROZEN PRE-FIX SNAPSHOT. See AUDIT_ROUND2.md for final status.**

# AUDIT ROUND 1: XDR IR KQL Runbook

Independent audit of `C:/Code/xdr-ir-kql-runbook/kql/` against `docs/QUERY_AUTHORING_STANDARD.md`, `schema/xdr_tables.json`, `docs/XDR_TELEMETRY_AND_SCHEMA.md`, Microsoft Learn table pages, and the table/column descriptions in the schema.

Audit date: 2026-12-21. Read-only audit: no KQL, docs, schema, script, or git state was changed. Outputs are `research/AUDIT_LEDGER.csv` and `research/AUDIT_ROUND1.md`.

## 1. Scope

Files audited: 19 KQL files, 00 through 18, 348 queries. Builders were still editing files during the audit; the verdicts apply to the snapshot SHA-256 values below.

Snapshot drift check at report generation: all files still match the audited SHA-256 values.

| File | SHA-256 (first 16) | Queries | ACCEPT | TUNE | REJECT |
|---|---|---:|---:|---:|---:|
| `00_quick_simple_hunts.kql` | `1d054472abb02047` | 30 | 30 | 0 | 0 |
| `01_identity_and_access_ir.kql` | `0b151fa410b54169` | 18 | 5 | 10 | 3 |
| `02_endpoint_execution_and_process_ir.kql` | `919bd73994b90099` | 26 | 26 | 0 | 0 |
| `03_persistence_and_autoruns_ir.kql` | `fed8f5e638df6425` | 20 | 20 | 0 | 0 |
| `04_credential_access_ir.kql` | `c4853ec666e06a6e` | 16 | 15 | 1 | 0 |
| `05_lateral_movement_and_remote_access_ir.kql` | `d3e911a0fc7e5189` | 17 | 17 | 0 | 0 |
| `06_command_and_control_network_ir.kql` | `51963003af00a6ae` | 20 | 20 | 0 | 0 |
| `07_payload_and_file_activity_ir.kql` | `3c8afc1bfe170906` | 15 | 15 | 0 | 0 |
| `08_defense_evasion_and_tampering_ir.kql` | `ab8ea862c4539658` | 26 | 26 | 0 | 0 |
| `09_exfiltration_and_data_access_ir.kql` | `4d9f3ac3a9144c18` | 13 | 13 | 0 | 0 |
| `10_email_and_collaboration_ir.kql` | `5e768745798c5735` | 17 | 16 | 1 | 0 |
| `11_cloud_and_saas_ir.kql` | `0ea77074f6d3b511` | 17 | 5 | 11 | 1 |
| `12_ransomware_and_destructive_ir.kql` | `d9e5c81069ddb621` | 12 | 12 | 0 | 0 |
| `13_vulnerability_and_exploitation_ir.kql` | `777402c715d23c20` | 16 | 16 | 0 | 0 |
| `14_software_inventory_and_change_ir.kql` | `9ee4c58b436bc371` | 18 | 18 | 0 | 0 |
| `15_ioc_hunting_and_prevalence_ir.kql` | `a62027296eef5d8e` | 17 | 13 | 4 | 0 |
| `16_advanced_correlation_and_anomaly_ir.kql` | `63607d4304f50fb1` | 14 | 13 | 1 | 0 |
| `17_triage_timeline_and_incident_scope_ir.kql` | `8590a5140c4c6c97` | 12 | 12 | 0 | 0 |
| `18_cloud_workload_exposure_and_behavior_ir.kql` | `e38e775e3d17e31b` | 24 | 20 | 4 | 0 |
| **Total** | | **348** | **312** | **32** | **4** |

## 2. Validator Result

`python scripts/validate_kql.py --root <snapshot> --quiet`:

```
files=19 queries=348 cd_ready=202 hunting=146 errors=0 warnings=1
```

Exit code 0. The `WARN ADVANCED_OP` warning is `materialize()` (supported in Defender XDR Advanced Hunting). The validator is a structural linter only: it does not check column existence, column types, ActionType values, join keys, or CustomDetection-Ready output shape. It passes every REJECT and TUNE query in this ledger.

Method: validator plus a static pass that checked every identifier against the table in its own query branch, compared predicate literals to schema column types, checked CustomDetection-Ready output columns and source tables, checked per-branch time filters, join keys, duplicate text, non-ASCII characters, MITRE format, and placeholder indicators. ActionType values were verified against schema column descriptions where they enumerate values and against Microsoft Learn; Learn defers the rest to the in-portal schema reference, recorded as a coverage gap.

## 3. Verdict Counts

- ACCEPT: 312
- TUNE: 32
- REJECT: 4

ACCEPT means no defect found in static review: valid KQL shape, tables and columns present in `schema/xdr_tables.json` for the branch that uses them, correct classification, a real Timestamp filter, sane join keys, and no placeholder or enum defect found. It does not mean the query ran in a tenant.

| IssueClass | Queries |
|---|---:|
| `CD_OUTPUT_NO_TIMESTAMP` | 23 |
| `ACTIONTYPE_VALUES_UNVERIFIED` | 11 |
| `CD_SNAPSHOT_SOURCE` | 5 |
| `PLACEHOLDER_IOC` | 5 |
| `SCHEMA_TYPE_MISMATCH` | 4 |
| `HAS_TOKEN_MISS` | 1 |
| `JOIN_KEY_FRAGILE` | 1 |

## 4. Top Required Fixes

| # | Severity | IssueClass | Queries | Required fix |
|---:|---|---|---|---|
| 1 | REJECT | `SCHEMA_TYPE_MISMATCH` | 1.10, 1.11, 1.18, 11.11 | Fix predicate types to match schema column types. Schema and Microsoft Learn give exact types: AADSignInEventsBeta.RiskLevelAggregated int (0,1,10,50,100); RiskState int (0-5); IsExternalUser int (-1,0,1); GraphAPIAuditEvents.ResponseStatusCode string. Replace `RiskLevelAggregated in~ ("medium","high")` with `in (50, 100)`, `RiskState =~ "atRisk"` with `RiskState == 4`, `IsExternalUser == true` with `IsExternalUser == 1`, and `ResponseStatusCode >= 400` with `toint(ResponseStatusCode) >= 400` in the where clause and countif. |
| 2 | TUNE | `CD_OUTPUT_NO_TIMESTAMP` | 1.1, 1.2, 1.6, 1.7, 1.8, 1.10, 1.11, 1.12, 1.13, 1.14, 1.16, 1.17, 11.1, 11.3, 11.4, 11.5, 11.6, 11.10, 11.11, 11.12, 11.13, 11.14, 11.15 | Add Timestamp to CustomDetection-Ready summarize output. Standard section 4 requires Timestamp in the projection. Add Timestamp = max(Timestamp) or bin(Timestamp, 1h) to the summarize, or reclassify Hunting-Only. |
| 3 | TUNE | `CD_SNAPSHOT_SOURCE` | 11.1, 11.2, 18.14, 18.22, 18.23 | Reclassify inventory-snapshot sources marked CustomDetection-Ready. DeviceInfo, OAuthAppInfo, and AgentsInfo are inventory snapshots. Standard section 4 lists inventory queries as Hunting-Only. Reclassify or pivot to an event table. |
| 4 | TUNE | `ACTIONTYPE_VALUES_UNVERIFIED` | 1.8, 1.13, 1.16, 4.15, 10.9, 11.3, 11.4, 11.5, 11.6, 11.12, 11.13 | Pin or verify connector-dependent action filters. CloudAppEvents, DeviceEvents, IdentityDirectoryEvents, CloudAuditEvents, CloudKeyVaultEvents, CloudStorageAggregatedEvents action values are tenant/connector dependent (docs gap 7, TUNING 2.7; DeviceEvents gap 6). Run the 7-day action probe, replace broad contains with an explicit in~ list, or reclassify Hunting-Only. |
| 5 | TUNE | `PLACEHOLDER_IOC` | 15.12, 15.13, 15.14, 15.16, 16.13 | Replace placeholder IOC values before use. Lists hold 0000... hashes, 203.0.113.x, and example.invalid. Replace with incident IOCs and keep a Tuning comment; as written the query cannot hit. |
| 6 | TUNE | `HAS_TOKEN_MISS` | 1.14 | Fix ActionType has_any token miss. ActionType has_any on lowercase substrings cannot match CamelCase values such as LogonFailed. Use ActionType in~ ("LogonFailed") after confirming the IdentityLogonEvents enum. |
| 7 | TUNE | `JOIN_KEY_FRAGILE` | 18.12 | Replace fragile join key on raw command line. Exact ProcessCommandLine equality between AlertEvidence and process telemetry is brittle. Join on DeviceId plus SHA256 or FileName with a tight window. |
| 8 | TOOLING | `VALIDATOR` | scripts/validate_kql.py | Extend the validator: column-type checks against schema types (would catch all 4 type-mismatch rejects), has/has_any on dotted literals, the CD output Timestamp rule, and placeholder detection. |
| 9 | DOC | `ENUM_PROBES` | docs/XDR_TELEMETRY_AND_SCHEMA.md | Only DeviceEvents has a documented ActionType probe. Add probes for DeviceFileEvents, DeviceRegistryEvents, DeviceNetworkEvents, DeviceLogonEvents, DeviceProcessEvents, CloudAppEvents, IdentityDirectoryEvents, CloudAuditEvents, CloudKeyVaultEvents, and AgentsInfo state values. |

## 5. Coverage Gaps and Missing Files

- All 19 files in `kql/` (00 to 18) were audited; no `19_*.kql` exists. `kql/README.md` and `docs/QUERY_INDEX.md` were regenerated by the builders and list 19 files, 348 queries.
- No live execution: findings are static. No tenant was queried, so ActionType coverage, row counts, and query performance were not measured.
- ActionType enumeration is missing from `schema/xdr_tables.json` for most tables. Descriptions do enumerate CloudPolicyEnforcementEvents ActionType (Audit, Deny, Allow), AgentsInfo LifecycleStatus (Active, Blocked, Uninstalled, Deleted), DeviceInfo ExposureLevel (Low, Medium, High), and post-delivery ActionType values; Microsoft Learn defers the rest to the in-portal schema reference.
- Only DeviceEvents has a documented ActionType probe in `docs/XDR_TELEMETRY_AND_SCHEMA.md`.
- Validator blind spots: columns, types, enum values, join keys, CD output columns, placeholder literals, and non-ASCII in query bodies are not checked. Every REJECT and TUNE query in this ledger passes `validate_kql.py`.
- No duplicate query text, no invalid column, and no invalid Timestamp filter on a snapshot table was found. Snapshot tables without a Timestamp column are bounded through DeviceInfo or DeviceTvmInfoGathering or documented in a Tuning line.

## 6. Notes on Verdicts

- REJECT means the query cannot return correct rows as written: type mismatch, token match that cannot hit, or hardcoded test values in the predicate.
- TUNE means the query is structurally valid but needs a specific fix or tenant verification before acceptance as a runbook detection.
- ACCEPT is per-query static review only. Every CustomDetection-Ready query still needs the 7-day hunting baseline in docs/TUNING_AND_FALSE_POSITIVES.md before a rule is enabled.

Ledger: `research/AUDIT_LEDGER.csv` (columns: QueryID, File, Verdict, IssueClass, RequiredFix, Evidence).
