# Release QA Final

Independent final release QA for `C:/Code/xdr-ir-kql-runbook`.

- Review date: 2026-12-21, 13:33 to 13:35 CST.
- Snapshot: 2026-12-21 13:33:21 -0600, 47 files, excluding `.git` and `__pycache__`.
- Snapshot manifest SHA-256 (sha256sum of the sorted file hash list): `8e94e9a3cec06fb0b62986606b275009db410cd543cf88026f15f13e7f45ecdf`.
- Tree was quiet for 53 seconds before the snapshot; re-hashed and unchanged at 13:34:37 and 13:35:09.
- No query, doc, script, schema, or git file was changed by this review. The only file created is `research/RELEASE_QA_FINAL.md`.
- No commit or push.

## Final Verdict

**PASS.** All seven check items pass at the snapshot, and no release blocker remains. One non-blocking documentation note is recorded under item 5.

## Exact Command Outputs (snapshot)

`python scripts/validate_kql.py` (exit 0):

```
16_advanced_correlation_and_anomaly_ir.kql [Query 16.12]: WARN ADVANCED_OP: Uses a non-basic operator; verify Defender XDR support
files=19 queries=348 cd_ready=188 hunting=160 errors=0 warnings=1
```

`python scripts/catalog.py` (exit 0):

```
00_quick_simple_hunts.kql: 30 queries, 18 CD, 12 hunting
01_identity_and_access_ir.kql: 18 queries, 12 CD, 6 hunting
02_endpoint_execution_and_process_ir.kql: 26 queries, 20 CD, 6 hunting
03_persistence_and_autoruns_ir.kql: 20 queries, 17 CD, 3 hunting
04_credential_access_ir.kql: 16 queries, 9 CD, 7 hunting
05_lateral_movement_and_remote_access_ir.kql: 17 queries, 11 CD, 6 hunting
06_command_and_control_network_ir.kql: 20 queries, 8 CD, 12 hunting
07_payload_and_file_activity_ir.kql: 15 queries, 11 CD, 4 hunting
08_defense_evasion_and_tampering_ir.kql: 26 queries, 23 CD, 3 hunting
09_exfiltration_and_data_access_ir.kql: 13 queries, 8 CD, 5 hunting
10_email_and_collaboration_ir.kql: 17 queries, 11 CD, 6 hunting
11_cloud_and_saas_ir.kql: 17 queries, 6 CD, 11 hunting
12_ransomware_and_destructive_ir.kql: 12 queries, 10 CD, 2 hunting
13_vulnerability_and_exploitation_ir.kql: 16 queries, 7 CD, 9 hunting
14_software_inventory_and_change_ir.kql: 18 queries, 5 CD, 13 hunting
15_ioc_hunting_and_prevalence_ir.kql: 17 queries, 2 CD, 15 hunting
16_advanced_correlation_and_anomaly_ir.kql: 14 queries, 0 CD, 14 hunting
17_triage_timeline_and_incident_scope_ir.kql: 12 queries, 0 CD, 12 hunting
18_cloud_workload_exposure_and_behavior_ir.kql: 24 queries, 10 CD, 14 hunting
TOTAL: 348 queries, 188 CD, 160 hunting
```

`python scripts/check_repo.py` (exit 0, recorded at repository root before this report was written):

```
Repo QA: C:\Code\xdr-ir-kql-runbook
[PASS] Required files: 10/10 present; LICENSE absent (optional)
[PASS] KQL validator: files=19 queries=348 cd_ready=188 hunting=160 errors=0 warnings=1
[PASS] ASCII punctuation: 38 markdown and KQL files clean
[PASS] Markdown links: 0 relative link(s) checked
[PASS] docs/QUERY_INDEX.md coverage: all 348 query IDs present
[PASS] docs/MITRE_COVERAGE.md coverage: all 348 query IDs present
RESULT: PASS (0 failures, 0 warnings)
```

Generator comparison via `generate_docs.render_query_index(load_queries(root))` and `render_mitre_coverage(load_queries(root))` in memory (no writes):

```
docs/QUERY_INDEX.md byte-identical: True; len 70951; sha256 1f438c4cd3238da190c1df46fd4642ace214699934f2566af7672b85b0a614b0
docs/MITRE_COVERAGE.md byte-identical: True; len 9699; sha256 a90650ea93dfa9b1c04e60b315cd35d38a26461af5fd3d3353f09a3f8d7b2b14
```

## Checklist Results

### 1. README.md counts, classification rows, total, validation warning line, CLOUD guide layout row: PASS

- Lines 5 and 6: 188 CustomDetection-Ready, 160 Hunting-Only. Matches `catalog.py` and validator summary.
- All 19 per-file rows match catalog output: 0 mismatched rows out of 19. Per-file CD/Hunting columns match actual headers, including file 18 (24 / 10 / 14).
- Total row (line 67): 348 / 188 / 160.
- Validation line (line 89): "348 queries, 0 errors, 1 warning (expected materialize() advisory in Query 16.12)". Matches validator output (only 16.12 warns).
- Repository Layout has the CLOUD guide row at line 27: `docs/CLOUD_WORKLOAD_AND_EXPOSURE_GUIDE.md`.
- README lists all 12 docs that exist in `docs/` (12/12).

### 2. docs/QUERY_INDEX.md and docs/MITRE_COVERAGE.md byte-identical to current generator output: PASS

- `docs/QUERY_INDEX.md`: byte-identical, 70951 bytes, sha256 `1f438c4cd3238da190c1df46fd4642ace214699934f2566af7672b85b0a614b0`. Contains 348 query rows and 24 rows for file 18 (`18.1` to `18.24`). Summary totals match 348 / 188 / 160 and the tier split (61 / 169 / 85 / 33).
- `docs/MITRE_COVERAGE.md`: byte-identical, 9699 bytes, sha256 `a90650ea93dfa9b1c04e60b315cd35d38a26461af5fd3d3353f09a3f8d7b2b14`. Reports 19 query files, 348 queries, and includes all 24 file-18 query IDs.

### 3. docs/IR_RUNBOOK.md zero-padded query IDs removed; CLOUD guide referenced in section 10: PASS

- Regex scan for leading-zero query references (`0[1-9].\d{1,2}`) returns 0 hits; the previous 12 references are now canonical (`6.1` to `6.8`, `4.1` to `4.5`, `5.1` to `5.6`, `4.1` to `4.8`, `5.1` to `5.10`, `1.5` to `1.12`).
- Section 10 (line 177, "Additional coverage and companion guides") includes the CLOUD guide at line 186: `docs/CLOUD_WORKLOAD_AND_EXPOSURE_GUIDE.md`: table notes, query map, and caveats for file 18.

### 4. docs/CLOUD_WORKLOAD_AND_EXPOSURE_GUIDE.md query classifications match headers: PASS

- All 24 Query map rows match current tier and classification from the KQL headers: 0 mismatches.
- 18.14, 18.22, and 18.23 are listed as Hunting-Only, matching their headers (and matching README, catalog, and QUERY_INDEX).
- The guide's 23 table Timestamp claims match `schema/xdr_tables.json`.

### 5. Audit artifacts: PASS, with one non-blocking note

- `research/AUDIT_ROUND1.md` is marked frozen pre-fix: line 1 reads `**FROZEN PRE-FIX SNAPSHOT. See AUDIT_ROUND2.md for final status.**`
- `research/AUDIT_ROUND2.md` reports final query status: "ALL 348 QUERIES ACCEPTED. 0 TUNE, 0 REJECT remain." Its table lists 19 files / 348 queries / 188 CD / 160 Hunting / 348 ACCEPT. Its per-file SHA-256 values match all 19 current KQL files (0 mismatches).
- `research/AUDIT_ROUND2_LEDGER.csv`: 348 data rows, 348 unique QueryIDs equal to the current 348 query ID set, verdict counts 348 ACCEPT / 0 TUNE / 0 REJECT. Columns: QueryID, File, Verdict, IssueClass, RequiredFix, Evidence.
- `research/AUDIT_LEDGER.csv` remains the frozen round-1 ledger (348 rows: 312 ACCEPT, 32 TUNE, 4 REJECT), as referenced by the frozen round-1 report.
- Non-blocking note: `research/AUDIT_ROUND2.md` section 6 (lines 106 to 112, "Release-Doc Blockers Outside Query Scope") still narrates the doc blockers from its 13:30 snapshot (stale QUERY_INDEX, README warning line, IR_RUNBOOK zero-padded IDs). Those three blockers are fixed in the final tree and were verified in items 1 to 3 above. Section 2 does state the 13:30 snapshot time, so this is historical snapshot text, not a current tree defect; refresh that section if the audit note is meant to read as final-state prose.

### 6. README/doc paths resolve, ASCII punctuation clean, no unfinished-task markers, check_repo passes: PASS

- Backticked path tokens in README and `docs/*.md`: 0 missing; all 12 docs on disk are listed in README.
- Markdown links in repo Markdown: 0 (docs use inline-code paths); the independent inline path scan covers them and is clean.
- ASCII punctuation: 38 Markdown and KQL files scanned; 0 non-ASCII characters, 0 em or en dashes. `check_repo.py` reports `[PASS] ASCII punctuation: 38 markdown and KQL files clean`.
- Unfinished-task marker scan (TODO, FIXME, TBD, TBC, XXX): no hits in README, docs, kql, research, or intel except 2 descriptive lines inside `research/RELEASE_QA_PREFLIGHT.md` (line 74 heading and line 95 finding) that name the check itself. They are not action items; no other file contains a marker.
- `scripts/check_repo.py`: PASS, 0 failures, 0 warnings, exit 0.

### 7. Remaining release blockers: PASS (none)

- No stale counts, stale classifications, missing links, or broken generator outputs remain in README, `docs/QUERY_INDEX.md`, `docs/MITRE_COVERAGE.md`, `docs/IR_RUNBOOK.md`, or `docs/CLOUD_WORKLOAD_AND_EXPOSURE_GUIDE.md`.
- No query/library defects reported by the final round-2 audit (348 ACCEPT, 0 TUNE, 0 REJECT).
- Advisory only: `scripts/check_repo.py` was not extended to cross-check README/catalog counts or generator freshness (the optional prior-QA item); it passes on the current content, and the freshness check was done independently here. `research/RELEASE_QA_PREFLIGHT.md` remains as the historical snapshot report and is expected to show the pre-fix FAIL verdict.

## Prior QA Required Fixes Verified

| Prior fix | Status | Evidence |
|---|---|---|
| Regenerate QUERY_INDEX | DONE | Byte-identical to generator; 348 / 188 / 160 |
| Update README counts/rows/total/warning/layout | DONE | 19/19 rows match; line 89 says 1 warning; guide row present |
| Fix IR_RUNBOOK zero-padded IDs | DONE | 0 leading-zero query refs remain |
| Fix CLOUD guide classifications | DONE | 18.14, 18.22, 18.23 Hunting-Only; 24/24 rows match |
| Handle stale round-1 audit artifacts | DONE | Round 1 marked frozen; round 2 final 348 ACCEPT; ledger 348 rows |
| Optional check_repo hardening | NOT DONE (not required) | Scripts unchanged since preflight; freshness verified externally here |

## Attestation

- Snapshot manifest SHA-256: `8e94e9a3cec06fb0b62986606b275009db410cd543cf88026f15f13e7f45ecdf`.
- Only file written in the repository: `research/RELEASE_QA_FINAL.md`.
- No commit and no push performed.
