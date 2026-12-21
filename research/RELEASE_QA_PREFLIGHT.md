# Release QA Preflight

Independent release QA review for `C:/Code/xdr-ir-kql-runbook`.

- Review date: 2026-12-21, 13:25 to 13:28 CST.
- Snapshot: 2026-12-21 13:25:34 -0600. 44 files, excluding `.git` and `__pycache__`.
- Snapshot manifest SHA-256 (sha256sum of the sorted file hash list): `626c99037f3595a42eb1135736de5e102c4f36a57b2d099e772817e7dd2970f0`.
- Live tree was re-hashed at 13:27:00 and 13:28:13 and was unchanged from the snapshot.
- Concurrent work note: other workers modified `kql/` and `docs/` through 13:24:44 (last write: `kql/18_cloud_workload_exposure_and_behavior_ir.kql`). The tree was quiet for 41 seconds before this snapshot was taken. Findings apply to this snapshot only.
- This review changed no query, doc, script, schema, or git file. The only file created is `research/RELEASE_QA_PREFLIGHT.md`.

## Verdict

**FAIL** for release. Items 1, 3, and 5 fail on stale documentation left over from the last query reclassification pass. Items 2, 4, and 6 pass. `scripts/check_repo.py` passes and does not detect the stale docs.

## Commands Run (on the snapshot)

| Command | Exit | Output summary |
|---|---:|---|
| `python scripts/validate_kql.py` | 0 | `16_advanced_correlation_and_anomaly_ir.kql [Query 16.12]: WARN ADVANCED_OP`; `files=19 queries=348 cd_ready=188 hunting=160 errors=0 warnings=1` |
| `python scripts/catalog.py` | 0 | Per-file counts; `TOTAL: 348 queries, 188 CD, 160 hunting` |
| `python scripts/check_repo.py` | 0 | All 6 PASS lines; `RESULT: PASS (0 failures, 0 warnings)` |
| `scripts/generate_docs.py` render functions called in memory, no write | 0 | `docs/QUERY_INDEX.md` differs from generated output; `docs/MITRE_COVERAGE.md` is byte-identical to generated output |

## Checklist Results

### 1. README.md query counts and totals match catalog output and actual files: FAIL

What is correct:

- 19 KQL files in `kql/`, 348 `// Query` headers, 348 parsed queries, and 348 unique query IDs. README says "348 standalone queries across 19 domain files" (line 3).
- All 19 README per-file row counts for total queries are correct.
- README references row 18 (`kql/18_cloud_workload_exposure_and_behavior_ir.kql`, 24 queries) and that file exists with 24 queries.

What is stale at the snapshot:

- Current totals from `catalog.py` and `validate_kql.py`: 348 queries, **188** CustomDetection-Ready, **160** Hunting-Only.
- README still says **207** CustomDetection-Ready (line 5), **141** Hunting-Only (line 6), and `| **Total** | **348** | **207** | **141** |` (line 66).
- Eight per-file README rows have stale CD/Hunting columns:
  - line 48, `01_identity_and_access_ir.kql`: README 15/3, actual 12/6
  - line 49, `02_endpoint_execution_and_process_ir.kql`: README 21/5, actual 20/6
  - line 51, `04_credential_access_ir.kql`: README 10/6, actual 9/7
  - line 53, `06_command_and_control_network_ir.kql`: README 9/11, actual 8/12
  - line 57, `10_email_and_collaboration_ir.kql`: README 12/5, actual 11/6
  - line 58, `11_cloud_and_saas_ir.kql`: README 14/3, actual 6/11
  - line 60, `13_vulnerability_and_exploitation_ir.kql`: README 8/8, actual 7/9
  - line 65, `18_cloud_workload_exposure_and_behavior_ir.kql`: README 13/11, actual 10/14
- README line 88 says `0 errors, 2 warnings (both are expected materialize() advisories)`. Actual validator output is **0 errors, 1 warning**, on 16.12 only.

### 2. Every doc path linked from README.md exists: PASS

- README uses inline code paths, not Markdown link syntax. There are 0 Markdown links in the repository, so `check_repo.py` reports "0 relative link(s) checked". I therefore checked inline-code paths separately.
- README references 11 `docs/*.md` paths. All 11 exist.
- All file-like backticked paths in README (38 tokens) resolve, including `research/RESEARCH_BRIEF.md`, `schema/xdr_tables.json`, `kql/README.md`, and the four `scripts/*.py` files.
- All path-like backticked tokens across README and `docs/*.md` resolve; 0 missing.

### 3. Docs/QUERY_INDEX.md and docs/MITRE_COVERAGE.md current for all query files, including 18: FAIL

Split result:

- `docs/MITRE_COVERAGE.md`: **PASS**. Byte-identical to `generate_docs.render_mitre_coverage(load_queries(root))`. Lists 19 files, 348 queries, and all 24 query IDs for file 18 (`18.1` to `18.24`).
- `docs/QUERY_INDEX.md`: **FAIL**. It contains all 348 query IDs, including all 24 `18.x` IDs, and every file section is present. But it was generated before 19 queries were reclassified from CustomDetection-Ready to Hunting-Only, so it is not current:
  - Summary/total shows 348 / **207** / **141** instead of 348 / **188** / **160**.
  - Stale file summary rows and per-file "Queries:" lines for files 01, 02, 04, 06, 10, 11, 13, and 18.
  - Stale query rows (19): 1.8, 1.13, 1.16, 2.21, 4.15, 6.19, 10.9, 11.1, 11.2, 11.3, 11.4, 11.5, 11.6, 11.12, 11.13, 13.1, 18.14, 18.22, 18.23. All are shown as CustomDetection-Ready in the doc and are Hunting-Only in their headers now. Tiers match.

Root cause: the last edits changed classification lines and MITRE/query content after the last `generate_docs.py` run (docs generated 13:19:18; last KQL edit 13:24:44). MITRE coverage was unaffected by the classification changes, so it still matches.

### 4. ASCII punctuation and em/en dash check across md/kql: PASS

- Scanned 36 Markdown and KQL files in the snapshot (all `*.md` and `*.kql` outside `.git` and `__pycache__`). 0 non-ASCII characters, 0 em dashes, 0 en dashes.
- `check_repo.py` independently reports `[PASS] ASCII punctuation: 36 markdown and KQL files clean`.

### 5. Stale count claims, missing sections, broken links, placeholders, TODO markers, unsupported claims: FAIL

Findings:

1. README.md stale counts and warning count (details in item 1). Lines 5, 6, 48, 49, 51, 53, 57, 58, 60, 65, 66, 88.
2. docs/QUERY_INDEX.md stale classifications and summary totals for 19 queries, 8 file rows, and the total (details in item 3).
3. docs/IR_RUNBOOK.md uses 12 non-canonical zero-padded query IDs that do not match the IDs in `QUERY_INDEX.md` or the KQL headers:
   - line 80: `06.1` to `06.8` (canonical: `6.1` to `6.8`)
   - line 82: `04.1` to `04.5`, `05.1` to `05.6` (canonical: `4.1` to `4.5`, `5.1` to `5.6`)
   - line 88: `04.1` to `04.8` (canonical: `4.1` to `4.8`)
   - line 90: `05.1` to `05.10` (canonical: `5.1` to `5.10`)
   - line 106: `01.5` to `01.12` (canonical: `1.5` to `1.12`)
   - Every other numeric query reference across README and docs resolves to an existing canonical ID. These 12 are formatting errors only; the underlying queries exist.
4. Missing documentation links:
   - `docs/CLOUD_WORKLOAD_AND_EXPOSURE_GUIDE.md` (120 lines) exists in `docs/` but is not listed in README.md's Repository Layout table (README lists 11 of the 12 docs on disk).
   - `docs/IR_RUNBOOK.md` section 10 lists companion documents and mentions file 18, but omits `docs/CLOUD_WORKLOAD_AND_EXPOSURE_GUIDE.md` itself.
   - No other doc references the new guide.
5. `docs/CLOUD_WORKLOAD_AND_EXPOSURE_GUIDE.md` Query map has 3 stale classifications:
   - 18.14, 18.22, and 18.23 are shown as CustomDetection-Ready; actual headers are Hunting-Only. Tiers match.
6. research/AUDIT_ROUND1.md (a research artifact, outside the release docs) claims "Snapshot drift check at report generation: all files still match the audited SHA-256 values". At this snapshot, 3 files do not match its table: `01_identity_and_access_ir.kql` (listed 0b151fa410b54169, actual 3727b9fb21e14520), `11_cloud_and_saas_ir.kql` (listed 0ea77074f6d3b511, actual 59c3691d3dd8a06a), `18_cloud_workload_exposure_and_behavior_ir.kql` (listed e38e775e3d17e31b, actual 29427840035f7c8e). Its REJECT rows 1.10, 1.11, 1.18, and 11.11 also still describe earlier predicate forms; at this snapshot those queries use the corrected int/string comparisons and `toint(ResponseStatusCode)`. Refresh or mark the audit as a frozen pre-fix snapshot.
7. Broken relative links: none. 0 Markdown link targets exist; all backticked file and directory paths resolve.
8. TODO / FIXME / TBD / TBC / XXX markers: none in md/kql.
9. Intentional placeholders only: `kql/15_*` uses documented IOC placeholders (`example.invalid`, `203.0.113.x`, all-zero hashes), and `kql/17_*` uses `PASTE_*` parameters; both are documented in README, `docs/QUERY_EXAMPLES.md`, and `docs/IOC_AND_PREVALENCE_TRADECRAFT.md`.
10. Other claim checks:
    - `docs/QUERY_EXAMPLES.md` has 10 `## Example` investigations and all cited query IDs exist.
    - `docs/INCIDENT_SCENARIO_MATRIX.md` "all Query IDs cited were read from current files": confirmed, every canonical numeric token resolves.
    - `schema/xdr_tables.json` has `fetched_at: 2026-12-21` and the Microsoft Learn source URL; README's 2026-12-21 schema date matches.
    - No Sentinel-only table names found in `kql/*.kql` (beyond the four the validator blocks: Syslog, SigninLogs, OfficeActivity, SecurityAlert, SecurityEvent, CommonSecurityLog, etc. were also grepped and absent).
    - `docs/SOURCES.md` says 90 URLs returned HTTP 200. I extracted 90 unique URLs: 88 returned 200 with a bare curl UA; 2 returned 403 to bare curl (detect.fyi and the Microsoft Security Blog ClickFix page) and both returned 200 when retried with a browser User-Agent. Not treated as a repo defect.

### 6. check_repo.py result: PASS

Exit code 0 on the snapshot:

```
Repo QA: C:\Users\shotg\AppData\Local\Temp\qa_snap
[PASS] Required files: 10/10 present; LICENSE absent (optional)
[PASS] KQL validator: files=19 queries=348 cd_ready=188 hunting=160 errors=0 warnings=1
[PASS] ASCII punctuation: 36 markdown and KQL files clean
[PASS] Markdown links: 0 relative link(s) checked
[PASS] docs/QUERY_INDEX.md coverage: all 348 query IDs present
[PASS] docs/MITRE_COVERAGE.md coverage: all 348 query IDs present
RESULT: PASS (0 failures, 0 warnings)
```

No failures to report for `check_repo.py`. Its blind spots explain why it passes while items 1, 3, and 5 fail: it checks query ID presence in the two generated docs, not that the docs equal generator output; it does not compare README counts or classifications to `catalog.py`; and its link check has no Markdown links to test because the docs use inline-code paths.

## Required Fixes (short list)

1. Regenerate `docs/QUERY_INDEX.md` with `python scripts/generate_docs.py` (updates 19 query rows, 8 file summary rows, and totals to 348 / 188 / 160; re-check `docs/MITRE_COVERAGE.md` stays unchanged).
2. Update README.md: lines 5 and 6 (188 CD, 160 Hunting-Only), rows at lines 48, 49, 51, 53, 57, 58, 60, 65, total line 66, and validation line 88 (0 errors, 1 warning, 16.12). Add `docs/CLOUD_WORKLOAD_AND_EXPOSURE_GUIDE.md` to the Repository Layout table and to the IR_RUNBOOK section 10 companion list.
3. Fix the 12 zero-padded query references in `docs/IR_RUNBOOK.md` lines 80, 82, 88, 90, and 106 (change `06.x` to `6.x`, `04.x` to `4.x`, `05.x` to `5.x`, `01.x` to `1.x`).
4. Update the `docs/CLOUD_WORKLOAD_AND_EXPOSURE_GUIDE.md` Query map rows for 18.14, 18.22, and 18.23 to Hunting-Only (or reclassify the queries if CD is intended).
5. Refresh `research/AUDIT_ROUND1.md` and `research/AUDIT_LEDGER.csv`, or label them as a frozen pre-fix snapshot; their hash drift claim and 4 REJECT rows no longer match the current files.
6. Optional: add a count-consistency and generator-freshness check to `scripts/check_repo.py` so stale README/QUERY_INDEX state fails `check_repo.py` instead of passing it.

## Other Verified Facts

- `kql/` has 19 files, 348 query headers, 348 parsed queries, 0 duplicate IDs, 0 validator errors.
- File 18 has 24 queries (10 CustomDetection-Ready, 14 Hunting-Only after the last reclassification) and all 24 IDs appear in both generated docs.
- `docs/QUERY_EXAMPLES.md` count claim (10 worked investigations) is accurate.
- `docs/CLOUD_WORKLOAD_AND_EXPOSURE_GUIDE.md` Timestamp claims for its 23 listed tables match `schema/xdr_tables.json`; its only content drift is the three classification rows above.
- No commit or push was performed.
