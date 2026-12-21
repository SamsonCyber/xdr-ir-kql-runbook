# Structure Audit: Uncommitted Structural Upgrade

Independent structural and logic audit of `C:/Code/xdr-ir-kql-runbook` working tree against HEAD commit `669abe8`.

- Verdict: **PASS**
- Audit date: 2026-12-21.
- Scope: uncommitted working tree vs HEAD `669abe8`. Read-only except writing this file. No commit, push, or edit to any kql, doc, schema, or script file.
- Method: command checks, line-level executable-code diff against HEAD, an independent parser for banners, sections, tuning, inline comments, and counts, plus content spot checks across all 19 files.

## 1. Command Summaries

`python scripts/validate_kql.py --quiet` (exit 0):

```
16_advanced_correlation_and_anomaly_ir.kql [Query 16.12]: WARN ADVANCED_OP: Uses a non-basic operator; verify Defender XDR support
files=19 queries=348 cd_ready=188 hunting=160 errors=0 warnings=1
```

`python scripts/catalog.py` (exit 0):

```
TOTAL: 348 queries, 188 CD, 160 hunting
```

`python scripts/check_repo.py` (exit 0):

```
[PASS] Required files: 10/10 present; LICENSE absent (optional)
[PASS] KQL validator: files=19 queries=348 cd_ready=188 hunting=160 errors=0 warnings=1
[PASS] Generated docs freshness: QUERY_INDEX.md, MITRE_COVERAGE.md, and kql/README.md match generator output
[PASS] ASCII punctuation: 39 markdown and KQL files clean
[PASS] Markdown links: 0 relative link(s) checked
[PASS] docs/QUERY_INDEX.md coverage: all 348 query IDs present
[PASS] docs/MITRE_COVERAGE.md coverage: all 348 query IDs present
RESULT: PASS (0 failures, 0 warnings)
```

## 2. File Structure, Counts, Tuning, and Comments

Definition used for complex: Tier 3 or 4, or join/union/materialize in executable code, or more than one `let`, or 35 or more executable code lines. Inline comments exclude header lines and `// ===` / `// ---` rule lines.

| File | Queries | CD | Hunting | Sections | Complex | Missing Tuning | Complex <2 inline |
|---|---:|---:|---:|---:|---:|---:|---:|
| `00_quick_simple_hunts.kql` | 30 | 18 | 12 | 4 | 12 | 0 | 0 |
| `01_identity_and_access_ir.kql` | 18 | 12 | 6 | 5 | 4 | 0 | 0 |
| `02_endpoint_execution_and_process_ir.kql` | 26 | 20 | 6 | 6 | 5 | 0 | 0 |
| `03_persistence_and_autoruns_ir.kql` | 20 | 17 | 3 | 5 | 3 | 0 | 0 |
| `04_credential_access_ir.kql` | 16 | 9 | 7 | 6 | 7 | 0 | 0 |
| `05_lateral_movement_and_remote_access_ir.kql` | 17 | 11 | 6 | 4 | 4 | 0 | 0 |
| `06_command_and_control_network_ir.kql` | 20 | 8 | 12 | 4 | 9 | 0 | 0 |
| `07_payload_and_file_activity_ir.kql` | 15 | 11 | 4 | 4 | 4 | 0 | 0 |
| `08_defense_evasion_and_tampering_ir.kql` | 26 | 23 | 3 | 6 | 3 | 0 | 0 |
| `09_exfiltration_and_data_access_ir.kql` | 13 | 8 | 5 | 3 | 4 | 0 | 0 |
| `10_email_and_collaboration_ir.kql` | 17 | 11 | 6 | 6 | 5 | 0 | 0 |
| `11_cloud_and_saas_ir.kql` | 17 | 6 | 11 | 3 | 3 | 0 | 0 |
| `12_ransomware_and_destructive_ir.kql` | 12 | 10 | 2 | 4 | 2 | 0 | 0 |
| `13_vulnerability_and_exploitation_ir.kql` | 16 | 7 | 9 | 4 | 8 | 0 | 0 |
| `14_software_inventory_and_change_ir.kql` | 18 | 5 | 13 | 4 | 13 | 0 | 0 |
| `15_ioc_hunting_and_prevalence_ir.kql` | 17 | 2 | 15 | 5 | 12 | 0 | 0 |
| `16_advanced_correlation_and_anomaly_ir.kql` | 14 | 0 | 14 | 4 | 14 | 0 | 0 |
| `17_triage_timeline_and_incident_scope_ir.kql` | 12 | 0 | 12 | 4 | 12 | 0 | 0 |
| `18_cloud_workload_exposure_and_behavior_ir.kql` | 24 | 10 | 14 | 8 | 11 | 0 | 0 |
| **Total** | **348** | **188** | **160** | **89** | **135** | **0** | **0** |

Checks that produced this table, all clean:

- Every file starts with the `// ===` banner and carries `File:`, `Domain:`, `Purpose:`, `Coverage:`, `Tables:`, `Design rules:`, `Classification summary:`, `Tier summary:`, and `Sections:`.
- Every `File:` value equals the actual file name.
- Every `Classification summary` and `Tier summary` number matches the file's queries; my independent count agrees with the validator.
- Every banner `Sections:` list equals the actual `// SECTION n:` headings in number and title.
- Every file has at least two sections; numbering starts at 1 and is contiguous.
- Every section has `Covers:` and `Focus:`; every query sits under a section; every section's `Covers` list equals the queries physically placed in it; no empty section.
- Every query has a non-empty `Tuning:` line (shortest 45 chars, all specific; no duplicated tuning text). All 348 queries carry one.
- Every complex query has at least 2 real inline comments (distribution: 44 with 2, 55 with 3, 23 with 4, 10 with 5, 2 with 6, 1 with 7). No complex query is below 2, so complex-low is 0 in every file.
- Query ID order and count are identical to HEAD in all 19 files (348 IDs, same sequence).

## 3. Executable Code Diff vs HEAD and Query 8.20

Method: for each file, strip comment-only lines and trailing `//` comments outside string literals, then compare the resulting executable line list to `git archive HEAD`.

Result: 18 of 19 files are byte-identical in executable code. The only difference is `kql/08_defense_evasion_and_tampering_ir.kql`, one line, inside Query 8.20:

- HEAD: `or (FolderPath !contains @"\System32\drivers@@" and FolderPath !contains @"\System32\DriverStore@@" and FolderPath !contains @"\SysWOW64@@" and FolderPath !contains @"\System32\drivers\etc\")`
- Working tree: `or (FolderPath !contains @"\System32\drivers" and FolderPath !contains @"\System32\DriverStore" and FolderPath !contains @"\SysWOW64" and FolderPath !contains @"\System32\drivers\etc")`

KQL assessment: the fix is correct. `@"..."` is a verbatim string, so the old `@@` suffixes required literal `@@` in `FolderPath` and never matched a real path; the new strings without `@@` are valid verbatim literals and `!contains` is a valid KQL operator. The query now excludes standard driver directories as intended. No `@@` remains anywhere in `kql/`. Minor note: `\System32\drivers` already subsumes `\System32\drivers\etc`, so the fourth clause is redundant but harmless.

No other executable change was found: no filter, column, threshold, table, join, or projection changed.

## 4. Section Clustering and Comment Quality

- Sections group contiguous queries by investigative intent; no query was found under a clearly wrong section. Full grouping was inspected for files 00, 08, 11, 16, and 18, and section titles plus query titles were listed for all 19 files. Examples: 00 splits Tier 1 sweeps, Tier 2 hunts, Tier 3 correlated chains, and Tier 4 prevalence/multi-stage; 08 groups Defender/ASR, firewall/log/service, logging suppression, UAC/driver, boot/termination, and correlated baselines; 11 groups OAuth/role/MFA, geography/SaaS/policy/key vault/storage, and alert correlation/recent admin review; 18 splits process/DNS, key vault/policy/audit, behavior/alert/campaign, exposure, hardware/certificates, data security, AI agents, and the exposure graph.
- Inline comments are specific, not filler. Samples: 0.20 explains the download-to-execution join on DeviceId and SHA256 and the one-hour window; 1.3 explains the failure baseline of five and pairing on account plus IP; 13.14 explains the alert-to-device-to-inventory chain and why vulnerability context is a left join; 16.12 explains the materialized alert scope and the one-hour evidence window; 18.12 explains the lowercased file-name join key and the 30-minute window.
- No duplicated meaningful inline comment text. The only repeated comment strings are the `// ===` and `// ---` rule lines (structural separators).
- No generic short filler comments found (heuristic scan for short comments that name no telemetry entity returned 0).

## 5. Docs, Validator, and Generator Agreement

- Top `README.md` states 348 queries, 19 sectioned files, 188 CustomDetection-Ready, 160 Hunting-Only, 89 named sections. All 19 per-file rows match actual counts, and the total row matches. README validation line matches the live validator (0 errors, 1 warning, 16.12 `materialize()`).
- `kql/README.md` lists 348 queries, 188 CD, 160 Hunting, 89 named sections, and contains 89 section title lines under its file and section catalog.
- `docs/QUERY_INDEX.md` and `docs/MITRE_COVERAGE.md` match `scripts/generate_docs.py` output (per `check_repo.py` freshness PASS); the index has 89 section headings.
- `docs/QUERY_AUTHORING_STANDARD.md` now documents the banner, sections, tuning, and two-inline-comments rule, matching what `scripts/validate_kql.py` enforces. The validator implements `BANNER_*`, `SECTION_COUNT`, `SECTION_SEQ`, `SECTION_COVERS`, `SECTION_FOCUS`, `NO_SECTION`, `TUNING`, and `COMMENTS` checks; its `is_complex` definition matches the audit definition (Tier 3/4, join/union/materialize, more than one `let`, 35+ code lines).
- `scripts/check_repo.py` now includes a generated-docs freshness check and passes.

## 6. ASCII, Files, and Secrets

- `md`/`kql` ASCII punctuation is clean (39 files, `check_repo.py` PASS; independent scan of markdown and KQL found 0 non-ASCII).
- One pre-existing non-ASCII observation outside md/kql: `scripts/validate_kql.py` line 355 contains literal em dash and en dash characters inside the `NON_ASCII_DASH` detector regex. It is present at HEAD and is intentional detection data, not an upgrade regression. No required fix.
- No untracked files in `git status`; modified files are the 19 KQL files plus `kql/README.md`, 4 docs (`QUERY_AUTHORING_STANDARD.md`, `QUERY_INDEX.md`, `SOURCES.md`), `README.md`, `research/RESEARCH_BRIEF.md`, and 3 scripts (`validate_kql.py`, `generate_docs.py`, `check_repo.py`), all consistent with the structural upgrade.
- No secret-like values introduced. Secret-pattern grep across the diff hits only the word "password" in prose, section titles, and query text. No `.env`, keys, or credential files.

## 7. Required Fixes

None. The upgrade passes. Optional hardening only:

1. `scripts/validate_kql.py`: machine-check that the banner `Sections:` list equals the section headings and that each section's `Covers:` list equals its placed query IDs. The current validator checks presence only; the independent audit found both consistent across all 19 files.
2. `kql/08_defense_evasion_and_tampering_ir.kql` Query 8.20: the `\System32\drivers\etc` clause is subsumed by `\System32\drivers`; keep or drop, no behavior change.

## 8. Audit Scope Note

This audit covers the uncommitted working tree versus HEAD `669abe8` at 2026-12-21. It does not re-review query logic against the Defender XDR schema; that was completed in `research/AUDIT_ROUND2.md` (348 ACCEPT). No secret values appear in this report.
