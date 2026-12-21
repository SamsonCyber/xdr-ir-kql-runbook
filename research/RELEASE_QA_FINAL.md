# Release QA Final (Post-Sectioning, Recheck)

Final release QA recheck for `C:/Code/xdr-ir-kql-runbook` after the Generated Documentation section was added to the authoring standard.

- Review date: 2026-12-21, 14:08 to 14:14 CST.
- Snapshot: 2026-12-21 14:09:07 -0600, 49 files, excluding `.git` and `__pycache__`.
- Snapshot manifest SHA-256 (sha256sum of the sorted file hash list): `6256d75c98b20c71e0faf164bc8af6eaaf31f6df15a7c3566909c9d1d98720f0`.
- Change since the 14:02:10 snapshot (`4848dd541b671c25f783b3040e0a7d2587082ad348cf7984c113de52c74a126f`): only two files differ.
  - `docs/QUERY_AUTHORING_STANDARD.md`: 9301 -> 10265 bytes, 167 -> 184 lines. The only change is the appended `## 11. Generated Documentation` section (17 lines, lines 168-184); the previous 167 lines are byte-identical.
  - `research/RELEASE_QA_FINAL.md`: this report.
- No KQL file, README, generated doc, script, schema, or other document changed between those two snapshots.
- Baseline: HEAD `669abe8d10fd335bb1107e75b16d66b637ec7d55` on `main`, tracking `origin/main`.
- Only `research/RELEASE_QA_FINAL.md` was written by this review. No commit or push.

## Post-Snapshot Change Notice

After the 14:09:07 snapshot and after the QA commands below were run, another process modified three files at 14:12:14 to 14:12:33 CST. These edits were not made by this review and are unrelated to the Generated Documentation fix.

- `scripts/validate_kql.py` (+7/-5 lines, 23113 bytes): adds the `LET_DISALLOWED` rule and drops `StartTime` as an accepted time filter.
- `docs/QUERY_AUTHORING_STANDARD.md` (+5/-4 lines, 10740 bytes, 185 lines): bans `let` declarations and requires inline `ago()` or `datetime()` filters. Section 11 remains present (now at line 170).
- `README.md` (+1/-1 line, 12580 bytes): matching wording change.
- No KQL file or generated doc has changed since the snapshot.

Live checks at 14:14:09 CST:

```
python scripts/validate_kql.py --quiet
files=19 queries=348 cd_ready=188 hunting=160 errors=211 warnings=1   (exit 1; 211 x LET_DISALLOWED)

python scripts/check_repo.py
[FAIL] KQL validator: files=19 queries=348 cd_ready=188 hunting=160 errors=211 warnings=1
[FAIL] Generated docs freshness: could not render expected docs: ... ERROR LET_DISALLOWED ...
RESULT: FAIL (2 failures, 0 warnings)   (exit 1)
```

Those 211 errors are existing `let` usage that the new post-snapshot rule rejects; the KQL library has not been migrated yet. The snapshot PASS below applies only to the 14:09:07 tree and to the Generated Documentation fix. A fresh QA is required once that no-let migration lands.

## Final Verdict (Snapshot 14:09:07)

**PASS for the 14:09:07 snapshot.** 7 of 7 checklist items pass. The prior sole blocker, the missing generated-documentation description in `docs/QUERY_AUTHORING_STANDARD.md`, is resolved and verified. No blockers remain for that snapshot.

Live-tree status at 14:14:09 is FAIL due to the post-snapshot no-let policy edits described above. Do not treat this snapshot PASS as a release clearance for the moved tree.

## Exact Command Outputs (Snapshot 14:09:07)

`python scripts/validate_kql.py --quiet` (exit 0):

```
files=19 queries=348 cd_ready=188 hunting=160 errors=0 warnings=1
```

Without `--quiet`, the only warning is:

```
16_advanced_correlation_and_anomaly_ir.kql [Query 16.12]: WARN ADVANCED_OP: Uses a non-basic operator; verify Defender XDR support
```

`python scripts/check_repo.py` (exit 0, run at the repository root):

```
Repo QA: C:\Code\xdr-ir-kql-runbook
[PASS] Required files: 10/10 present; LICENSE absent (optional)
[PASS] KQL validator: files=19 queries=348 cd_ready=188 hunting=160 errors=0 warnings=1
[PASS] Generated docs freshness: QUERY_INDEX.md, MITRE_COVERAGE.md, and kql/README.md match generator output
[PASS] ASCII punctuation: 40 markdown and KQL files clean
[PASS] Markdown links: 0 relative link(s) checked
[PASS] docs/QUERY_INDEX.md coverage: all 348 query IDs present
[PASS] docs/MITRE_COVERAGE.md coverage: all 348 query IDs present
RESULT: PASS (0 failures, 0 warnings)
```

Generated docs still match `scripts/generate_docs.py` byte-for-byte (files unchanged since the 14:02 snapshot; freshness re-verified above):

```
docs/QUERY_INDEX.md   IDENTICAL  87655 bytes  sha256 94790ee2a56aee19572e349ad874be2194cdf10e5d2d4404d874490e8f64d2f4
docs/MITRE_COVERAGE.md IDENTICAL   9699 bytes  sha256 a90650ea93dfa9b1c04e60b315cd35d38a26461af5fd3d3353f09a3f8d7b2b14
kql/README.md         IDENTICAL  13345 bytes  sha256 f56997cb4307914d9bbbce06fd9be697f70b2645af79665b6bbd0bb0229f5934
```

Freshness-check negative test (throwaway copy of the snapshot, appended one line to `kql/README.md`, `python scripts/check_repo.py`):

```
[FAIL] Generated docs freshness: stale files: kql/README.md; run python scripts/generate_docs.py
RESULT: FAIL (1 failures, 0 warnings)
```

Exit code 1. This confirms the behavior described in the new standard section.

## Checklist Results (Snapshot 14:09:07)

### 1. validate_kql.py --quiet summary: PASS

- Exact summary: `files=19 queries=348 cd_ready=188 hunting=160 errors=0 warnings=1`, exit 0. Matches the expected 19 files, 348 queries, 188 CustomDetection-Ready, 160 Hunting-Only, 0 errors, 1 warning.
- The single warning is the expected `materialize()` advisory in Query 16.12.

### 2. check_repo.py: PASS

- `RESULT: PASS (0 failures, 0 warnings)`, all PASS lines present, exit 0.
- Includes `[PASS] Generated docs freshness: QUERY_INDEX.md, MITRE_COVERAGE.md, and kql/README.md match generator output`.
- All 348 query IDs are present in both `docs/QUERY_INDEX.md` and `docs/MITRE_COVERAGE.md`.
- ASCII line reports 40 Markdown and KQL files clean.

### 3. README.md and kql/README.md: PASS

- `README.md`: 12554 bytes at the snapshot, 147 lines; unchanged from the 14:02 snapshot. All required section headings and 9/9 Contents anchors resolve; 12/12 docs listed in the Repository Map.
- `kql/README.md`: 13345 bytes, byte-identical to `render_kql_readme()` output. Contains the file and section catalog, file anatomy, and maintenance commands; reports "Named sections: 89".
- Section counts agree everywhere: 89 `// SECTION n:` headings, 89 banner `Sections:` entries, 89 README bullets, and 89 top-level `### n.` section headings in `docs/QUERY_INDEX.md`.

### 4. STRUCTURE_AUDIT.md and current final report: PASS

- `research/STRUCTURE_AUDIT.md` exists (10447 bytes), verdict is `- Verdict: **PASS**`, and section 7 states `Required Fixes: None.`.
- Non-blocking note from the prior report still stands: the audit's sentence that the validator checks presence only is outdated, because `scripts/validate_kql.py` enforces `BANNER_SECTION_LIST` and `SECTION_COVERS_MISMATCH`.
- This report records the PASS state for the 14:09:07 snapshot.

### 5. Executable KQL diff vs HEAD 669abe8 and source updates: PASS

- No KQL file changed since the 14:02 snapshot. The earlier comparison still holds: 18 of 19 files and 347 of 348 queries are identical to HEAD in executable code; Query 8.20 in `kql/08_defense_evasion_and_tampering_ir.kql` has one line changed (four verbatim path literals lose a doubled `@@`; 0 `@@` remain in `kql/`).
- `docs/SOURCES.md` (+43/-7 vs HEAD, unique URLs 90 -> 117) and `research/RESEARCH_BRIEF.md` (+374/-9, 42095 -> 80335 bytes) are unchanged from the 14:02 snapshot and remain ASCII-clean.

### 6. Git status, secrets, artifacts, remote and tracking: PASS

- At the snapshot: 29 modified files and 1 untracked file (`research/STRUCTURE_AUDIT.md`), all expected.
- Modified set: 19 KQL files; `kql/README.md`; `README.md`; `docs/QUERY_AUTHORING_STANDARD.md`; `docs/QUERY_INDEX.md`; `docs/SOURCES.md`; `research/RELEASE_QA_FINAL.md`; `research/RESEARCH_BRIEF.md`; `scripts/validate_kql.py`; `scripts/generate_docs.py`; `scripts/check_repo.py`.
- No unexpected files, secrets, or temp artifacts. Only ignored artifact: `scripts/__pycache__/` (2 `.pyc` files).
- Remote: `origin` fetch and push URLs are both `https://github.com/SamsonCyber/xdr-ir-kql-runbook.git`.
- Branch: `main` at `669abe8` tracking `origin/main`; `git rev-parse HEAD` equals `git rev-parse origin/main`. No divergence.
- No commit and no push performed.

### 7. docs/QUERY_AUTHORING_STANDARD.md and Generated Documentation section: PASS

- At the snapshot the standard is 184 lines, 10265 bytes, ASCII-clean. Its last 17 lines (168-184) are the new section `## 11. Generated Documentation`; the previous 167 lines are unchanged.
- The section names exactly the three deterministic generator outputs: `kql/README.md` (file and section catalog, file anatomy, maintenance commands), `docs/QUERY_INDEX.md` (every query grouped by file and named section with tier, classification, MITRE mapping, title, description), and `docs/MITRE_COVERAGE.md` (technique coverage and single-query techniques).
- It states: do not hand-edit those three files; edit the KQL query headers and banners; run `python scripts/generate_docs.py` and `python scripts/check_repo.py`.
- It states that `scripts/check_repo.py` compares generated files with fresh renderer output and fails when stale. Verified: the negative freshness test failed with exit code 1 and named the stale file.
- It states that `scripts/validate_kql.py` checks that each banner `Sections` list matches the `// SECTION` headings and each section `Covers` list matches the query IDs placed beneath it. Verified: those checks are `BANNER_SECTION_LIST` and `SECTION_COVERS_MISMATCH` in the validator; the prior negative test on a throwaway copy exited 1 with both errors.
- It tells authors to rerun the validator, generator, and repository QA after changing any query file. All three commands exist and pass at the snapshot.
- Prior sections 1 to 10 coverage (banner fields, at least two named sections per file, query headers, required Tuning, inline comments for complex queries) remains present and unchanged at the snapshot.

## Changed-File Summary vs HEAD 669abe8 (Snapshot 14:09:07)

Excluding this report: 28 files changed, 3173 insertions(+), 343 deletions(-). `docs/QUERY_AUTHORING_STANDARD.md` was +93/-13 vs HEAD at the snapshot, including the +17 lines of Section 11.

| Group | Files | Notes |
|---|---:|---|
| KQL library | 19 | Banners, sections, tuning lines, inline comments. Only Query 8.20 has an executable change (one line). |
| Generated query docs | 1 | `kql/README.md` regenerated; `docs/QUERY_INDEX.md` updated with section grouping. |
| Docs and overview | 4 | `README.md`, `docs/QUERY_AUTHORING_STANDARD.md` (now with Section 11), `docs/QUERY_INDEX.md`, `docs/SOURCES.md`. |
| Research | 1 | `research/RESEARCH_BRIEF.md` expanded with new source-backed notes. |
| Tooling | 3 | `scripts/validate_kql.py`, `scripts/generate_docs.py`, `scripts/check_repo.py`. |
| New audit artifact | 1 | `research/STRUCTURE_AUDIT.md` (untracked). |
| This report | 1 | `research/RELEASE_QA_FINAL.md`, now PASS for the snapshot. |

`docs/MITRE_COVERAGE.md` is unchanged from HEAD (byte-identical to generator output).

## Blockers

- Snapshot 14:09:07: none. The single prior blocker is resolved: `docs/QUERY_AUTHORING_STANDARD.md` now documents the three generated files, the no-hand-edit rule, the regeneration commands, the freshness check, and the validator section-structure checks.
- Live tree at 14:14:09: not clean. The post-snapshot no-let policy edits (14:12:14 to 14:12:33) leave 211 `LET_DISALLOWED` errors and `check_repo.py` at FAIL (2 failures, 0 warnings). Re-run this QA after that migration is complete.

## Attestation

- Snapshot manifest SHA-256: `6256d75c98b20c71e0faf164bc8af6eaaf31f6df15a7c3566909c9d1d98720f0` (taken 14:09:07 CST).
- Files written by this review: `research/RELEASE_QA_FINAL.md` only.
- No commit and no push performed.
