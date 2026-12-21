# XDR IR Query Authoring Standard

Every query in `kql/` is a standalone copy-paste block for Microsoft Defender XDR Advanced Hunting. The standard below keeps the library sectioned, fully commented, predictable for analysts, and easy to validate statically.

## 1. File Names, Banners, and Numbering

- File names use a two-digit domain prefix: `NN_domain_name.kql`.
- Query IDs use the file number as the integer part: `Query 5.3` lives in `05_*.kql`.
- Query IDs are unique across the whole library. Do not renumber or reorder existing queries when adding sections or comments.
- Every file starts with a complete banner in this shape:

```kql
// ============================================================================
// Microsoft Defender XDR IR KQL Runbook
// File: 01_identity_and_access_ir.kql
// Domain: Identity and access
// Purpose: What this file is for in an investigation.
// Coverage: The telemetry and attacker behaviors covered by this file.
// Tables: AADSignInEventsBeta, AADUserRiskEvents, IdentityInfo
// Design rules:
//   - Defender XDR Advanced Hunting tables only (schema/xdr_tables.json).
//   - Every query filters Timestamp first with ago() or datetime().
//   - One standalone query per block; two blank lines between queries.
//   - Comments explain stages and thresholds; no containment actions.
//   - CustomDetection-Ready queries use one table with no join or union.
// Classification summary: 12 CustomDetection-Ready, 6 Hunting-Only.
// Tier summary: T1=2, T2=12, T3=3, T4=1.
// Sections:
//   1. Sign-in anomalies and password spray
//   2. MFA, token, and risky sign-in behavior
//   3. Directory, OAuth, and identity reconnaissance
// ============================================================================
```

The `Classification summary` and `Tier summary` values must match the queries in the file. The `Sections` list must match the section headings that follow.

## 2. Section Headings

Every file is divided into at least two named sections. Sections group contiguous queries by investigation theme. Do not reorder existing query blocks or change query IDs merely to create sections.

Each section starts with:

```kql
// ============================================================================
// SECTION 1: Sign-in anomalies and password spray
// Covers: 1.1, 1.2, 1.3, 1.4
// Focus: High-volume failures, distributed spray, failed-then-success, and rare-country behavior.
// ============================================================================
```

Rules:

- Section numbers start at 1 and increase by 1 with no gaps.
- `Covers` lists the query IDs in that section.
- `Focus` explains the analyst intent in one sentence.
- Every query must sit below a section heading.
- Section names must describe the actual queries beneath them. Do not use catch-all names such as "Miscellaneous" or "Other queries".

## 3. Required Query Header

```kql
// ----------------------------------------------------------------------------
// Query 5.3 [Tier 2]: Long-lived outbound connections to rare destinations
// Classification: CustomDetection-Ready
// What it catches: Processes holding long TLS sessions to low-prevalence IPs.
// MITRE ATT&CK: T1071.001
// Tuning: Raise the session duration threshold for approved VPN and backup services.
// Tags: c2, network-events, beaconing, hunting-only, tier-2
// Search terms: long-lived, tls, rare, destination, sessionduration, remoteip
// ----------------------------------------------------------------------------
```

Required lines:

- `// Query <file>.<n> [Tier <1-4>]: <short title>`
- `// Classification: CustomDetection-Ready` or `// Classification: Hunting-Only`
- `// What it catches: <one sentence, one line>`
- `// MITRE ATT&CK: <comma-separated Txxxx or TAxxxx IDs>` (use `N/A (triage)` only when no technique applies)
- `// Tuning: <short note>` (thresholds, expected noise, or environment exclusions)
- `// Tags: <comma-separated lowercase hyphenated tags>` (at least two: domain, behavior, table family, tier, and classification)
- `// Search terms: <comma-separated lowercase search phrases>` (at least four high-signal analyst terms, process names, action types, fields, or table names; 60 characters max per term)

Optional lines:

- `// Source: <author, URL, or ATT&CK mapping>` if a query adapts a public pattern. Do not claim a source you did not read.
- Add extra `//` comment lines before the code for short logic or telemetry notes when the query needs more context than the standard header fields provide.

## 4. Inline Commenting

Header comments are not enough for complex logic. Add `//` comments inside the query body so a reviewer can follow the pipeline without reverse-engineering it.

Required for every Tier 3 or Tier 4 query, and every query that uses `join` or `union`, or 35 or more executable lines:

- At least two inline comments.
- Place a comment immediately before each stage or cluster of conditions it explains.
- Explain join keys, time windows, thresholds, de-duplication, prevalence logic, and intentional exclusions.
- Do not narrate obvious syntax line by line. Comments must add investigative meaning.

Simple Tier 1 and short Tier 2 queries may rely on their query header. Do not add noise comments such as "filter timestamp" to trivial blocks.

Comments must not mention containment, automatic response, or data not present in the query. Keep all comments ASCII. Do not use em dashes.

## 5. Tier Definitions

| Tier | Intent | Typical Shape |
|---|---|---|
| 1 | Instant triage and broad sweeps | 3 to 12 lines, one table, broad filter, low-noise columns |
| 2 | Focused behavioral hunt | one or two tables, multi-condition filter, grouping, or baseline |
| 3 | Correlated incident hunt | joins, unions, time windows, cross-entity pivots |
| 4 | Deep anomaly or campaign hunt | inline multi-stage subqueries, prevalence, beaconing, joins across three or more tables |

## 6. Classification Rules

`CustomDetection-Ready` means:

- One source table.
- No `join`, `union`, `externaldata`, or `evaluate`.
- Uses only columns present in `schema/xdr_tables.json`.
- Includes a time filter on `Timestamp`.
- Projects `Timestamp` and stable entity columns (for example `DeviceId`, `ReportId`, `AccountObjectId`, `NetworkMessageId`, `AlertId`).
- Thresholds and rare-value conditions are written as explicit where filters.

`Hunting-Only` means one or more of:

- Multi-table `join` or `union`.
- Fleet summary, prevalence, inventory, or baseline query that is not a per-event detection.
- Requires analyst interpretation or a threshold tuned per tenant.
- Uses a lookup or parameter pattern that Defender Custom Detection does not support.

Custom Detection conversion notes:

- Remove comments before pasting into the rule editor.
- Queries already use inline `ago()` or `datetime()` filters. The rule editor manages its own lookback window; adjust the inline window only when needed for the rule frequency.
- Remove `| order by Timestamp desc` for near-real-time single-row evaluation.
- Test the rule in hunting mode for at least 7 days before enabling response actions.

## 7. KQL Hygiene

- Do not use `let` declarations. Every block starts with a table expression, and every literal, time window, regex, or subquery is inlined. This includes removing `let StartTime`, scalar variables, dynamic-list variables, and tabular helper queries. Use inline values, inline arrays, and parenthesized inline subqueries in `join`, `union`, or `toscalar()` positions instead.
- Use inline time filters on every table filter, for example `| where Timestamp >= ago(7d)`. Keep the window consistent across branches of a single query.
- Use `ago(7d)` for rolling hunts, `ago(30d)` when hunting for persistence, and explicit `datetime(...)` only for a dated incident.
- Use `=~` and `in~` for case-insensitive string comparisons.
- Use `has` and `has_any` only for clean alphanumeric tokens. Use `contains`, `in~`, `matches regex`, or `==` for paths, command lines, URLs, IPs, and names with punctuation.
- Escape Windows paths with `@` verbatim strings: `@"C:\Windows\Temp"`.
- Use `matches regex` with `(?i)` only when a literal `contains` cannot express the pattern.
- Never use trailing commas in `in~ (...)` or `pack(...)`.
- Do not end a query with a trailing pipe.
- Do not use em dashes or non-ASCII punctuation in query comments.
- Do not use Sentinel-only tables (`SecurityAlert`, `SecurityEvent`, `Syslog`, `SigninLogs`, `OfficeActivity`, `DeviceCustomScriptEvents`, and similar). Stay in the Defender XDR Advanced Hunting schema documented in `schema/xdr_tables.json`.

## 8. Table and Column Grounding

- Every table must exist in `schema/xdr_tables.json`.
- Every referenced column must exist in that table, or be introduced earlier in the same query by `extend`, `project`, `summarize`, `parse`, or an inline scalar expression.
- Prefer stable columns. For example, `DeviceProcessEvents` has `ProcessUniqueId` and `InitiatingProcessUniqueId` for lineage; `DeviceNetworkEvents` has `InitiatingProcessUniqueId`.
- Verify column names against `schema/xdr_tables.json` and the table documentation linked in that file. Do not guess.

## 9. Query Shape and Cost

- Filter time first on every table before joins.
- Project only columns needed for triage. Use `project` before `order by` on high-volume tables.
- `summarize` before joining when joining high-cardinality event tables.
- Put the smaller table first and use `kind=inner` or `kind=leftouter` only when the logic requires it.
- Keep inline subquery branches as small as possible; project only required columns before a join and filter Timestamp inside every branch. `materialize()` and `let` helpers are not used in this library.
- Prefer `dcount()` for entity counts over `count_distinct()`.
- Test each query against a 24-hour window before using a 30-day window in production.

## 10. Detection and Safety Notes

- Queries are read-only. Do not add containment commands, suppression rules, or automatic actions inside a KQL block.
- Zero false positives is not assumed. Every detection should be triaged, tuned, and mapped to an owner before enabling response actions.
- Queries that look for sensitive data access are hunting queries. They should not be turned into automatic actions without legal and privacy review.

## 11. Generated Documentation

Three files are deterministic outputs of `scripts/generate_docs.py`:

- `kql/README.md`: file and section catalog, file anatomy, and maintenance commands.
- `docs/QUERY_INDEX.md`: every query grouped by file and named section with tier, classification, MITRE mapping, title, and description.
- `docs/QUERY_TAGS.md`: generated tag vocabulary plus every query's tags and search terms for fast lookup.
- `docs/MITRE_COVERAGE.md`: technique coverage and single-query techniques.

Do not hand-edit the generated files. Edit the KQL query headers and banners, then run:

```bash
python scripts/generate_docs.py
python scripts/check_repo.py
```

`scripts/check_repo.py` compares the generated files with fresh renderer output and fails when any of them is stale. `scripts/validate_kql.py` also checks that each banner `Sections` list matches the `// SECTION` headings and that each section's `Covers` list matches the query IDs placed beneath it. After changing any query file, rerun the validator, generator, and repository QA before committing.
