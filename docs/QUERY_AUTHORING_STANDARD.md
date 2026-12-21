# XDR IR Query Authoring Standard

Every query in `kql/` is a standalone copy-paste block for Microsoft Defender XDR Advanced Hunting. The standard below keeps the library predictable for analysts, reviewers, and static validation.

## 1. File and Query Numbering

- File names use a two-digit domain prefix: `NN_domain_name.kql`.
- Query IDs use the file number as the integer part: `Query 5.3` lives in `05_*.kql`.
- Query IDs are unique across the whole library.
- Each file starts with a header block describing the file purpose, design rules, and classification summary.
- Separate queries with two blank lines. Keep one query per block.

## 2. Required Query Header

```kql
// ----------------------------------------------------------------------------
// Query 5.3 [Tier 2]: Long-lived outbound connections to rare destinations
// Classification: CustomDetection-Ready
// What it catches: Processes holding long TLS sessions to low-prevalence IPs.
// MITRE ATT&CK: T1071.001
// ----------------------------------------------------------------------------
```

Required lines:

- `// Query <file>.<n> [Tier <1-4>]: <short title>`
- `// Classification: CustomDetection-Ready` or `// Classification: Hunting-Only`
- `// What it catches: <one sentence, one line>`
- `// MITRE ATT&CK: <comma-separated Txxxx or TAxxxx IDs>` (use `N/A (triage)` only when no technique applies)

Optional lines:

- `// Source: <author, URL, or ATT&CK mapping>` if a query adapts a public pattern. Do not claim a source you did not read.
- `// Tuning: <short note>` for thresholds or environment-specific exclusions.

## 3. Tier Definitions

| Tier | Intent | Typical Shape |
|---|---|---|
| 1 | Instant triage and broad sweeps | 3 to 12 lines, one table, broad filter, low-noise columns |
| 2 | Focused behavioral hunt | one or two tables, multi-condition filter, grouping, or baseline |
| 3 | Correlated incident hunt | joins, unions, time windows, cross-entity pivots |
| 4 | Deep anomaly or campaign hunt | multi-stage `let`, prevalence, beaconing, joins across three or more tables |

## 4. Classification Rules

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

- Remove `//` comments before pasting into the rule editor.
- Remove `let StartTime` or replace it with the rule editor lookback, which Defender manages.
- Remove `| order by Timestamp desc` for near-real-time single-row evaluation.
- Test the rule in hunting mode for at least 7 days before enabling response actions.

## 5. KQL Hygiene

- Use `ago(7d)` for rolling hunts, `ago(30d)` when hunting for persistence, and explicit `datetime(...)` only for a dated incident.
- Use `let StartTime = ago(7d);` at the top of every nontrivial query. Simple Tier 1 queries may inline `where Timestamp >= ago(7d)`.
- Use `=~` and `in~` for case-insensitive string comparisons.
- Use `has` and `has_any` only for clean alphanumeric tokens. Use `contains`, `in~`, `matches regex`, or `==` for paths, command lines, URLs, IPs, and names with punctuation.
- Escape Windows paths with `@` verbatim strings: `@"C:\Windows\Temp"`.
- Use `matches regex` with `(?i)` only when a literal `contains` cannot express the pattern.
- Never use trailing commas in `in~ (...)` or `pack(...)`.
- Do not end a query with a trailing pipe.
- Do not use em dashes or non-ASCII punctuation in query comments.
- Do not use Sentinel-only tables (`SecurityAlert`, `SecurityEvent`, `Syslog`, `SigninLogs`, `OfficeActivity`, `DeviceCustomScriptEvents`, and similar). Stay in the Defender XDR Advanced Hunting schema documented in `schema/xdr_tables.json`.

## 6. Table and Column Grounding

- Every table must exist in `schema/xdr_tables.json`.
- Every referenced column must exist in that table, or be introduced earlier in the same query by `extend`, `project`, `summarize`, `parse`, or a `let` scalar.
- Prefer stable columns. For example, `DeviceProcessEvents` has `ProcessUniqueId` and `InitiatingProcessUniqueId` for lineage; `DeviceNetworkEvents` has `InitiatingProcessUniqueId`.
- Verify column names against `schema/xdr_tables.json` and the table documentation linked in that file. Do not guess.

## 7. Query Shape and Cost

- Filter time first on every table before joins.
- Project only columns needed for triage. Use `project` before `order by` on high-volume tables.
- `summarize` before joining when joining high-cardinality event tables.
- Put the smaller table first and use `kind=inner` or `kind=leftouter` only when the logic requires it.
- Use `materialize()` when a `let` subquery is referenced more than once in a large join.
- Prefer `dcount()` for entity counts over `count_distinct()`.
- Test each query against a 24-hour window before using a 30-day window in production.

## 8. Detection and Safety Notes

- Queries are read-only. Do not add containment commands, suppression rules, or automatic actions inside a KQL block.
- Zero false positives is not assumed. Every detection should be triaged, tuned, and mapped to an owner before enabling response actions.
- Queries that look for sensitive data access are hunting queries. They should not be turned into automatic actions without legal and privacy review.
