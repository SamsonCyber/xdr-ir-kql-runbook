# KQL Operator Cheatsheet for Defender XDR Incident Response

This cheatsheet walks an analyst from a first Advanced Hunting query to the
correlated, multi-stage shapes used in this library. Every example targets
Microsoft Defender XDR Advanced Hunting tables documented in
`schema/xdr_tables.json` and follows `docs/QUERY_AUTHORING_STANDARD.md`.

Rules that apply to every snippet below:

- Filter `Timestamp` on every table source before joins, unions, or aggregation.
- Do not use `let` declarations. Every query is table-first with inline time filters, literals, arrays, and parenthesized inline subqueries.
- Stay inside the Defender XDR schema. Do not use Sentinel-only tables such as
  `SecurityAlert`, `SecurityEvent`, `SigninLogs`, `OfficeActivity`, or `Syslog`.
- ASCII only. No em dashes or en dashes in comments or query text.
- Query IDs are unique across the library. Query `N.M` lives in file `NN_*.kql`.
- Run `python scripts/validate_kql.py --quiet` before treating a query as done.
  The validator is a static linter, not a live Advanced Hunting test, and it
  rejects any `let` declaration with `LET_DISALLOWED`.

## 1. Basic Query Shape

The smallest useful hunt is table, time filter, behavior filter, projection,
sort, and a row cap. Start here before adding joins.

```kql
// Basic shape, adapted from Query 0.1 in 00_quick_simple_hunts.kql.
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where InitiatingProcessFileName in~ ("winword.exe", "excel.exe", "outlook.exe", "msedge.exe", "chrome.exe")
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe")
| project Timestamp, DeviceId, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine, ProcessUniqueId, InitiatingProcessUniqueId, ReportId
| order by Timestamp desc
| take 100
```

Operator order matters:

1. `where Timestamp >= ...` first, so the engine reads less data.
2. Narrow behavior filters next.
3. `project` stable entity columns for triage.
4. `order by` after projection on high-volume tables.
5. `take` to cap output during hunting.

`order by` and `sort by` are synonyms. `take N` and `limit N` are synonyms.

## 2. Filtering Operators

| Operator | Meaning | Notes |
|---|---|---|
| `==` | Exact equality, case-sensitive for strings | Works for numbers, GUIDs, booleans |
| `=~` | Equality, case-insensitive for strings | Use for names and paths where case varies |
| `!=` | Inequality, case-sensitive | Use `not(Column =~ "x")` for case-insensitive not-equal |
| `in (a, b)` | Membership, case-sensitive | Inline list or inline array literal |
| `in~ (a, b)` | Membership, case-insensitive | Preferred for product and process names |
| `!in (a, b)` | Not in list | Combine with types carefully |
| `!in~ (a, b)` | Not in list, case-insensitive | Common for allowlist exclusions |
| `contains` | Substring match, case-insensitive | Use on paths, URLs, command lines |
| `contains_cs` | Substring match, case-sensitive | Rarely needed |
| `startswith` / `endswith` | Prefix or suffix, case-insensitive | `startswith_cs` / `endswith_cs` for exact case |
| `has` | Whole-term match | Terms split on non-alphanumeric characters |
| `has_any` | Any listed term matches | Accepts an inline `dynamic([...])` array |
| `matches regex` | Regex match | Case-sensitive by default; add `(?i)` |
| `between (a .. b)` | Inclusive range | Works for datetime, numbers, strings |
| `isnull` / `isnotnull` | Null test | Distinct from empty string |
| `isempty` / `isnotempty` | Null or empty-string test | Use before joins on optional fields |

Examples:

```kql
// Case-insensitive membership. Pattern from 01_identity_and_access_ir.kql.
AADSignInEventsBeta
| where Timestamp >= ago(7d)
| where ErrorCode == 0
| where ClientAppUsed !in~ ("Browser", "Mobile Apps and Desktop clients")
| where RiskLevelAggregated >= 50 or RiskState in (4, 5)
```

```kql
// contains for command lines and paths. contains is case-insensitive substring.
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where FileName =~ "powershell.exe"
| where ProcessCommandLine contains "-enc" or ProcessCommandLine contains "FromBase64String" or ProcessCommandLine contains "-windowstyle hidden"
| project Timestamp, DeviceId, DeviceName, AccountName, ProcessCommandLine, ReportId
```

```kql
// contains_cs when case is evidence, for example a case-sensitive token.
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where ProcessCommandLine contains_cs "LSASS"
| project Timestamp, DeviceId, DeviceName, FileName, ProcessCommandLine, ReportId
```

### When to use has and has_any

`has` and `has_any` search terms, not substrings. A term is a run of
alphanumeric characters. Punctuation becomes a separator. That makes `has`
fast and useful for clean tokens, but wrong for paths, URLs, IP addresses,
hashes, and command-line flags.

```kql
// Good use: clean alphanumeric tokens.
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where ProcessCommandLine has_any ("mimikatz", "sekurlsa", "lsadump")
| project Timestamp, DeviceId, DeviceName, FileName, ProcessCommandLine, ReportId
```

```kql
// Bad use: has on a path. The backslashes split the path into terms and can miss.
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where FolderPath has @"\AppData\Local\Temp\"

// Correct: contains for paths, or a verbatim regex.
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where FolderPath contains @"\AppData\Local\Temp\"
```

Use `contains` for paths, command-line fragments with punctuation, URLs, and
IP addresses. Use `in~` for a fixed list of exact literals. Use `matches
regex` when a literal substring cannot express the pattern, for example
file extensions or registry service paths. The repository validator warns
when it sees `has` or `has_any` applied to a quoted string containing
punctuation such as `\`, `/`, `:`, or `.`.

### Regex

`matches regex` is case-sensitive unless the pattern includes `(?i)`.

```kql
// File extension check, case-insensitive. Pattern from Query 0.2.
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where FileName matches regex @"(?i)\.(exe|dll|scr|bat|cmd|ps1|vbs|js|hta|msi)$"
| project Timestamp, DeviceId, DeviceName, FileName, FolderPath, ProcessCommandLine, ReportId
```

### Null and empty

`isnull()` tests the null value. `isempty()` tests null or `""`. On string
columns use `isempty()` / `isnotempty()` before joining on optional keys.

```kql
AlertEvidence
| where Timestamp >= ago(30d)
| where isnotempty(DeviceId)
| project Timestamp, AlertId, DeviceId, DeviceName, AccountUpn
```

## 3. Time

| Function or pattern | Use |
|---|---|
| `ago(7d)` | Rolling lookback from query time |
| `datetime(2026-12-01T00:00:00Z)` | Fixed incident window |
| `bin(Timestamp, 5m)` | Time bucketing for rates and beacon checks |
| `datetime_diff("second", Later, Earlier)` | Interval or duration |
| `Timestamp >= ago(7d)` | Inline lookback repeated on each table source |

Rolling lookback with inline `ago()` on the table source:

```kql
DeviceNetworkEvents
| where Timestamp >= ago(7d)
| where ActionType == "ConnectionSuccess"
| summarize Connections = count() by bin(Timestamp, 1h), DeviceId
| order by Connections desc
```

Fixed incident window. Use UTC. Query 17.3 uses this shape for a process
tree:

```kql
DeviceProcessEvents
| where Timestamp between (datetime(2026-12-01T00:00:00Z) .. datetime(2026-12-02T00:00:00Z))
| project Timestamp, DeviceId, DeviceName, AccountName, FileName, ProcessCommandLine, ProcessUniqueId, InitiatingProcessUniqueId
| order by Timestamp asc
```

Interval arithmetic:

```kql
DeviceNetworkEvents
| where Timestamp >= ago(7d)
| where ActionType == "ConnectionSuccess"
| project Timestamp, DeviceId, RemoteIP
| order by DeviceId, RemoteIP, Timestamp asc
| serialize
| extend PrevTime = prev(Timestamp)
| where isnotnull(PrevTime)
| extend IntervalSeconds = datetime_diff("second", Timestamp, PrevTime)
| summarize Intervals = count(), AvgSeconds = round(avg(IntervalSeconds), 1) by DeviceId, RemoteIP
| where Intervals >= 20
```

Notes:

- Standard Advanced Hunting retention is 30 days. Use `ago(30d)` for
  persistence and cloud audit work, `ago(7d)` for most hunts.
- Use `ago()` for rolling hunts. Use `datetime(...)` only for a dated
  incident, and label the window in the query text.
- `ago(1d)` is valid. Do not use fractional days where an hour value is
  clearer: `ago(12h)`.
- For Custom Detections, the rule editor owns lookback. Queries already use
  inline `ago()` or `datetime()` filters; adjust or remove the inline window
  when the rule frequency differs.

## 4. Shaping the Result Set

### extend, project, project-away

`extend` adds computed columns. `project` chooses and renames columns.
`project-away` removes noisy dynamic columns while keeping the rest.

```kql
DeviceProcessEvents
| where Timestamp >= ago(7d)
| extend ProcessAgeMinutes = datetime_diff("minute", Timestamp, ProcessCreationTime)
| project Timestamp, DeviceId, DeviceName, AccountName, FileName, ProcessCommandLine, ProcessAgeMinutes, ReportId
| project-away ReportId
```

In `project` and `extend`, `NewName = OldColumn` renames a column. Do this
before joins so join keys have the same name on both sides and duplicate
column names do not receive numeric suffixes.

### summarize

`summarize` groups rows and computes aggregations. Common functions:

| Function | Purpose |
|---|---|
| `count()` | Number of rows |
| `dcount(Column)` | Approximate distinct count; preferred over `count_distinct` |
| `countif(Predicate)` | Count rows where predicate is true |
| `dcountif(Column, Predicate)` | Distinct count on a filtered subset |
| `make_set(Column, N)` | Dynamic array of distinct values, capped at N |
| `make_list(Column, N)` | Dynamic array of all values, capped at N |
| `min`, `max`, `avg`, `stdev` | Numeric or datetime summaries |
| `any(Column)` | One arbitrary value; use for samples, not proof |
| `arg_max(Timestamp, *)` | Row with the latest timestamp per group |

```kql
// Rare parent-child pairs across the fleet. Adapted from Query 16.9.
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where ActionType == "ProcessCreated"
| where isnotempty(InitiatingProcessFileName) and isnotempty(FileName)
| summarize EventCount = count(), DeviceCount = dcount(DeviceId), FirstSeen = min(Timestamp), LastSeen = max(Timestamp), SampleCommandLine = any(ProcessCommandLine), SampleDevice = any(DeviceName) by ParentProcess = InitiatingProcessFileName, ChildProcess = FileName
| where DeviceCount <= 3 and EventCount >= 2
| order by DeviceCount asc, EventCount desc
```

```kql
// Latest process event per device.
DeviceProcessEvents
| where Timestamp >= ago(7d)
| summarize arg_max(Timestamp, *) by DeviceId
| project Timestamp, DeviceId, DeviceName, FileName, ProcessCommandLine
```

```kql
// top N and countif for a compact summary.
DeviceProcessEvents
| where Timestamp >= ago(7d)
| summarize Runs = count(), PowerShellRuns = countif(FileName =~ "powershell.exe"), Hosts = dcount(DeviceId) by FileName
| top 10 by Runs desc
```

`make_set` and `make_list` syntax:

```kql
DeviceProcessEvents
| where Timestamp >= ago(7d)
| summarize ProcessNames = make_set(FileName, 10), ProcessSequence = make_list(FileName, 25) by DeviceId, DeviceName
| project DeviceId, DeviceName, ProcessNames, ProcessSequence
```

`make_set` removes duplicates. `make_list` keeps them. Treat ordering in
both as best-effort; sort rows before summarizing if order matters for a
review artifact.

## 5. Joins, Unions, and Correlation

### Join kinds

| Kind | Behavior |
|---|---|
| `innerunique` | Default. Deduplicates left rows by join key before matching |
| `inner` | All matching row combinations from both sides |
| `leftouter` | All left rows, matching right values where present |
| `rightouter` | All right rows, matching left values where present |
| `fullouter` | All rows from both sides |
| `leftanti` | Left rows with no match on the right |
| `leftsemi` | Left rows with at least one match on the right, left columns only |
| `rightanti` / `rightsemi` | Mirror of anti and semi across sides |

Use `kind=inner` for correlation work. The default `innerunique` can drop
duplicate left rows with the same key, which silently invalidates counts
and timelines. The library writes `kind=inner` explicitly on every
correlation join.

### Join keys

Same-named keys use a comma-separated list:

```kql
// Three-stage chain by device and process lineage. Adapted from Query 16.1.
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where ActionType == "ProcessCreated"
| where FileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe")
| project DeviceId, DeviceName, LaunchTime = Timestamp, ProcessUniqueId, LaunchProcess = FileName, ProcessCommandLine
// Stage 2: public outbound connections from the launched process lineage.
| join kind=inner (
    DeviceNetworkEvents
    | where Timestamp >= ago(7d)
    | where ActionType == "ConnectionSuccess"
    | where isnotempty(RemoteIP)
    | project DeviceId, ProcessUniqueId = InitiatingProcessUniqueId, NetworkTime = Timestamp, RemoteIP, RemotePort, RemoteUrl
) on DeviceId, ProcessUniqueId
// Stage 3: file creation by the same process lineage.
| join kind=inner (
    DeviceFileEvents
    | where Timestamp >= ago(7d)
    | where ActionType == "FileCreated"
    | project DeviceId, ProcessUniqueId = InitiatingProcessUniqueId, FileTime = Timestamp, DroppedFileName = FileName, FolderPath
) on DeviceId, ProcessUniqueId
// Tuning: require the network and file stages to follow the launch, not precede it.
| where NetworkTime >= LaunchTime and FileTime >= LaunchTime
| project Timestamp = LaunchTime, DeviceName, LaunchProcess, ProcessCommandLine, NetworkTime, RemoteIP, RemotePort, RemoteUrl, FileTime, DroppedFileName, FolderPath
| order by Timestamp desc
```

Different-named keys use `$left` and `$right`:

```kql
// Child process expansion by lineage. Pattern from Query 17.3.
DeviceProcessEvents
| where Timestamp >= ago(7d)
| join kind=inner (
    DeviceProcessEvents
    | where Timestamp >= ago(7d)
    | where ProcessUniqueId =~ "PASTE_PROCESS_UNIQUE_ID"
    | project ParentUniqueId = ProcessUniqueId
) on $left.InitiatingProcessUniqueId == $right.ParentUniqueId
| project Timestamp, DeviceId, DeviceName, AccountName, FileName, ProcessCommandLine, ProcessUniqueId, InitiatingProcessUniqueId
```

### Time-window correlation

KQL joins do not carry time semantics. Join on the entity key, then apply a
`between` window to the matched timestamps. This is the pattern behind
16.1, 16.2, 16.3, 16.5, and 16.11.

```kql
DeviceLogonEvents
| where Timestamp >= ago(7d)
| where ActionType == "LogonSuccess"
| where LogonType matches regex @"(?i)^(network|remote)"
| project DeviceId, TargetDevice = DeviceName, LogonTime = Timestamp, AccountName, SourceIP = RemoteIP
| join kind=inner (
    DeviceProcessEvents
    | where Timestamp >= ago(7d)
    | where ActionType == "ProcessCreated"
    | project DeviceId, ProcTime = Timestamp, AccountName, SpawnedProcess = FileName, ProcessCommandLine
) on DeviceId, AccountName
| where ProcTime between (LogonTime .. LogonTime + 10m)
| project LogonTime, ProcTime, TargetDevice, AccountName, SourceIP, SpawnedProcess, ProcessCommandLine
```

### Anti-joins for first-seen baselines

`kind=leftanti` returns rows with no match. Use it for first-seen
validation against a historical baseline.

```kql
// First-seen process name per device in the last 24 hours. Adapted from Query 16.8.
DeviceProcessEvents
| where Timestamp >= ago(24h)
| where ActionType == "ProcessCreated"
| where isnotempty(FileName)
| summarize RecentCount = count(), FirstSeen = min(Timestamp), SampleCommandLine = any(ProcessCommandLine), SampleParent = any(InitiatingProcessFileName) by DeviceId, DeviceName, FileName
// Leftanti removes process names already seen on the device during the 29-day baseline.
| join kind=leftanti (
    DeviceProcessEvents
    | where Timestamp >= ago(30d) and Timestamp < ago(24h)
    | where ActionType == "ProcessCreated"
    | where isnotempty(FileName)
    | summarize PreviousCount = count() by DeviceId, FileName
) on DeviceId, FileName
| order by RecentCount desc
```

### Union

`union` stacks rows from multiple tables or subqueries. `withsource` adds a
column naming the source table. Tables with different columns get nulls for
missing columns.

```kql
union withsource = TableName
    (DeviceProcessEvents
    | where Timestamp >= ago(7d)),
    (DeviceNetworkEvents
    | where Timestamp >= ago(7d)),
    (DeviceFileEvents
    | where Timestamp >= ago(7d))
| summarize Events = count(), Devices = dcount(DeviceId) by TableName
| order by Events desc
```

When unioning subqueries, project the same columns in the same order in each
branch so the result is predictable.

```kql
union
    (DeviceProcessEvents
    | where Timestamp >= ago(7d)
    | project Timestamp, TableName = "DeviceProcessEvents", DeviceId, DeviceName, Detail = ProcessCommandLine),
    (DeviceNetworkEvents
    | where Timestamp >= ago(7d)
    | project Timestamp, TableName = "DeviceNetworkEvents", DeviceId, DeviceName, Detail = strcat(RemoteIP, ":", tostring(RemotePort)))
| order by Timestamp desc
```

### Serializing ordered rows and prev()

Time-delta analysis needs a deterministic row order. `order by` followed by
`serialize` forces the row order used by `prev()`. Then verify the previous
row belongs to the same entity group before computing the interval.

```kql
// Regular interval connection analysis. From Query 6.6.
DeviceNetworkEvents
| where Timestamp >= ago(7d) and ActionType == "ConnectionSuccess" and isnotempty(RemoteIP)
| order by DeviceId, InitiatingProcessFileName, RemoteIP, RemotePort, Timestamp asc
| serialize
| extend PrevTime = prev(Timestamp), PrevDevice = prev(DeviceId), PrevProcess = prev(InitiatingProcessFileName), PrevIP = prev(RemoteIP), PrevPort = prev(RemotePort)
| where DeviceId == PrevDevice and InitiatingProcessFileName == PrevProcess and RemoteIP == PrevIP and RemotePort == PrevPort
| extend IntervalSec = datetime_diff("second", Timestamp, PrevTime)
| summarize Connections = count(), AvgInterval = round(avg(IntervalSec), 1), StdevInterval = round(stdev(IntervalSec), 1), MinInterval = min(IntervalSec), MaxInterval = max(IntervalSec) by DeviceId, DeviceName, InitiatingProcessFileName, RemoteIP, RemotePort
| where Connections >= 20 and StdevInterval < AvgInterval * 0.2
| order by Connections desc
```

Without the `where` comparing previous-row entity keys, the first row of a
new group would compute an interval against the last row of the prior group.

## 6. Advanced Patterns

### Inline table-first patterns

Every query starts with a table expression. Time windows, IDs, lists, and helper tables are inline. Do not declare `let` variables; the validator rejects them with `LET_DISALLOWED`.

```kql
// Inline parameter values and an inline helper subquery.
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where DeviceId =~ "PASTE_DEVICE_ID"
| summarize ProcessCount = count(), ProcessNames = make_set(FileName, 10) by DeviceId, DeviceName
| join kind=leftouter (
    DeviceNetworkEvents
    | where Timestamp >= ago(7d)
    | where DeviceId =~ "PASTE_DEVICE_ID"
    | summarize NetworkCount = count() by DeviceId
) on DeviceId
```

Incident windows, IDs, and indicator lists are inline literals repeated at each use. Replace every placeholder before running. Use parenthesized inline subqueries in `join`, `union`, and `toscalar()` positions.

### Repeated inline subqueries

The library does not use `materialize()` or `let` helpers. When a subquery is needed in more than one branch, repeat the inline expression or use a parenthesized `union` of branches.

```kql
// Alert scope repeated inline for the process pivot. Pattern from Query 16.12.
AlertInfo
| where Timestamp >= ago(30d)
| where Severity in~ ("High", "Medium")
| project AlertId, AlertTitle = Title, Severity, Category
| join kind=inner (
    AlertEvidence
    | where Timestamp >= ago(30d)
    | project AlertId, DeviceId, DeviceName, AccountUpn
) on AlertId
| where isnotempty(DeviceId)
| join kind=inner (
    DeviceProcessEvents
    | where Timestamp >= ago(30d)
    | project DeviceId, TelemetryTime = Timestamp, ProcName = FileName
) on DeviceId
| summarize Alerts = dcount(AlertId) by DeviceId, DeviceName
| order by Alerts desc
```

The validator emits an `ADVANCED_OP` warning for `materialize()`, `externaldata`, and `evaluate`. Do not use `materialize()` in a CustomDetection-Ready query or in a Custom Detection rule. Custom Detections are single-table and cannot use joins, unions, `externaldata`, or `evaluate`.

### Dynamic arrays

A dynamic array is a list value. `dynamic([...])` creates one inline. Inline arrays can be passed directly to operators that accept lists; do not bind them with `let`.

```kql
// Inline indicator values in network predicates. Replace placeholders before running.
DeviceNetworkEvents
| where Timestamp >= ago(30d)
| where RemoteIP in ("203.0.113.10", "203.0.113.11") or RemoteUrl contains "malicious.example.com" or RemoteUrl contains "cdn.bad-host.example.net"
| project Timestamp, DeviceId, DeviceName, RemoteIP, RemotePort, RemoteUrl, InitiatingProcessFileName
| order by Timestamp desc
```

Indexing and length:

```kql
DeviceNetworkEvents
| where Timestamp >= ago(1d)
| where isnotempty(RemoteUrl)
| extend Labels = split(tostring(parse_url(RemoteUrl).Host), ".")
| extend HostLabel = tostring(Labels[0]), LabelCount = array_length(Labels)
| project Timestamp, DeviceId, RemoteUrl, HostLabel, LabelCount
| take 20
```

`array_length`, `array_index_of`, `array_concat`, `pack_array`, and
`set_union` operate on dynamic arrays. After the `split` above,
`array_index_of(Labels, "example")` returns the zero-based index or `-1`,
and `set_union` combines two arrays into one distinct array.

### mv-expand

`mv-expand` turns one row with an array into one row per array element. Use
it after `make_set`, `make_list`, or `parse_json` when you need to filter or
join on individual elements.

```kql
DeviceProcessEvents
| where Timestamp >= ago(7d)
| summarize ProcessNames = make_set(FileName, 10) by DeviceId, DeviceName
| mv-expand ProcessName = ProcessNames to typeof(string)
| where ProcessName in~ ("powershell.exe", "cmd.exe", "mshta.exe")
| project DeviceId, DeviceName, ProcessName
```

### parse, extract, split

`extract(regex, captureGroup, text)` returns a regex capture.
`parse ... with` matches literal delimiters left to right. `split` returns a
dynamic array.

```kql
// Regex capture of an encoded PowerShell argument.
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where ProcessCommandLine contains "-enc"
| extend EncodedArg = extract(@"\s-enc\s+([A-Za-z0-9+/=]+)", 1, ProcessCommandLine)
| where isnotempty(EncodedArg)
| project Timestamp, DeviceId, DeviceName, FileName, EncodedArg, ReportId
```

```kql
// parse captures text between literal delimiters.
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where ProcessCommandLine contains "-enc "
| parse ProcessCommandLine with * "-enc " EncodedArg
| where isnotempty(EncodedArg)
| project Timestamp, DeviceId, DeviceName, FileName, EncodedArg
```

`parse` adds the column even when the pattern does not match, with an empty
value. Filter with `isnotempty()` after parsing. Use `extract` when the
delimiter is a pattern rather than a literal.

### parse_json

`parse_json()` converts a JSON string into a dynamic object that can be
indexed by key.

```kql
DeviceProcessEvents
| where Timestamp >= ago(7d)
| extend Details = parse_json(tostring(AdditionalFields))
| extend KeyValue = tostring(Details["someKey"])
| project Timestamp, DeviceId, DeviceName, KeyValue
```

Check the field first in a small sample. Dynamic fields differ by table and
license, and absent keys return null rather than an error.

### pack and bag_pack

`bag_pack()` (and its legacy aliases `pack()` and `pack_dictionary()`) build a
dynamic property bag from key and value pairs. `pack_array()` builds a dynamic
array. Use bags for compact structured output, not for constants in
detection predicates.

```kql
DeviceProcessEvents
| where Timestamp >= ago(1d)
| extend Summary = bag_pack("device", DeviceName, "file", FileName, "processId", ProcessId)
| project Timestamp, DeviceId, Summary
| take 20
```

### externaldata and evaluate

Do not use `externaldata` or `evaluate` in Defender XDR Custom Detections or
in this library. Custom Detection rules are single-table and do not support
`join`, `union`, `externaldata`, or `evaluate`. Advanced Hunting itself has
its own operator surface and restrictions; treat data-loading and plugin
operators as unsupported for Defender XDR unless Microsoft documents them
for your tenant. Prefer inline arrays, parenthesized inline subqueries, and `parse_json`.

## 7. Performance and Correctness Pitfalls

| Pitfall | Consequence | Fix |
|---|---|---|
| No `Timestamp` filter on a joined table | Huge scan, timeout | Filter every source before join |
| Default join kind on duplicate keys | `innerunique` drops left rows | Write `kind=inner` explicitly |
| `has` or `has_any` on paths, URLs, IPs | Tokenization misses or over-matches | Use `contains`, `in~`, `matches regex` |
| Trailing comma inside `in~ (...)` | Syntax error | Remove the comma before `)` |
| Trailing pipe at end of query | Syntax error | Delete the trailing pipe character |
| Duplicate Query IDs across files | Catalog conflict | Use the file number as the ID prefix |
| `order by` on unprojected high-volume data | Slow, wide output | `project` first, then `order by` |
| Join on high-cardinality raw events | Row explosion, timeouts | `summarize` before joining |
| Missing `serialize` before `prev()` | Intervals computed across groups | Order by entity, `serialize`, check `prev` keys |
| `isnull` used for an empty string | Missed or over-broad matches | Use `isempty` on string columns |
| Windows path in a normal string | Escape errors | Use `@"..."` verbatim strings |
| Regex without `(?i)` | Case-sensitive misses | Add `(?i)` to the pattern |
| Using `count_distinct` | Allowed but slower | Prefer `dcount` |
| Sentinel-only tables | Query fails in Defender XDR | Use `schema/xdr_tables.json` tables only |
| `let` declaration in a query | Validator ERROR LET_DISALLOWED | Inline the value, list, time window, or parenthesized subquery |
| Em dash or smart punctuation | Validator warning, copy issues | Use ASCII hyphens and plain punctuation |

Additional correctness notes:

- `module`-style comments are not KQL; use `//` for comments.
- Backslash is an escape character in normal KQL strings. Use verbatim
  strings for Windows paths and regex escapes: `@"\Windows\Temp"`.
- Trailing commas before a closing parenthesis are a syntax error in KQL.
  Remove the trailing comma in `in~ ("a", "b")` lists and `pack(...)` calls.
- A query must not end with a trailing pipe character.
- Column names are case-sensitive. `DeviceId` and `DeviceID` are not the
  same column. Verify every column in `schema/xdr_tables.json`.
- Joining two tables with duplicate non-key column names produces numeric
  suffixes. Rename or project columns before the join.
- A query that returns zero rows in one tenant is not proof of absence. Check
  timestamp format, timezone, table availability, sensor health, and license
  coverage, then test with a known-present entity.

## 8. Classification Rules

| Classification | Criteria |
|---|---|
| `CustomDetection-Ready` | One table, no `join`, `union`, `externaldata`, or `evaluate`, schema-only columns, Timestamp filter, stable entity columns, explicit where thresholds |
| `Hunting-Only` | Multi-table join or union, fleet baseline or prevalence, analyst interpretation, tenant-tuned thresholds, lookup or parameter patterns not supported by Custom Detections |

Tiers:

| Tier | Shape |
|---|---|
| 1 | Instant triage, one table, broad filter, short query |
| 2 | Focused behavioral hunt or single-table baseline |
| 3 | Correlated hunt with joins, unions, time windows, or cross-entity pivots |
| 4 | Deep multi-stage hunt with inline subqueries, prevalence, beaconing, or three-plus tables |

## 9. From Hunt to Custom Detection

1. Hunt in Defender XDR for 7 to 14 days and record volume and false
   positive drivers.
2. Keep only single-table, single-event signals. If the query uses `join`,
   `union`, `externaldata`, or a fleet baseline, it stays Hunting-Only.
3. Copy the query into the Custom Detection rule editor and remove all `//`
   comments and header lines.
4. Adjust or remove the inline `ago()` or `datetime()` window. Set
   lookback in the rule.
5. Remove `order by Timestamp desc` and any `take`/`limit` used for display.
6. Confirm the projection includes stable entity columns such as `Timestamp`,
   `DeviceId`, `ReportId`, `AccountObjectId`, `NetworkMessageId`, or `AlertId`.
7. Set explicit `where` thresholds in the query. Do not rely on display
   truncation as a threshold.
8. Test in hunting mode before enabling response actions. Add exclusions for
   approved admin tooling, test tenants, and known scanners after observing
   real data.

See `docs/QUERY_AUTHORING_STANDARD.md` for the full header format and
conversion rules, `docs/IR_RUNBOOK.md` for the analyst workflow, and
`docs/TUNING_AND_FALSE_POSITIVES.md` for baseline and exclusion guidance.

## 10. Quick Reference

```kql
// Rolling lookback, equality, membership, projection, sort, cap.
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where ActionType == "ProcessCreated"
| where FileName in~ ("powershell.exe", "cmd.exe", "mshta.exe")
| project Timestamp, DeviceId, DeviceName, AccountName, FileName, ProcessCommandLine, ProcessUniqueId, InitiatingProcessUniqueId, ReportId
| order by Timestamp desc
| take 100
```

```kql
// Summary with thresholds and rarity.
DeviceNetworkEvents
| where Timestamp >= ago(7d)
| where ActionType == "ConnectionSuccess"
| where isnotempty(RemoteIP)
| summarize Connections = count(), Devices = dcount(DeviceId), ActiveHours = dcount(bin(Timestamp, 1h)) by RemoteIP, RemotePort
| where Devices <= 2 and Connections >= 20
| order by Connections desc
```

```kql
// Time-window join across two tables.
UrlClickEvents
| where Timestamp >= ago(7d)
| where IsClickedThrough == true
| project NetworkMessageId, ClickTime = Timestamp, Url, AccountUpn
| join kind=inner (
    EmailEvents
    | where Timestamp >= ago(7d)
    | project NetworkMessageId, EmailTime = Timestamp, Subject, SenderFromAddress, RecipientEmailAddress
) on NetworkMessageId
| where ClickTime between (EmailTime .. EmailTime + 24h)
| project ClickTime, AccountUpn, Subject, SenderFromAddress, RecipientEmailAddress, Url
| order by ClickTime desc
```

```kql
// Ordered interval analysis with serialize and prev.
DeviceNetworkEvents
| where Timestamp >= ago(7d)
| where ActionType == "ConnectionSuccess"
| order by DeviceId, RemoteIP, Timestamp asc
| serialize
| extend PrevTime = prev(Timestamp), PrevDevice = prev(DeviceId), PrevIP = prev(RemoteIP)
| where DeviceId == PrevDevice and RemoteIP == PrevIP
| extend IntervalSec = datetime_diff("second", Timestamp, PrevTime)
| summarize Intervals = count(), AvgInterval = round(avg(IntervalSec), 1) by DeviceId, RemoteIP
| where Intervals >= 20
| order by Intervals desc
```
