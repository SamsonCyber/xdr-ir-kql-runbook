# Indicator and Prevalence Tradecraft

This guide explains how to use indicators in this repository without turning a hunt into a blocklist. It pairs with `intel/README.md`, `intel/ioc_template.csv`, `docs/IR_RUNBOOK.md`, and the lookup queries in `kql/15_ioc_hunting_and_prevalence_ir.kql`.

A hit is not a verdict. An indicator is a hypothesis about where to look next. Verify it against prevalence, signer, process context, and time before it changes what you do to a host or a user.

## 1. Indicator Types: Strength and Failure Modes

| Type | Strength | Failure mode | Typical telemetry |
|---|---|---|---|
| SHA-256 | Strongest file identity. Survives rename, path change, and repackaging of the container | Fails when the binary is rebuilt, patched, or packed per victim | `DeviceProcessEvents.SHA256`, `DeviceFileEvents.SHA256`, `DeviceImageLoadEvents.SHA256` |
| SHA-1 | Wide coverage in older tooling | Collision risk in theory, weaker match in practice, often missing on new files | `SHA1` columns on the same tables |
| IPv4 | Fast pivot for confirmed C2 | Shared hosting, CDN edges, NAT, scanners, and address reuse make it low precision | `DeviceNetworkEvents.RemoteIP`, `DeviceEvents.RemoteIP` |
| Domain | Better durability than IP for campaign infrastructure | Fast flux, subdomains, parked domains, shared SaaS hosting | `DeviceNetworkEvents.RemoteUrl`, `DeviceEvents.RemoteUrl` |
| URL | Closest to the actual request | Path churn, unique session tokens, and telemetry that records only the host name | `RemoteUrl`, `EmailUrlInfo` |
| File name | Cheap sweep for a known dropped file | Collides with legitimate system names and is trivially changed | `DeviceProcessEvents.FileName`, `DeviceFileEvents.FileName` |
| Command line | Describes behavior, not infrastructure | High volume, breaks on small argument changes, noisy for common binaries | `ProcessCommandLine`, `InitiatingProcessCommandLine` |

Practical rules:

1. Prefer behavior over infrastructure. A rare unsigned binary making a public connection is stronger evidence than a rare IP alone.
2. Treat file name and command-line indicators as hunting leads, never as block criteria.
3. Treat a URL path as a lead unless you have confirmed the host is malicious on its own. 15.8 and 15.9 exist partly to show how rare a full request URL always looks.
4. Hashes identify a sample, not a campaign. A campaign might have one hash per victim.

## 2. Indicator Metadata

Every indicator you plan to use needs more than a value. The `intel/ioc_template.csv` schema carries the minimum fields.

| Field | Meaning | Why it matters |
|---|---|---|
| `indicator_type` | sha256, sha1, ipv4, domain, url | Chooses the matching column and operator |
| `indicator` | The value | Must be exact and normalized before use |
| `confidence` | Your assessment: high, medium, low | Drives block, hunt, or ignore |
| `first_seen` | Earliest observed use, UTC | Defines the hunt window start |
| `last_seen` | Latest observed use, UTC | Defines the useful window end |
| `source` | Where it came from | Provenance for review and disclosure |
| `description` | One line of context | Keeps the reviewer oriented |
| `action` | hunt, watch, block candidate | Prevents accidental promotion |

Rules:

1. UTC timestamps only. Local time on a first-seen date creates scope errors.
2. Expire infrastructure indicators. An IP or domain that was active months ago has a high chance of reassignment. Set an expiry at collection time and honor it.
3. Hashes do not expire the same way as infrastructure, but a hash tied to a signed, widely deployed product does not belong in a blocklist at all.
4. Corroborate before promoting confidence. Two sources that copied the same upstream feed are one source. Look for independent observation, not repeat mentions.
5. Record the observation window for every lookup. 15.10, 15.11, and 15.16 state their baseline window in the query body; keep that convention.
6. Keep the indicator file and the incident record separate. Do not paste internal hostnames, usernames, or internal IP ranges into a repository shared with others, per `intel/README.md`.

Confidence ladder as a starting point:

| Confidence | Meaning | Allowed use |
|---|---|---|
| High | Confirmed in your own incident, or independently corroborated by two sources with a shared observation window | Block candidate after owner review |
| Medium | Single reputable source, plausible context, within expiry | Hunt and monitor, alert only |
| Low | Feed-only, past expiry, shared infrastructure, or no context | Ignore or keep in a hunting watchlist |

## 3. Prevalence Analysis

Prevalence answers one question: is this indicator common because it is benign, or rare because it is interesting?

### 3.1 Tenant-Wide Versus Host-Level Rarity

- Tenant-wide rarity is the baseline for promoting an indicator. 15.1 for hashes, 15.3 for names, 15.5 for IPs, 15.7 and 15.8 for domains and URLs give a ranked view.
- Host-level rarity matters more in a small fleet. A binary on two devices out of 40 is half the fleet. Use the device count against total device population, not a fixed number.
- `Devices <= 2` in 15.2, 15.4, 15.6, and 15.9 is a starting point. Raise it for larger fleets and state the reason in your tuning record.
- First-seen queries (15.10, 15.11) compare against a 90-day baseline. Anything absent from the baseline is new, which is not the same as malicious.

### 3.2 Signed Versus Unsigned Binaries

- Check `ProcessVersionInfoCompanyName`, `InitiatingProcessSignerType`, and `InitiatingProcessSignatureStatus` where the table provides them before promoting a rare hash.
- A rare signed binary from a known vendor is usually a deployment gap, not malware. Verify the signer and the product name.
- A rare unsigned binary in a user-writable path with a public connection is the pattern worth escalating.
- A signed binary can still be abused when a legitimate tool loads a malicious module. Use 15.15 to find rare loaded modules rather than relying on the host binary name.

### 3.3 Shared Infrastructure

The following classes are common by design. Treat a hit on them as weak until a process or hash gives context:

| Class | Examples | Treatment |
|---|---|---|
| CDN and cloud edge | Content delivery, object storage, application front doors | Never block from prevalence. Check the exact host and the process |
| Update services | OS, browser, agent update endpoints | Exclude by named host and process after baseline |
| Public resolvers and proxies | Resolver IPs, proxy pools | Never block. One IP fronts many users |
| Scanners and asset inventory | Vulnerability scanners, discovery sweeps | Exclude by scanner account and source IP with a review date |
| Mail and identity providers | Shared SaaS login and mail endpoints | Correlate to account and app, not to the IP |
| Vendor telemetry | Signed vendor agents reporting out | Confirm signer and process path before exclusion |

### 3.4 What Prevails Versus What Is Rare

A useful mental model:

1. If an indicator appears on most hosts and the process is signed by a known vendor, it is infrastructure, not an incident.
2. If it appears on a few hosts and the process is signed and expected for those hosts, it is a deployment scope question.
3. If it appears on a few hosts and the process is unsigned, in a user directory, or newly first-seen, it is a hunt.
4. If the same indicator appears with many distinct hashes or command lines, the indicator is too generic to carry the detection alone. 15.3 points this out with its distinct hash column.

## 4. From Hit to Scoped Hunt

Use this order after any indicator hit:

1. Confirm the hit table and time. A hash hit in `DeviceFileEvents` is a file that existed or was written, not proof of execution. Execution is `DeviceProcessEvents` or `DeviceImageLoadEvents`.
2. Check prevalence with the matching 15.x query. Record device count and first-seen date.
3. Pivot to the process and lineage for that host and time range. 15.14 gives a rough multi-table timeline; 17.x gives a proper device timeline for an incident window.
4. Check network context for the same process. A connection to a rare destination within the same session is the corroborating signal used in 15.16 and 06.x.
5. Check whether the destination or process appears on approved allowlists, management tooling, or deployment paths.
6. Decide the next action: block, hunt, or ignore.

Decision table:

| Condition | Action |
|---|---|
| Confirmed malicious binary, in your incident, hash verified | Block the hash at the device scope, alert and respond |
| High-confidence infrastructure indicator, correlated to a confirmed host hit | Block the destination, with owner and review date |
| Medium confidence, rare, unsigned, process context consistent | Hunt at fleet scope, alert only, do not block |
| Shared infrastructure, CDN, resolver, proxy, scanner | Ignore for blocking. Exclude with reason or scope hunt by process |
| File name or command line only, no hash or network context | Hunt the behavior, then correlate. Never block by name |
| Indicator past expiry or no provenance | Ignore. Remove it from the set |

Escalation rule: a block requires a stronger evidence chain than an alert. If the same signal can be produced by a vendor agent, scanner, or shared host, it is not a block candidate.

## 5. Placeholder Indicators and Inline IOC Lists

The lookup queries in file 15 ship with safe placeholders so the file is valid and never blocks or matches real infrastructure.

| Type | Placeholder used | Why it is safe |
|---|---|---|
| IPv4 | 203.0.113.10, 203.0.113.25 | Documentation range, not routed |
| Domain | example.invalid, malicious.example | Reserved example names |
| URL | https://example.invalid/payload.bin | Documentation host |
| SHA-256 | 64 zeros, 64 ones | Not a real file hash |
| SHA-1 | 40 zeros | Not a real file hash |

Placeholder rules:

1. Replace every placeholder before real hunting. A zero hash is not a match, but a copied query that still has placeholders misleads the next analyst.
2. Other documentation ranges are 192.0.2.0/24 and 198.51.100.0/24. Use them for examples in tickets and reports.
3. Never commit real customer or internal indicators into templates. Keep them in the tenant watchlist or the incident record.

How inline lookups work in queries 15.12, 15.13, 15.14, and 15.16:

```kql
DeviceProcessEvents
| where Timestamp >= ago(7d)
| where SHA256 in~ ("0000000000000000000000000000000000000000000000000000000000000000")
```

Usage rules:

1. The runbook avoids `let` declarations. Keep each indicator list literal inside the query that uses it, with one reviewed source list for that query.
2. Use `in~` for hashes, URLs, and lists of strings. The case-insensitive form protects you from mixed-case hex or host names.
3. Use `in` for IP lists. IP text in Defender XDR is normalized, but keep the values lowercase-free of spaces and brackets.
4. Domain matching in 15.13 and 15.14 uses a literal regex that matches the domain and its subdomains on a label boundary, not a bare substring. If you extend a domain list, edit the regex or use explicit `endswith` checks in the same query.
5. Set size. In-query lists are for small, reviewed sets. Large or frequently updated lists belong in a tenant watchlist or the Defender portal indicator list, per `intel/README.md`.
6. Keep the action comment with the set. A set is only a lookup. It does not block anything by itself.
7. When you update an indicator, update every query in file 15 that carries the same inline list. Duplicated lists drift if they are edited in only one query.

## 6. Common Query Mistakes

### 6.1 `has` Versus `contains`

`has` matches a whole term on token boundaries. It fails on paths, URLs, and any value with punctuation. `contains` matches a substring and is case-insensitive by default in KQL.

| Goal | Wrong | Right |
|---|---|---|
| Find a path | `FolderPath has "C:\\Windows\\Temp"` | `FolderPath contains @"C:\Windows\Temp"` |
| Find a domain in a URL | `RemoteUrl has "evil.example"` | `RemoteUrl contains "evil.example"` or the boundary regex in 15.13 |
| Find a command-line flag | `ProcessCommandLine has "-enc"` | `ProcessCommandLine contains "-enc"` |
| Match a known list of exact values | `RemoteIP has_any ("203.0.113.10")` | `RemoteIP in ("203.0.113.10")` |

Borderline cases: `has_any` on clean alphanumeric tokens is fine, and the authoring standard allows it. For anything with a dot, slash, colon, or dash, use `contains`, `in~`, or `matches regex`.

### 6.2 Short Domains

A short domain is a substring trap. A two or three character domain will appear inside unrelated host names and inside CDN-generated names. Boundary matching matters more than the list.

- Match on label boundaries, as the regex in 15.13 does, rather than on a bare substring.
- Check `RemoteUrl` as the host name, not as a full string, when the name can appear in a query parameter.
- For very short names, require a port, protocol, or process condition before treating a hit as meaningful.
- Remember that `RemoteUrl` in Defender XDR is often the host name or SNI, not the full request path. Treat it accordingly.

### 6.3 URL Host Name Versus Full Path

- A URL indicator normally means the host plus a path. The network table usually records the host. So a full-path URL match is stricter than it looks and will miss events where the path was never recorded.
- The reverse also holds: a full-path match on a path that contains a session id or token is always rare, which is why 15.9 warns about per-session identifiers.
- Practice: match the host first with the boundary regex, then filter the path with `contains` only when you have confirmed the telemetry carries the path for that process or proxy.
- Email and click telemetry carry full URLs; network telemetry carries the host and sometimes the path. Match the same indicator differently per table, and document the choice in the query header.

### 6.4 Hash Case and Formatting

- Defender XDR returns SHA-256 and SHA-1 as uppercase hex in the device tables. The lookup queries use `in~`, which is case-insensitive, so mixed-case lists still match.
- In the portal indicator import, paste the hash exactly as the vendor supplies it, and validate it is the right length: 64 hex characters for SHA-256, 40 for SHA-1.
- Do not paste hashes with a `0x` prefix, spaces, or quote marks. Those become silent non-matches.
- Do not compare a SHA-256 column against an MD5 value. The columns are separate and the query will simply return nothing.

## 7. Defender XDR Indicator Import Cautions

The portal lets you upload indicators for allow, alert, or block. That is a response action, not a hunting convenience.

1. Import only reviewed indicators. Do not paste a feed dump into the portal.
2. Scope the block. If the portal offers scope selection, prefer device or device group over tenant wide for a new block.
3. Separate allow and block lists by owner. An allow entry for an indicator that is also on the block list creates an ambiguity you do not want during an incident.
4. Watch for collisions. Blocking an IP that is shared hosting or a cloud edge can take out an unrelated business service.
5. Prefer alert-only first. Run the block candidate in alert mode for a short period, confirm the hits are the ones you intended, then move to block.
6. Record every block. Keep the indicator, the scope, the owner, the date, and the review date in the change record.
7. Bulk blocking is dangerous because it converts a single wrong indicator into a fleet-wide failure. One bad feed row becomes an outage or a blind spot across every host at once.
8. Allowlisting is also a risk. An allow entry for a hash or path can suppress detection for a binary that an attacker later modifies into that exact name. Allow by hash, never by generic path or name, where the portal permits it.
9. Expire infrastructure blocks. IP and domain blocks without a review date outlive the campaign and the infrastructure.

## 8. Mapping Indicators to Queries

File 15 handles lookup and prevalence. File 06 handles network behavior that corroborates a network indicator.

| Purpose | Query | Use |
|---|---|---|
| Hash prevalence across the fleet | 15.1 | Rank hashes by device count and first/last seen |
| Rare or single-host hashes | 15.2 | Candidate list for a scoped hunt |
| File-name prevalence | 15.3, 15.4 | Weak indicator, pair with hashes |
| IP prevalence | 15.5 | Exclude private ranges and see public ranking |
| Rare public IPs with process context | 15.6 | Candidate C2 leads |
| Domain and URL prevalence | 15.7, 15.8 | Separate common endpoints from single-use URLs |
| Rare URLs with process context | 15.9 | Hunt leads, watch out for per-session paths |
| First-seen hash, IP, host | 15.10, 15.11 | New in the last 7 days against a 90-day baseline |
| Hash list hit in process creation | 15.12 | CustomDetection-Ready lookup for process hashes |
| IP, domain, URL hit in network events | 15.13 | CustomDetection-Ready lookup with subdomain matching |
| Multi-table IOC sweep | 15.14 | Rough timeline across five tables |
| Image load hash prevalence | 15.15 | Sideloaded or user-profile module candidates |
| Correlated high-confidence hit | 15.16 | IOC hash plus rarity plus outbound connection |
| Prevalence by device and account | 15.17 | Which accounts and hosts run rare binaries |
| C2 behavior around a network indicator | 6.1, 6.2, 6.3 | Rare IP, new domain, low-prevalence destination per process |
| Sustained or periodic connection | 6.4, 6.5, 6.6 | Long span, time-bin activity, interval stability |
| Infrastructure type of the destination | 6.10, 6.11, 6.13 | Dynamic DNS, paste and tunnel hosts, high-entropy host names |
| Connection outcome pattern | 6.15 | Failed then successful outbound connection |
| Egress context | 6.16, 6.19, 6.20 | Fan-out, PowerShell download activity, internet-facing hosts |

Working pattern:

1. Put the reviewed set in 15.12 or 15.13 for an immediate hit list.
2. Run 15.1 to 15.11 for prevalence and first-seen on whatever hit.
3. Pivot any real hit into 15.14 for a rough timeline, then 16.x for the chain and 17.x for the incident window.
4. Use 6.1 to 6.3 and 6.15 on the destinations from the hit to see whether the network behavior matches C2 rather than browsing.
5. Only then choose block, hunt, or ignore.

## 9. Ground Rules

- An indicator is a lead, not a verdict.
- Prevalence first, signer second, process context third.
- Shared infrastructure never gets blocked from rarity alone.
- Placeholders get replaced before real hunting.
- Boundary matching for domains, exact hashes for files, host and path treated separately for URLs.
- Every block has an owner, a scope, and a review date.
