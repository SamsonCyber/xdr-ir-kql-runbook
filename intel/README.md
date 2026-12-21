# Threat Intelligence And Lookup Inputs (`intel/`)

This directory holds reusable lookup patterns for the query library. It is not a campaign-specific indicator feed.

## Files

- `ioc_template.csv` - schema for adding tenant-approved hashes, IPs, domains, URLs, or account identifiers.
- `README.md` - how to convert lookup rows into KQL `let` sets and Defender XDR indicator imports.

## Rules

1. A lookup file is not evidence. Verify provenance, confidence, first-seen date, and expiry before using it in a hunt.
2. Keep high-confidence blocking indicators separate from low-confidence hunting indicators. Do not bulk-block scanners, shared proxies, cloud providers, or public resolvers.
3. Store secrets, internal IPs, usernames, and raw incident data outside this repository.
4. Use `let` sets for small hunts. For large lists, import indicators through the Defender portal or use a tenant-approved watchlist, not an in-query hard-coded list.
5. Every lookup query must state the source and observation window in the query header.
