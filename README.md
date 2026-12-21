# XDR IR KQL Runbook

General Microsoft Defender XDR incident response runbook and Advanced Hunting KQL library. The repository contains **348 standalone queries across 19 domain files**, from 3-line triage sweeps to multi-stage correlated hunts, plus operator playbooks, tuning guidance, a schema snapshot, and deterministic validation tooling.

- **188 CustomDetection-Ready** single-table queries.
- **160 Hunting-Only** queries for joins, unions, baselines, prevalence, timelines, and deep correlations.
- **Pure Defender XDR schema** grounded in `schema/xdr_tables.json` from Microsoft Learn.
- **No Sentinel-only tables** and no executable containment logic.
- **Static checks built in**: header and syntax validation, repo QA, generated index, MITRE coverage.

## Quick Start

1. Open **Microsoft Defender portal > Hunting > Advanced hunting**.
2. Paste a single query block from `kql/` and set the time window. Most queries use `ago(7d)` or `ago(30d)`.
3. Start with `kql/00_quick_simple_hunts.kql` for rapid triage, then follow `docs/INCIDENT_SCENARIO_MATRIX.md` for the scenario.
4. For any real incident, read `docs/IR_RUNBOOK.md` first and preserve evidence before containment.
5. Before enabling continuous detection, read `docs/TUNING_AND_FALSE_POSITIVES.md` and the conversion notes in `docs/QUERY_AUTHORING_STANDARD.md`.

## Repository Layout

| Path | Purpose |
|---|---|
| `kql/` | The query library, one file per IR domain |
| `docs/IR_RUNBOOK.md` | End-to-end incident response workflow and scenario playbooks |
| `docs/INCIDENT_SCENARIO_MATRIX.md` | Scenario-to-query selection matrix with pivot keys |
| `docs/QUERY_EXAMPLES.md` | 10 worked investigations using real query IDs |
| `docs/CLOUD_WORKLOAD_AND_EXPOSURE_GUIDE.md` | File 18 cloud workload, exposure, behavior, data security, and AI agent guide |
| `docs/QUERY_INDEX.md` | Generated per-query catalog with tier, classification, MITRE, and description |
| `docs/MITRE_COVERAGE.md` | Generated ATT&CK technique coverage map |
| `docs/QUERY_AUTHORING_STANDARD.md` | Header format, tier, classification, KQL hygiene, and conversion rules |
| `docs/XDR_TELEMETRY_AND_SCHEMA.md` | Table families, retention, and telemetry gaps |
| `docs/TUNING_AND_FALSE_POSITIVES.md` | Baseline, threshold, exclusion, and noise-control guidance |
| `docs/IOC_AND_PREVALENCE_TRADECRAFT.md` | Indicator confidence, prevalence analysis, and blocking decisions |
| `docs/KQL_OPERATOR_CHEATSHEET.md` | KQL syntax from basic filters to joins, intervals, and advanced shaping |
| `docs/SOURCES.md` | Verified Microsoft Learn, blog, community, and public KQL sources |
| `research/RESEARCH_BRIEF.md` | Research notes, verified patterns, gaps, and query ideas |
| `schema/xdr_tables.json` | Verified Defender XDR table and column catalog |
| `intel/` | Lookup template and indicator hygiene guidance |
| `scripts/validate_kql.py` | Static KQL validator for headers, operators, tables, and classification |
| `scripts/catalog.py` | Counts by file, tier, classification, and table |
| `scripts/generate_docs.py` | Deterministic generator for `QUERY_INDEX.md` and `MITRE_COVERAGE.md` |
| `scripts/check_repo.py` | Repo-level QA: required files, validator, ASCII, links, coverage |

## Query Library

| File | Queries | CD-Ready | Hunting | Focus |
|---|---:|---:|---:|---|
| `kql/00_quick_simple_hunts.kql` | 30 | 18 | 12 | Graduated quick-start sweeps from Tier 1 to Tier 4 |
| `kql/01_identity_and_access_ir.kql` | 18 | 12 | 6 | Sign-ins, password spray, MFA, token and risk anomalies |
| `kql/02_endpoint_execution_and_process_ir.kql` | 26 | 20 | 6 | Process lineage, LOLBins, scripts, Office and browser spawns |
| `kql/03_persistence_and_autoruns_ir.kql` | 20 | 17 | 3 | Run keys, services, tasks, WMI, COM, startup, SSH and profiles |
| `kql/04_credential_access_ir.kql` | 16 | 9 | 7 | LSASS, hives, NTDS, Kerberos, browser stores, DPAPI and vaults |
| `kql/05_lateral_movement_and_remote_access_ir.kql` | 17 | 11 | 6 | RDP, SMB, WinRM, WMI, PsExec-style, SSH, VNC and remote service abuse |
| `kql/06_command_and_control_network_ir.kql` | 20 | 8 | 12 | Rare egress, beaconing intervals, ports, tunnels, dynamic DNS and process egress |
| `kql/07_payload_and_file_activity_ir.kql` | 15 | 11 | 4 | Temp/AppData drops, web shells, archives, images, downloads and renames |
| `kql/08_defense_evasion_and_tampering_ir.kql` | 26 | 23 | 3 | Defender, ASR, firewall, logging, drivers, boot, LSA and audit tampering |
| `kql/09_exfiltration_and_data_access_ir.kql` | 13 | 8 | 5 | Archive staging, cloud storage, bulk access, upload tooling and exfil chains |
| `kql/10_email_and_collaboration_ir.kql` | 17 | 11 | 6 | Phishing, attachments, URLs, clicks, BEC, forwarding, Teams and email-to-endpoint |
| `kql/11_cloud_and_saas_ir.kql` | 17 | 6 | 11 | OAuth, admin roles, MFA changes, bulk downloads, Graph and cloud policy |
| `kql/12_ransomware_and_destructive_ir.kql` | 12 | 10 | 2 | Shadow copy and backup deletion, mass rename, recovery disable, wiping |
| `kql/13_vulnerability_and_exploitation_ir.kql` | 16 | 7 | 9 | TVM exposure, internet-facing hosts, web process anomalies, exploitation |
| `kql/14_software_inventory_and_change_ir.kql` | 18 | 5 | 13 | Inventory, rare software, EOL, CVEs, install/uninstall commands, extension stock |
| `kql/15_ioc_hunting_and_prevalence_ir.kql` | 17 | 2 | 15 | Hash, IP, domain, URL and filename prevalence plus IOC list hunts |
| `kql/16_advanced_correlation_and_anomaly_ir.kql` | 14 | 0 | 14 | Multi-stage chains across process, network, file, email and cloud |
| `kql/17_triage_timeline_and_incident_scope_ir.kql` | 12 | 0 | 12 | Device, identity, process tree, network, file, alert, email and cloud timelines |
| `kql/18_cloud_workload_exposure_and_behavior_ir.kql` | 24 | 10 | 14 | Cloud workloads, DNS, key vault, policy, behaviors, exposure, certificates, AI agents |
| **Total** | **348** | **188** | **160** | |

See `docs/QUERY_INDEX.md` for every query title, tier, classification, MITRE mapping, and short description. See `docs/MITRE_COVERAGE.md` for ATT&CK technique coverage.

## Query Classification

- **CustomDetection-Ready**: one source table, no `join`, `union`, `externaldata`, or `evaluate`, time-filtered on `Timestamp`, with stable entity columns. Still requires tenant testing and tuning before enabling.
- **Hunting-Only**: joins, unions, baselines, prevalence, timelines, or fleet summaries that need analyst interpretation.

Tier definitions and conversion notes live in `docs/QUERY_AUTHORING_STANDARD.md`.

## Validation

Run from the repository root:

```bash
python scripts/validate_kql.py
python scripts/catalog.py
python scripts/generate_docs.py
python scripts/check_repo.py
```

Current validation state: **348 queries, 0 errors, 1 warning** (expected `materialize()` advisory in Query 16.12), all 348 query IDs present in `docs/QUERY_INDEX.md` and `docs/MITRE_COVERAGE.md`, and ASCII punctuation checks clean.

## Important Use Notes

- The queries are read-only. Do not add containment, blocking, or response commands inside a query block.
- `DeviceNetworkEvents` has no byte counts or connection duration; `06` uses connection spans, active-hour counts, and interval statistics.
- TVM inventory and vulnerability tables are snapshots without a `Timestamp` column. Queries anchor them on `DeviceInfo` or join them only after a timestamped subquery.
- `DeviceEvents` `ActionType` values vary by tenant and license. Probe your tenant before enabling actions that depend on them.
- Replace placeholder indicators in `kql/15_ioc_hunting_and_prevalence_ir.kql` (`example.invalid`, `203.0.113.0/24`, all-zero hashes) with confirmed values before real hunting.
- Never bulk-block indicators from a feed. Read `docs/IOC_AND_PREVALENCE_TRADECRAFT.md`.

## Sources

Verified sources are listed in `docs/SOURCES.md` and summarized in `research/RESEARCH_BRIEF.md`. The schema catalog was built from Microsoft Learn's Defender XDR advanced hunting schema reference on 2026-12-21.
