# XDR IR KQL Runbook

General Microsoft Defender XDR incident response playbook and Advanced Hunting KQL library. The repository contains **421 standalone queries across 26 sectioned domain files**, from short triage sweeps to multi-stage correlated hunts, plus operator playbooks, tuning guidance, a schema snapshot, and deterministic validation tooling.

- **225 CustomDetection-Ready** single-table queries.
- **196 Hunting-Only** queries for joins, unions, baselines, prevalence, timelines, and deep correlations.
- **111 named sections** across file banners, section maps, and the generated query index.
- **No `let` declarations**: every query is table-first, uses inline `ago()` or `datetime()` filters, and inlines lists, thresholds, and subqueries.
- **Searchable tags**: every query carries `// Tags:` and `// Search terms:` metadata, indexed in `docs/QUERY_TAGS.md`.
- **Pure Defender XDR schema** grounded in `schema/xdr_tables.json` from Microsoft Learn; all 66 schema tables are referenced by the library.
- **No Sentinel-only tables** and no executable containment logic.
- **Static checks built in**: header, section, comment, tag, search-term, no-let, and syntax validation; generated-doc freshness; repository QA; and MITRE coverage.

## Contents

- [Quick Start](#quick-start)
- [Repository Map](#repository-map)
- [Query Library at a Glance](#query-library-at-a-glance)
- [How the Library Is Sectioned and Commented](#how-the-library-is-sectioned-and-commented)
- [Recommended Investigation Path](#recommended-investigation-path)
- [Query Classification and Custom Detection](#query-classification-and-custom-detection)
- [Quality Gates and Validation](#quality-gates-and-validation)
- [Operational Notes](#operational-notes)
- [Research, Sources, and Audit Trail](#research-sources-and-audit-trail)

## Quick Start

1. Open **Microsoft Defender portal > Hunting > Advanced hunting**.
2. Pick a file from `kql/`. Start with `00_quick_simple_hunts.kql` for rapid triage, or jump to the domain file for the incident.
3. Use `kql/README.md` or `docs/QUERY_INDEX.md` to find the query section you need. Each section lists the queries it covers.
4. Paste a single query block, set the time window, and run it. Most queries use `ago(7d)` or `ago(30d)`.
5. Follow `docs/INCIDENT_SCENARIO_MATRIX.md` for scenario-to-query navigation, and read `docs/IR_RUNBOOK.md` before containment decisions.
6. Before enabling a continuous detection, read `docs/TUNING_AND_FALSE_POSITIVES.md` and the conversion notes in `docs/QUERY_AUTHORING_STANDARD.md`.

## Repository Map

| Path | Purpose |
|---|---|
| `kql/` | The query library, one file per IR domain, grouped into named sections |
| `kql/README.md` | Generated file and section catalog, file anatomy, and maintenance guide |
| `docs/IR_RUNBOOK.md` | End-to-end incident response workflow and scenario playbooks |
| `docs/INCIDENT_SCENARIO_MATRIX.md` | Scenario-to-query selection matrix with pivot keys |
| `docs/IR_SCENARIO_MASTER_LIST.md` | Master IR scenario list, telemetry map, coverage status, and documented gaps |
| `docs/QUERY_EXAMPLES.md` | Worked investigations using real query IDs |
| `docs/CLOUD_WORKLOAD_AND_EXPOSURE_GUIDE.md` | File 18 cloud workload, exposure, behavior, data security, and AI agent guide |
| `docs/QUERY_INDEX.md` | Generated per-query catalog grouped by file and section |
| `docs/QUERY_TAGS.md` | Generated tag vocabulary and per-query tags and search terms |
| `docs/QUERY_PROGRESSION.md` | Generated tier-first path from broad sweeps to deep, specific hunts |
| `docs/MITRE_COVERAGE.md` | Generated ATT&CK technique coverage map |
| `docs/QUERY_AUTHORING_STANDARD.md` | Banner, section, query header, inline comment, tier, classification, and KQL hygiene rules |
| `docs/XDR_TELEMETRY_AND_SCHEMA.md` | Table families, retention, and telemetry gaps |
| `docs/TUNING_AND_FALSE_POSITIVES.md` | Baseline, threshold, exclusion, and noise-control guidance |
| `docs/IOC_AND_PREVALENCE_TRADECRAFT.md` | Indicator confidence, prevalence analysis, and blocking decisions |
| `docs/KQL_OPERATOR_CHEATSHEET.md` | KQL syntax from basic filters to joins, intervals, and advanced shaping |
| `docs/SOURCES.md` | Verified Microsoft Learn, blog, community, and public KQL sources |
| `research/RESEARCH_BRIEF.md` | Research notes, verified patterns, gaps, and query ideas |
| `research/AUDIT_ROUND1.md` | Frozen pre-fix audit snapshot |
| `research/AUDIT_ROUND2.md` | Post-fix audit status and final query verdicts |
| `research/STRUCTURE_AUDIT.md` | Independent section, comment, and executable-code audit |
| `research/RELEASE_QA_FINAL.md` | Release QA record and evidence |
| `schema/xdr_tables.json` | Verified Defender XDR table and column catalog |
| `intel/` | Lookup template and indicator hygiene guidance |
| `scripts/validate_kql.py` | Static validator for banners, sections, comments, no-let rule, headers, operators, tables, and classification |
| `scripts/catalog.py` | Counts by file, tier, classification, and table |
| `scripts/generate_docs.py` | Deterministic generator for `QUERY_INDEX.md`, `QUERY_PROGRESSION.md`, `MITRE_COVERAGE.md`, and `kql/README.md` |
| `scripts/check_repo.py` | Repo-level QA: required files, validator, generated-doc freshness, ASCII, links, and coverage |

## Query Library at a Glance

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
| `kql/19_network_infrastructure_and_certificate_ir.kql` | 10 | 7 | 3 | Network adapters, DNS and gateway posture, file certificates, signer trust, expiry |
| `kql/20_identity_events_and_entra_ir.kql` | 12 | 8 | 4 | Entra ID sign-ins, service principals, IdentityEvents, account posture |
| `kql/21_collaboration_and_response_events_ir.kql` | 10 | 5 | 5 | Teams calls, message content, Defender response telemetry |
| `kql/22_baseline_compliance_and_posture_ir.kql` | 8 | 0 | 8 | Baseline compliance, benchmark profiles, configuration context |
| `kql/23_cross_platform_linux_macos_ir.kql` | 12 | 11 | 1 | Linux and macOS execution, staging, persistence, network, logons |
| `kql/24_tvm_info_gathering_ir.kql` | 4 | 0 | 4 | TVM information-gathering coverage, field prevalence, telemetry gaps |
| `kql/25_ir_scenario_gap_fill_ir.kql` | 17 | 6 | 11 | USB and PnP activity, cryptomining, HTML smuggling, DCSync, AS-REP, PIM, source control, sharing, mailbox delegation, QR lures, Unix privilege escalation, mass deletion, Conditional Access, device enrollment |
| **Total** | **421** | **225** | **196** | |

`kql/README.md` contains the full file catalog, per-file tier counts, and all named section titles. `docs/QUERY_INDEX.md` maps every query ID to its section, classification, MITRE mapping, and description. `docs/QUERY_TAGS.md` provides the tag vocabulary and every query's tags and search terms. `docs/QUERY_PROGRESSION.md` lists all queries by tier, from broad Tier 1 sweeps to deep Tier 4 hunts.

## How the Library Is Sectioned and Commented

Every KQL file follows the same reading order and the rules in `docs/QUERY_AUTHORING_STANDARD.md`.

1. **File banner**: file name, domain, purpose, coverage, actual table list, design rules, classification summary, tier summary, and numbered section list.
2. **Section headings**: each section has `SECTION n`, `Covers`, `Focus`, and a visual boundary. Sections group contiguous queries by analyst intent.
3. **Query header**: query ID, tier, title, classification, what it catches, MITRE ATT&CK mapping, and a required tuning note.
4. **Executable KQL block**: standalone and copy-paste ready. No `let` declarations are allowed; every filter, list, and helper stage is inline. Tier 3 and Tier 4 queries and other complex blocks carry inline comments explaining stages, joins, thresholds, prevalence logic, and de-duplication.
5. **Generated navigation**: `kql/README.md`, `docs/QUERY_INDEX.md`, `docs/QUERY_PROGRESSION.md`, and `docs/MITRE_COVERAGE.md` are rendered from the same parsed metadata so counts, sections, and tiers stay in sync.

The validator enforces the file banner, section numbering, section `Covers` and `Focus` lines, a tuning line on every query, required query metadata, classification rules, table membership, balanced delimiters, and inline comments for complex blocks.

## Recommended Investigation Path

1. **Rapid scope and triage**: run `00_quick_simple_hunts.kql` sections 1 and 2, then use `17_triage_timeline_and_incident_scope_ir.kql` to build device, identity, network, and alert timelines.
2. **Initial access and identity**: use `10` for email and collaboration, `01` for Entra and identity, and `11` for cloud and SaaS activity.
3. **Endpoint execution and persistence**: use `02` for process execution, `03` for autoruns, `04` for credential access, `05` for lateral movement, `06` for C2 and egress, and `07` for file drops and payload activity.
4. **Evasion, impact, and exposure**: use `08` for control tampering, `09` for exfiltration, `12` for ransomware and recovery sabotage, `13` for vulnerability exploitation, and `14` for software inventory and install/uninstall evidence.
5. **Prevalence, correlation, and cloud scope**: use `15` for IOC and prevalence, `16` for multi-stage chains, and `18` for cloud workloads, exposure graph, secure configuration, data security, and AI agents.
6. **Extended telemetry and cross-platform coverage**: use `19` for network adapters, DNS and gateway posture, and file certificate trust; `20` for Entra ID event variants and identity account posture; `21` for Teams calls, message content, and Defender response telemetry; `22` for baseline compliance and benchmark profiles; `23` for Linux and macOS execution, staging, persistence, and network activity; `24` for TVM information-gathering fields and telemetry gaps; and `25` for the scenario gaps closed by the master coverage pass.
7. **Depth controls**: `docs/IR_SCENARIO_MASTER_LIST.md` is the master coverage list with status per scenario; `docs/INCIDENT_SCENARIO_MATRIX.md` lists scenario-to-query paths and pivot keys; `docs/QUERY_EXAMPLES.md` shows worked investigations; `docs/IR_RUNBOOK.md` covers operational decisions.

## Query Classification and Custom Detection

- **CustomDetection-Ready**: one source table, no `join`, `union`, `externaldata`, or `evaluate`, a time filter on `Timestamp`, and stable entity columns. It still needs tenant testing and tuning before enabling response actions.
- **Hunting-Only**: joins, unions, baselines, prevalence, timelines, or fleet summaries that need analyst interpretation.

To convert a query into a Custom Detection, remove comments and remove `| order by Timestamp desc` for near-real-time single-row evaluation. Queries already use inline `ago()` or `datetime()` filters; no `let` declarations are present. Full conversion notes are in `docs/QUERY_AUTHORING_STANDARD.md`.

## Quality Gates and Validation

Run from the repository root:

```bash
python scripts/validate_kql.py
python scripts/catalog.py
python scripts/generate_docs.py
python scripts/check_repo.py
```

Current state:

- Validator: **421 queries, 225 CustomDetection-Ready, 196 Hunting-Only, 0 errors, 0 warnings**; every query is no-let.
- Generated docs: `docs/QUERY_INDEX.md`, `docs/QUERY_TAGS.md`, `docs/MITRE_COVERAGE.md`, `docs/QUERY_PROGRESSION.md`, and `kql/README.md` are fresh.
- Repository QA: `scripts/check_repo.py` passes with 0 failures.
- Audit: `research/NO_LET_AND_COVERAGE_AUDIT.md` records the no-let rewrite and coverage audit. `research/IR_SCENARIO_PASS_AUDIT.md` records the independent full scenario pass audit. `docs/IR_SCENARIO_MASTER_LIST.md` records the full scenario coverage pass and its documented telemetry gaps.

## Operational Notes

- The queries are read-only. Do not add containment, blocking, or response commands inside a query block.
- `DeviceNetworkEvents` has no byte counts or connection duration; `06` uses connection spans, active-hour counts, and interval statistics.
- TVM inventory and vulnerability tables are snapshots without a `Timestamp` column. Queries anchor them on `DeviceInfo` or join them only after a timestamped subquery.
- `DeviceEvents` `ActionType` values vary by tenant and license. Probe your tenant before enabling actions that depend on them.
- Replace placeholder indicators in `kql/15_ioc_hunting_and_prevalence_ir.kql` (`example.invalid`, `203.0.113.0/24`, all-zero hashes) with confirmed values before real hunting.
- Never bulk-block indicators from a feed. Read `docs/IOC_AND_PREVALENCE_TRADECRAFT.md`.

## Research, Sources, and Audit Trail

Verified sources are listed in `docs/SOURCES.md` and summarized in `research/RESEARCH_BRIEF.md`. The schema catalog was built from Microsoft Learn's Defender XDR advanced hunting schema reference on 2026-12-21. Query audit artifacts, release QA, and research notes live under `research/` so operators can trace how the library was reviewed without storing live incident data in the repository.
