# XDR IR Query Library (`kql/`)

This directory is the query library for the general Microsoft Defender XDR incident response runbook.

The full index and usage guidance are maintained in the repository README and generated catalog. Every query follows `docs/QUERY_AUTHORING_STANDARD.md`.

## Directory layout

| File | Domain |
|---|---|
| `00_quick_simple_hunts.kql` | Tier 1 to Tier 4 quick-start sweeps |
| `01_identity_and_access_ir.kql` | Entra ID, identity provider, and authentication |
| `02_endpoint_execution_and_process_ir.kql` | Process execution, LOLBins, and script activity |
| `03_persistence_and_autoruns_ir.kql` | Autostarts, services, tasks, WMI, and registry persistence |
| `04_credential_access_ir.kql` | LSASS, secrets, Kerberos, and browser credentials |
| `05_lateral_movement_and_remote_access_ir.kql` | RDP, SMB, WinRM, WMI, SSH, and remote service abuse |
| `06_command_and_control_network_ir.kql` | Outbound C2, beaconing, tunneling, and proxy abuse |
| `07_payload_and_file_activity_ir.kql` | Downloads, drops, archives, USB, and file artifacts |
| `08_defense_evasion_and_tampering_ir.kql` | Security control tampering, drivers, and stealth |
| `09_exfiltration_and_data_access_ir.kql` | Staging, bulk transfer, cloud storage, and data access |
| `10_email_and_collaboration_ir.kql` | Phishing, BEC, mailbox rules, Teams, and clicks |
| `11_cloud_and_saas_ir.kql` | Cloud apps, OAuth, admin actions, and SaaS abuse |
| `12_ransomware_and_destructive_ir.kql` | Encryption, recovery destruction, and destructive commands |
| `13_vulnerability_and_exploitation_ir.kql` | Exposure, exploitation, web shells, and vulnerable hosts |
| `14_software_inventory_and_change_ir.kql` | Software inventory, installs, uninstalls, and software change |
| `15_ioc_hunting_and_prevalence_ir.kql` | Hash, IP, domain, file, and command prevalence |
| `16_advanced_correlation_and_anomaly_ir.kql` | Multi-stage chains, baselines, and anomaly hunts |
| `17_triage_timeline_and_incident_scope_ir.kql` | Device, user, alert, and incident timelines |
| `18_cloud_workload_exposure_and_behavior_ir.kql` | Cloud workloads, exposure graph, behavior chains, certificates, hardware, AI agents |

## Validation

Run from the repository root:

```bash
python scripts/validate_kql.py --quiet
python scripts/catalog.py
```

A query is not complete until `validate_kql.py` reports zero errors and the auditor has accepted it.
