# IR Scenario Master List and Coverage Pass

Research date: 2026-12-21. Scope: Microsoft Defender XDR Advanced Hunting tables in `schema/xdr_tables.json`.

This is the master scenario list used for the full coverage pass. It is organized by incident-response phase and by cross-cutting XDR domains. Each row names the scenario, the telemetry that can prove or disprove it, and the current query coverage. Representative Query IDs are shown; use `docs/QUERY_INDEX.md` for every query. Every query cited here carries `// Tags:` and `// Search terms:` metadata; use `docs/QUERY_TAGS.md` for the searchable tag vocabulary and per-query search terms.

## Status Legend

- **Covered**: at least one specific query directly hunts the scenario.
- **Partial**: a broader query or adjacent telemetry can surface it, but no dedicated query exists yet.
- **Gap**: no current query covers the scenario; new query required.
- **Telemetry gap**: Defender XDR schema in this repository has no adequate table or field for direct detection. Document the gap and use adjacent telemetry.

## 1. Preparation, exposure, and hygiene

| ID | Scenario | Primary telemetry | Current coverage | Status |
|---|---|---|---|---|
| 1.1 | Internet-facing asset inventory | DeviceInfo, ExposureGraphNodes, DeviceTvm* | 13.1, 13.3, 18.14, 18.24 | Covered |
| 1.2 | Critical or high CVE exposure on a host | DeviceTvmSoftwareVulnerabilities, KB, alerts | 13.2, 13.4, 13.15, 0.19 | Covered |
| 1.3 | Public-exploit or exploitation-alert activity | AlertInfo, AlertEvidence | 13.5, 13.6, 13.14 | Covered |
| 1.4 | End-of-life or end-of-support software | DeviceTvmSoftwareInventory, DeviceTvmSoftwareVulnerabilitiesKB | 14.4, 13.16 | Covered |
| 1.5 | Baseline or secure-configuration failure | DeviceBaselineComplianceAssessment, DeviceTvmSecureConfigurationAssessment | 22.1-22.8, 18.15, 18.16 | Covered |
| 1.6 | Certificate expiry, untrusted signer, or weak signature metadata | DeviceFileCertificateInfo, DeviceTvmCertificateInfo | 19.6-19.10, 18.18 | Covered |
| 1.7 | Network adapter, tunnel adapter, DNS, or gateway anomaly | DeviceNetworkInfo, DeviceInfo | 19.1-19.5 | Covered |
| 1.8 | TVM information-gathering or AdditionalFields coverage gap | DeviceTvmInfoGathering, DeviceTvmInfoGatheringKB | 24.1-24.4 | Covered |
| 1.9 | Rare, unexpected, or shadow software inventory | DeviceTvmSoftwareInventory, DeviceTvmSoftwareEvidenceBeta | 14.1-14.3, 14.11, 14.17 | Covered |
| 1.10 | Browser-extension permission exposure | DeviceTvmBrowserExtensions, KB | 14.14, 14.15, 3.18 | Covered |
| 1.11 | AI agent identity exposure, broad sharing, MCP, or external endpoints | CloudAppEvents, alerts, exposure data | 18.20, 18.22, 18.23 | Covered |
| 1.12 | Data-security, DLP, or risky AI use exposure | DataSecurityEvents, CloudAppEvents | 18.19, 18.20 | Covered |
| 1.13 | Disabled, deleted, guest, high-criticality, or unlinked identity hygiene | IdentityAccountInfo, IdentityInfo | 20.4, 20.12, 1.18 | Covered |
| 1.14 | Risky OAuth app or admin-consent exposure | CloudAppEvents, AAD sign-ins | 11.1, 11.2, 1.13 | Covered |

## 2. Initial access

| ID | Scenario | Primary telemetry | Current coverage | Status |
|---|---|---|---|---|
| 2.1 | Phishing email with high-risk attachment | EmailAttachmentInfo, EmailEvents | 10.1, 10.2, 7.3 | Covered |
| 2.2 | Phishing URL, credential-harvesting link, or malicious click | EmailUrlInfo, UrlClickEvents | 10.3, 10.4, 10.5, 10.14 | Covered |
| 2.3 | QR-code or quishing lure in email | EmailEvents, EmailUrlInfo | 10.1-10.5, 10.14, 25.13 | Covered |
| 2.4 | HTML smuggling or container-file delivery | DeviceFileEvents, EmailAttachmentInfo | 7.3, 25.4 | Covered |
| 2.5 | Archive, ISO, disk-image, or shortcut delivery | EmailAttachmentInfo, DeviceFileEvents | 10.1, 7.3 | Covered |
| 2.6 | Office document exploit or macro execution | DeviceProcessEvents, AlertEvidence | 0.1, 2.1, 13.9 | Covered |
| 2.7 | Browser or drive-by download exploitation | DeviceFileEvents, DeviceNetworkEvents, alerts | 7.4, 7.11, 10.14, 13.9 | Covered |
| 2.8 | Public-facing web exploitation or web shell upload | DeviceFileEvents, DeviceProcessEvents, alerts | 0.10, 7.2, 13.5-13.11, 13.13 | Covered |
| 2.9 | Internet-facing vulnerability exploitation with patch context | Alerts, TVM, DeviceInfo | 13.1-13.6, 13.14, 13.15 | Covered |
| 2.10 | Remote service initial access over RDP, VPN, or SSH | DeviceLogonEvents, IdentityLogonEvents, DeviceNetworkInfo | 5.1, 5.3, 5.10, 5.11, 19.3, 23.11 | Covered |
| 2.11 | Password spray, brute force, or credential stuffing | AADSignInEventsBeta, EntraIdSignInEvents, IdentityLogonEvents | 1.1-1.3, 4.11, 4.16, 20.1, 20.3 | Covered |
| 2.12 | MFA fatigue or denied MFA prompts | AADSignInEventsBeta, EntraIdSignInEvents | 1.7 | Covered |
| 2.13 | Token theft, session replay, or session ID reuse | AADSignInEventsBeta, EntraIdSignInEvents | 1.9, 20.6 | Covered |
| 2.14 | Device-code or browserless phishing sign-in | AADSignInEventsBeta, EntraIdSignInEvents | 20.7, 25.8 | Covered |
| 2.15 | OAuth consent phishing or malicious app registration | CloudAppEvents, AAD sign-ins | 1.13, 11.1, 11.2 | Covered |
| 2.16 | Guest, external, or unmanaged-device sign-in | AADSignInEventsBeta, EntraIdSignInEvents, IdentityAccountInfo | 1.11, 20.2, 20.12 | Covered |
| 2.17 | Impossible travel, rare country, or anomalous sign-in location | AADSignInEventsBeta, EntraIdSignInEvents, CloudAppEvents | 1.4, 1.5, 11.7, 11.9 | Covered |
| 2.18 | Legacy authentication or single-factor sign-in | AADSignInEventsBeta, EntraIdSignInEvents | 1.6 | Covered |
| 2.19 | USB or removable-media introduction | DeviceEvents, DeviceFileEvents | 25.1 | Covered |
| 2.20 | PnP or peripheral device introduction | DeviceEvents | 25.1 | Covered |
| 2.21 | Supply-chain or software-update compromise | DeviceTvmSoftwareInventory, DeviceFileEvents, alerts | 14.3, 14.11, 7.1, 7.4; partial | Partial |
| 2.22 | Malicious browser extension install | DeviceFileEvents, DeviceTvmBrowserExtensions | 3.18, 14.14, 14.15 | Covered |
| 2.23 | Compromised cloud workload or public workload | CloudProcessEvents, CloudAuditEvents, alerts | 18.1, 18.2, 18.14, 18.18 | Covered |
| 2.24 | Third-party or supplier email compromise | EmailEvents, EmailUrlInfo, EmailAttachmentInfo | 10.6, 10.7, 10.15 | Covered |
| 2.25 | Teams malicious message, link, or call | MessageEvents, MessageUrlInfo, CallActivityEvents | 10.12, 10.13, 10.17, 21.1-21.4 | Covered |
| 2.26 | QR-code or consumer-app call join lure | CallActivityEvents, MessageEvents | 21.1-21.4 cover external/consumer calls; no QR-specific filter | Partial |
| 2.27 | Compromised SaaS account from anonymous proxy | CloudAppEvents | 9.6, 11.6, 18.9 | Covered |
| 2.28 | Credential theft from public key vault or secret store | CloudAppEvents, AzureKeyVault | 11.13, 18.5, 18.6 | Covered |

## 3. Execution

| ID | Scenario | Primary telemetry | Current coverage | Status |
|---|---|---|---|---|
| 3.1 | Office spawning shell, script, or LOLBin | DeviceProcessEvents | 0.1, 2.1 | Covered |
| 3.2 | Browser or email client spawning shell | DeviceProcessEvents | 2.2, 2.3 | Covered |
| 3.3 | Encoded, hidden, or obfuscated PowerShell | DeviceProcessEvents, DeviceEvents | 0.3, 2.5 | Covered |
| 3.4 | PowerShell download cradle or execution policy abuse | DeviceProcessEvents, DeviceEvents | 0.13, 2.4, 6.19, 7.6 | Covered |
| 3.5 | LOLBin proxy execution with suspicious arguments | DeviceProcessEvents | 0.14, 2.6, 2.7, 2.10 | Covered |
| 3.6 | WMI process creation or WMI provider abuse | DeviceProcessEvents | 2.8, 2.12 | Covered |
| 3.7 | Script host or scripting runtime execution | DeviceProcessEvents | 2.11 | Covered |
| 3.8 | COM execution or COM object abuse | DeviceProcessEvents | 2.13 | Covered |
| 3.9 | .NET compiler or build-tool abuse | DeviceProcessEvents | 2.16, 13.8 | Covered |
| 3.10 | Unsigned or untrusted parent spawning shell | DeviceProcessEvents, DeviceFileCertificateInfo | 2.15, 19.6, 19.7 | Covered |
| 3.11 | Service-account child process | DeviceProcessEvents | 2.18 | Covered |
| 3.12 | Reconnaissance command execution | DeviceProcessEvents | 2.20 | Covered |
| 3.13 | AMSI or suspicious PowerShell content event | DeviceEvents, DeviceProcessEvents | 2.21 | Covered |
| 3.14 | Execution from temp, user-writable, or public path | DeviceProcessEvents | 0.11, 2.14, 2.25 | Covered |
| 3.15 | Execution from removable media | DeviceProcessEvents, DeviceEvents | 25.1 mount timeline plus 17.1; no reliable removable-drive path indicator | Partial |
| 3.16 | Linux or macOS shell, interpreter, or reverse shell | DeviceProcessEvents | 23.1-23.4 | Covered |
| 3.17 | Container or cloud workload shell execution | CloudProcessEvents | 18.1, 18.2 | Covered |
| 3.18 | Cryptomining or miner binary execution | DeviceProcessEvents | 25.2 | Covered |
| 3.19 | Ransomware encryption or file-locking process | DeviceProcessEvents | 12.5, 12.11 | Covered |
| 3.20 | Web-shell script execution | DeviceProcessEvents, DeviceFileEvents | 13.7, 13.8, 13.11, 7.2 | Covered |
| 3.21 | Suspicious kernel driver load | DeviceImageLoadEvents, DeviceEvents | 8.20, 15.15 | Covered |
| 3.22 | Process injection or remote-memory API activity | No direct XDR API table | No direct event; use AlertEvidence and lineage queries 2.22, 16.12 | Telemetry gap |
| 3.23 | DLL sideloading or search-order hijacking | DeviceImageLoadEvents, DeviceFileEvents | 7.7, 15.15; no dedicated sideload query | Partial |
| 3.24 | Fileless or in-memory execution | DeviceEvents, AMSI, alerts | 2.21, 8.15, 8.16; partial | Partial |

## 4. Persistence

| ID | Scenario | Primary telemetry | Current coverage | Status |
|---|---|---|---|---|
| 4.1 | Run or RunOnce registry persistence | DeviceRegistryEvents | 0.5, 0.16, 3.1 | Covered |
| 4.2 | Service persistence or service reconfiguration | DeviceRegistryEvents, DeviceProcessEvents | 0.4, 3.3, 3.4 | Covered |
| 4.3 | Scheduled task persistence | DeviceRegistryEvents, DeviceProcessEvents, DeviceFileEvents | 0.8, 3.5, 3.6, 3.20 | Covered |
| 4.4 | Startup folder persistence | DeviceFileEvents | 3.2, 7.8 | Covered |
| 4.5 | WMI event subscription persistence | DeviceProcessEvents, DeviceFileEvents | 3.7, 3.8 | Covered |
| 4.6 | Winlogon, IFEO, or AppInit persistence | DeviceRegistryEvents | 3.9-3.11 | Covered |
| 4.7 | COM CLSID hijack | DeviceRegistryEvents | 3.12 | Covered |
| 4.8 | LSA package or print-processor persistence | DeviceRegistryEvents | 3.13, 3.14 | Covered |
| 4.9 | BITS job persistence | DeviceProcessEvents | 3.15 | Covered |
| 4.10 | SSH authorized_keys, cron, systemd, or launchd persistence | DeviceFileEvents, DeviceProcessEvents | 3.16, 23.5, 23.7, 23.8 | Covered |
| 4.11 | PowerShell profile persistence | DeviceFileEvents | 3.17 | Covered |
| 4.12 | Browser extension manifest persistence | DeviceFileEvents, TVM browser extensions | 3.18, 14.14 | Covered |
| 4.13 | Local account or local Administrator creation | DeviceEvents, DeviceProcessEvents | 0.9, 1.16 | Covered |
| 4.14 | Web-shell persistence | DeviceFileEvents | 0.10, 7.2, 13.11 | Covered |
| 4.15 | Boot configuration or boot execution persistence | DeviceRegistryEvents, DeviceProcessEvents | 8.21, 8.22 | Covered |
| 4.16 | OAuth app, consent, or service-principal persistence | CloudAppEvents | 11.1, 11.2, 1.13 | Covered |
| 4.17 | Cloud admin role or backdoor role assignment | CloudAppEvents | 11.3, 11.17, 20.12 | Covered |
| 4.18 | Mailbox rule, forwarding, or hidden rule persistence | CloudAppEvents, EmailEvents | 10.9 | Covered |
| 4.19 | PIM or eligible privileged-role persistence | CloudAppEvents, IdentityAccountInfo | 20.12, 25.7 | Covered |
| 4.20 | Service-principal secret or certificate persistence | CloudAppEvents | 11.2, 11.11, 25.12 | Covered |
| 4.21 | Rootkit, bootkit, or kernel implant | DeviceEvents, DeviceImageLoadEvents | 8.20, 8.21, 8.22; partial | Partial |
| 4.22 | Device enrollment, Entra join, or management-state change | CloudAppEvents, AAD/Entra sign-ins | 25.17 | Covered |

## 5. Privilege escalation

| ID | Scenario | Primary telemetry | Current coverage | Status |
|---|---|---|---|---|
| 5.1 | UAC bypass or consent-prompt abuse | DeviceProcessEvents, DeviceRegistryEvents | 13.12, 8.18 | Covered |
| 5.2 | Vulnerable driver or BYOVD privilege escalation | DeviceImageLoadEvents, DeviceEvents | 8.20, 19.7 | Covered |
| 5.3 | Local Administrator or privileged group creation | DeviceEvents, IdentityDirectoryEvents | 0.9, 1.16 | Covered |
| 5.4 | Web or local privilege-escalation exploit | Alerts, DeviceProcessEvents | 13.5-13.7, 13.12 | Covered |
| 5.5 | Kerberoasting, ticket manipulation, or golden/silver ticket tooling | IdentityLogonEvents, DeviceProcessEvents | 4.6, 4.10 | Covered |
| 5.6 | AS-REP roasting or Kerberos pre-authentication abuse | DeviceProcessEvents, IdentityLogonEvents | 4.6, 25.6 | Covered |
| 5.7 | DCSync or directory replication abuse | DeviceProcessEvents, IdentityDirectoryEvents | 4.5, 25.5 | Covered |
| 5.8 | SAM, SYSTEM, SECURITY hive, or NTDS credential theft | DeviceFileEvents, DeviceProcessEvents | 4.4, 4.5, 0.15 | Covered |
| 5.9 | Service-account credential theft | DeviceLogonEvents, DeviceProcessEvents | 4.12, 4.13, 4.14 | Covered |
| 5.10 | Cloud IAM role or privilege escalation | CloudAppEvents | 11.3, 11.17, 20.8, 20.12 | Covered |
| 5.11 | Managed identity or service-principal privilege abuse | AAD/Entra sign-ins, CloudAppEvents | 20.8, 20.9 | Covered |
| 5.12 | PIM or privileged-role activation abuse | CloudAppEvents | 25.7 | Covered |
| 5.13 | Linux or macOS setuid, sudo, pkexec, or capability abuse | DeviceProcessEvents | 23.3, 25.14 | Covered |
| 5.14 | Password reset or account-takeover escalation | IdentityLogonEvents, IdentityDirectoryEvents | 4.15, 1.16 | Covered |

## 6. Defense evasion

| ID | Scenario | Primary telemetry | Current coverage | Status |
|---|---|---|---|---|
| 6.1 | Defender preference, exclusion, or real-time protection tampering | DeviceRegistryEvents, DeviceProcessEvents | 0.6, 8.1-8.4, 8.15 | Covered |
| 6.2 | ASR rule modification | DeviceRegistryEvents, DeviceProcessEvents | 8.5, 8.6 | Covered |
| 6.3 | Tamper protection change | DeviceRegistryEvents | 8.7 | Covered |
| 6.4 | Firewall disable | DeviceRegistryEvents, DeviceProcessEvents | 8.8, 8.9 | Covered |
| 6.5 | Security, backup, or EDR service stop | DeviceProcessEvents, DeviceRegistryEvents | 8.10, 8.11, 8.23 | Covered |
| 6.6 | Event-log clearing or channel disable | DeviceProcessEvents, DeviceRegistryEvents | 8.12, 8.13, 12.7 | Covered |
| 6.7 | Audit policy change | DeviceProcessEvents | 8.14 | Covered |
| 6.8 | Script-block logging or logging-suppression change | DeviceRegistryEvents, DeviceProcessEvents | 8.16, 8.17 | Covered |
| 6.9 | UAC, LSA protection, or Credential Guard disable | DeviceRegistryEvents, DeviceProcessEvents | 8.18, 8.19 | Covered |
| 6.10 | Boot configuration tampering | DeviceProcessEvents, DeviceRegistryEvents | 8.21, 8.22 | Covered |
| 6.11 | Vulnerable or suspicious driver load | DeviceImageLoadEvents, DeviceEvents | 8.20 | Covered |
| 6.12 | Masquerading, renamed executable, or double extension | DeviceFileEvents | 7.5, 7.12, 7.13 | Covered |
| 6.13 | Unsigned, untrusted, or expired binary | DeviceFileCertificateInfo | 19.6-19.9 | Covered |
| 6.14 | Cloud policy, audit, or logging tampering | CloudAppEvents, CloudAuditEvents | 11.12, 18.10 | Covered |
| 6.15 | File time-stomping or metadata manipulation | DeviceFileEvents | No direct timestamp-change field | Telemetry gap |
| 6.16 | Rootkit, bootkit, or anti-forensic deletion | DeviceEvents, DeviceFileEvents | 8.20-8.22, 12.8; partial | Partial |
| 6.17 | Conditional Access or authentication-policy modification | CloudAppEvents | 25.16 | Covered |

## 7. Credential access

| ID | Scenario | Primary telemetry | Current coverage | Status |
|---|---|---|---|---|
| 7.1 | LSASS access or credential-dump telemetry | DeviceEvents, DeviceProcessEvents | 4.1, 4.2 | Covered |
| 7.2 | Credential-dump file creation | DeviceFileEvents | 4.3, 4.13, 4.14 | Covered |
| 7.3 | SAM, SYSTEM, or SECURITY hive export | DeviceProcessEvents, DeviceFileEvents | 4.4, 0.15 | Covered |
| 7.4 | NTDS.dit theft or domain credential access | DeviceProcessEvents, DeviceFileEvents | 4.5 | Covered |
| 7.5 | Mimikatz, Kerberoasting, or Kerberos attack tooling | DeviceProcessEvents | 4.6 | Covered |
| 7.6 | Browser credential-store access | DeviceFileEvents | 4.7 | Covered |
| 7.7 | DPAPI or Windows Vault access | DeviceFileEvents | 4.8 | Covered |
| 7.8 | cmdkey or vaultcmd credential enumeration | DeviceProcessEvents | 4.9 | Covered |
| 7.9 | Password spray or repeated logon failures | IdentityLogonEvents, AAD/Entra sign-ins | 1.1, 1.2, 4.11, 4.12, 4.16, 20.1 | Covered |
| 7.10 | Kerberos authentication failure anomaly | IdentityLogonEvents | 4.10 | Covered |
| 7.11 | Password change or reset activity | IdentityDirectoryEvents, CloudAppEvents | 4.15 | Covered |
| 7.12 | Cloud key vault secret, key, or certificate access | AzureKeyVault, CloudAppEvents | 11.13, 18.5, 18.6 | Covered |
| 7.13 | Session cookie or token theft | AAD/Entra sign-ins, CloudAppEvents | 1.9, 20.6; no cookie-level telemetry | Partial |
| 7.14 | MFA method registration, reset, or modification | AAD/Entra sign-ins, CloudAppEvents | 1.8, 11.4 | Covered |
| 7.15 | DCSync credential replication | DeviceProcessEvents, IdentityDirectoryEvents | 25.5 | Covered |
| 7.16 | AS-REP roasting tooling | DeviceProcessEvents | 25.6 | Covered |
| 7.17 | AI-agent secret or token discovery | CloudAppEvents, AI agent telemetry | 18.20, 18.23; partial | Partial |

## 8. Discovery

| ID | Scenario | Primary telemetry | Current coverage | Status |
|---|---|---|---|---|
| 8.1 | LDAP, SAMR, DNS, or AD reconnaissance query | IdentityQueryEvents | 1.17, 20.11 | Covered |
| 8.2 | SMB share or domain-trust discovery | DeviceProcessEvents | 5.12 | Covered |
| 8.3 | Internal port sweep or network service scan | DeviceNetworkEvents | 5.13, 13.13 | Covered |
| 8.4 | Host, account, or group reconnaissance commands | DeviceProcessEvents | 2.20 | Covered |
| 8.5 | Identity reconnaissance-like action burst | IdentityEvents, IdentityDirectoryEvents | 20.10, 20.11 | Covered |
| 8.6 | Cloud resource, Graph API, or role reconnaissance | CloudAppEvents | 11.11, 11.15, 20.11 | Covered |
| 8.7 | Cloud storage or key-vault enumeration | CloudAppEvents, AzureKeyVault | 11.13, 11.14, 18.5, 18.6 | Covered |
| 8.8 | Remote-access tool or RMM discovery | DeviceProcessEvents | 5.11 | Covered |
| 8.9 | Software, hardware, or firmware inventory discovery | DeviceTvmSoftwareInventory, DeviceTvmHardwareFirmware | 14.1, 14.2, 18.17, 24.1 | Covered |
| 8.10 | Network adapter, DNS, or gateway configuration discovery | DeviceNetworkInfo | 19.1-19.5 | Covered |
| 8.11 | Email sender or tenant domain reconnaissance | EmailEvents, EmailUrlInfo | 10.6, 10.7, 10.15 | Covered |

## 9. Lateral movement

| ID | Scenario | Primary telemetry | Current coverage | Status |
|---|---|---|---|---|
| 9.1 | RDP remote logon | DeviceLogonEvents | 5.1, 5.3, 0.17 | Covered |
| 9.2 | SMB or network logon | DeviceLogonEvents | 5.2 | Covered |
| 9.3 | WinRM or remote WMI execution | DeviceProcessEvents, DeviceLogonEvents | 5.4, 5.8 | Covered |
| 9.4 | PsExec service creation or remote service | DeviceProcessEvents, DeviceFileEvents | 5.5, 5.6 | Covered |
| 9.5 | Remote scheduled task creation | DeviceProcessEvents | 5.7 | Covered |
| 9.6 | DCOM, MMC, or remote COM execution | DeviceProcessEvents | 5.9 | Covered |
| 9.7 | SSH remote access or client execution | DeviceProcessEvents, DeviceLogonEvents | 5.10, 23.11 | Covered |
| 9.8 | Remote-access tool or VNC abuse | DeviceProcessEvents, DeviceNetworkEvents | 5.11 | Covered |
| 9.9 | SMB share or trust discovery for movement | DeviceProcessEvents | 5.12 | Covered |
| 9.10 | Internal port sweep or service probing | DeviceNetworkEvents | 5.13 | Covered |
| 9.11 | Failed-then-successful remote logon | DeviceLogonEvents, IdentityLogonEvents | 5.3, 5.14, 5.17 | Covered |
| 9.12 | First-seen account and device remote-logon pair | DeviceLogonEvents | 5.15 | Covered |
| 9.13 | Multi-hop lateral movement chain | DeviceLogonEvents, DeviceProcessEvents | 5.16, 16.11, 0.24 | Covered |
| 9.14 | Cloud identity, token, or session lateral movement | AAD/Entra sign-ins, CloudAppEvents | 20.6, 20.9, 11.3, 11.12 | Covered |
| 9.15 | Pass-the-hash or NTLM relay behavior | DeviceLogonEvents, IdentityLogonEvents | 1.15, 5.2, 5.17; partial | Partial |

## 10. Collection and staging

| ID | Scenario | Primary telemetry | Current coverage | Status |
|---|---|---|---|---|
| 10.1 | Archive creation for collection | DeviceProcessEvents, DeviceFileEvents | 0.18, 9.1 | Covered |
| 10.2 | Sensitive-path file copy or modification | DeviceFileEvents | 9.2, 9.12 | Covered |
| 10.3 | Bulk file modification or staging | DeviceFileEvents | 9.3, 12.3 | Covered |
| 10.4 | Large file creation or compression | DeviceFileEvents | 9.9 | Covered |
| 10.5 | Cloud storage bulk download or access | CloudAppEvents | 9.4, 9.7, 11.5, 11.10 | Covered |
| 10.6 | Exchange or MailItemsAccessed collection | CloudAppEvents | 9.7, 10.9, 10.10 | Covered |
| 10.7 | Key-vault secret collection | AzureKeyVault, CloudAppEvents | 11.13, 18.5 | Covered |
| 10.8 | Removable-media collection or staging | DeviceEvents, DeviceFileEvents | 25.1 mount timeline; no reliable removable-write indicator | Partial |
| 10.9 | Clipboard or screenshot capture | No direct XDR clipboard/screenshot table | Use AlertEvidence and device process telemetry | Telemetry gap |
| 10.10 | Browser history, bookmark, or password collection | DeviceFileEvents | 4.7 covers credential stores; no history/bookmark query | Partial |

## 11. Command and control

| ID | Scenario | Primary telemetry | Current coverage | Status |
|---|---|---|---|---|
| 11.1 | Rare remote IP, domain, or URL | DeviceNetworkEvents | 6.1-6.3, 6.10, 6.13, 15.5-15.9 | Covered |
| 11.2 | Beaconing or regular-interval connection | DeviceNetworkEvents | 0.29, 6.4-6.6, 16.7 | Covered |
| 11.3 | Uncommon remote port | DeviceNetworkEvents | 0.7, 6.7, 23.10 | Covered |
| 11.4 | Egress from interpreter, Office, or script host | DeviceNetworkEvents, DeviceProcessEvents | 6.8, 6.14, 0.12, 0.21 | Covered |
| 11.5 | Proxy or TOR exit connection | DeviceNetworkEvents | 6.9 | Covered |
| 11.6 | Dynamic DNS, paste site, or tunnel service | DeviceNetworkEvents | 6.10, 6.11 | Covered |
| 11.7 | Download or callback command line | DeviceProcessEvents, DeviceNetworkEvents | 6.12, 6.19 | Covered |
| 11.8 | Failed then successful outbound contact | DeviceNetworkEvents | 6.15 | Covered |
| 11.9 | High-volume outbound fan-out or scan | DeviceNetworkEvents | 6.16, 5.13 | Covered |
| 11.10 | Cloud DNS query anomaly or DGA | CloudDnsEvents | 18.3, 18.4 | Covered |
| 11.11 | Cloud audit activity from anonymous proxy | CloudAppEvents | 18.9, 11.6 | Covered |
| 11.12 | C2 through remote-access or tunneling tools | DeviceProcessEvents, DeviceNetworkEvents | 5.11, 6.8, 6.11, 18.1 | Covered |
| 11.13 | Named-pipe C2 channel | DeviceEvents, DeviceNetworkEvents | No named-pipe query | Telemetry gap |
| 11.14 | Cryptomining pool or stratum connection | DeviceNetworkEvents | 25.3 | Covered |
| 11.15 | Outbound burst after RDP or remote logon | DeviceNetworkEvents, DeviceLogonEvents | 6.18 | Covered |
| 11.16 | Internet-facing host making uncommon egress | DeviceNetworkEvents, DeviceInfo | 6.20 | Covered |
| 11.17 | Email or Teams as C2 or phishing channel | EmailEvents, MessageEvents, UrlClickEvents | 10.12-10.17, 21.1-21.8 | Covered |

## 12. Exfiltration

| ID | Scenario | Primary telemetry | Current coverage | Status |
|---|---|---|---|---|
| 12.1 | Archive then outbound transfer | DeviceFileEvents, DeviceNetworkEvents | 9.10, 12.11, 16.3 | Covered |
| 12.2 | Personal cloud storage upload | DeviceNetworkEvents | 9.13 | Covered |
| 12.3 | Cloud storage bulk upload or read | CloudAppEvents | 9.4, 9.5, 9.7, 11.5, 11.10, 11.14 | Covered |
| 12.4 | Anonymous or unauthenticated storage read | CloudAppEvents | 9.5, 18.14 | Covered |
| 12.5 | SharePoint, OneDrive, or Exchange mass access | CloudAppEvents | 9.7, 11.10 | Covered |
| 12.6 | Graph API bulk access or large response | CloudAppEvents | 9.11, 11.11 | Covered |
| 12.7 | Exfiltration utility command line | DeviceProcessEvents | 9.8 | Covered |
| 12.8 | Sensitive-path copy then archive | DeviceFileEvents, DeviceProcessEvents | 9.2, 9.12, 9.13 | Covered |
| 12.9 | Email exfiltration or BEC outbound burst | EmailEvents, CloudAppEvents | 10.9, 10.10, 10.11 | Covered |
| 12.10 | Removable-media exfiltration | DeviceEvents, DeviceFileEvents | 25.1 mount timeline plus 9.x; no reliable removable-write indicator | Partial |
| 12.11 | DNS or HTTP exfiltration | DeviceNetworkEvents, CloudDnsEvents | 6.13, 18.3, 18.4; partial | Partial |
| 12.12 | Key-vault or secret exfiltration | AzureKeyVault, CloudAppEvents | 11.13, 18.5 | Covered |
| 12.13 | Collaboration or message-based exfiltration | MessageEvents, MessageContents, CloudAppEvents | 21.5-21.8, 11.5 | Covered |

## 13. Impact and destructive actions

| ID | Scenario | Primary telemetry | Current coverage | Status |
|---|---|---|---|---|
| 13.1 | Shadow-copy deletion | DeviceProcessEvents | 12.1, 0.25 | Covered |
| 13.2 | Backup or recovery disable | DeviceProcessEvents, DeviceRegistryEvents | 12.2, 12.6, 12.12 | Covered |
| 13.3 | Mass file rename or modification | DeviceFileEvents | 12.3, 0.25 | Covered |
| 13.4 | Ransom note or encrypted extension | DeviceFileEvents | 12.4 | Covered |
| 13.5 | Encryption or ransomware tool execution | DeviceProcessEvents | 12.5, 12.11 | Covered |
| 13.6 | Backup, AV, database, or recovery service stop | DeviceProcessEvents | 8.10, 12.6 | Covered |
| 13.7 | Event-log clearing as impact | DeviceProcessEvents | 8.12, 12.7 | Covered |
| 13.8 | Disk wipe or secure deletion | DeviceProcessEvents | 12.8 | Covered |
| 13.9 | Destructive identity or directory change | IdentityDirectoryEvents, CloudAppEvents | 12.9 | Covered |
| 13.10 | Registry security or recovery tampering | DeviceRegistryEvents | 12.10 | Covered |
| 13.11 | Pre-ransomware credential, archive, and egress chain | Multiple | 12.11, 16.3, 0.22 | Covered |
| 13.12 | BEC, payment fraud, or gift-card lure | EmailEvents, MessageEvents | 10.9-10.11, 21.5-21.8 | Covered |
| 13.13 | Web defacement or web-shell impact | DeviceFileEvents, DeviceProcessEvents | 7.2, 13.11 | Covered |
| 13.14 | Cryptomining resource impact | DeviceProcessEvents, DeviceNetworkEvents | 25.2, 25.3 | Covered |
| 13.15 | DDoS or network flood | No packet-volume or flow-byte telemetry in schema | Use network device telemetry outside XDR | Telemetry gap |
| 13.16 | Leak-site, extortion, or negotiation activity | External threat intelligence | No XDR table | Telemetry gap |
| 13.17 | Cloud or mailbox mass deletion or sabotage | CloudAppEvents | 11.10, 25.15 | Covered |

## 14. Identity, cloud, SaaS, and collaboration

| ID | Scenario | Primary telemetry | Current coverage | Status |
|---|---|---|---|---|
| 14.1 | Risky OAuth app or admin consent | CloudAppEvents | 11.1, 11.2, 1.13 | Covered |
| 14.2 | New or modified OAuth application | CloudAppEvents | 11.2 | Covered |
| 14.3 | Cloud admin role assignment or removal | CloudAppEvents | 11.3, 11.17 | Covered |
| 14.4 | MFA or authentication-method change | CloudAppEvents, AAD/Entra sign-ins | 1.8, 11.4 | Covered |
| 14.5 | Impossible travel or rare-country access | AAD/Entra sign-ins, CloudAppEvents | 1.4, 1.5, 11.7, 11.9 | Covered |
| 14.6 | Session ID reuse or token replay | AAD/Entra sign-ins | 1.9, 20.6 | Covered |
| 14.7 | Service-principal sign-in anomaly | AAD/Entra SPN sign-ins | 1.12, 20.8 | Covered |
| 14.8 | Managed identity or confidential-client outlier | AAD/Entra sign-ins | 20.9 | Covered |
| 14.9 | Cloud policy or audit tampering | CloudAppEvents, CloudAuditEvents | 11.12, 18.10 | Covered |
| 14.10 | Cloud key-vault secret access anomaly | AzureKeyVault | 11.13, 18.5, 18.6 | Covered |
| 14.11 | Graph API bulk access or audit anomaly | CloudAppEvents | 9.11, 11.11 | Covered |
| 14.12 | Cloud workload process, DNS, or policy anomaly | CloudProcessEvents, CloudDnsEvents, CloudAuditEvents | 18.1-18.11 | Covered |
| 14.13 | Data-security behavior or DLP match | DataSecurityEvents | 18.19, 18.20 | Covered |
| 14.14 | Malicious or exposed AI agent identity | CloudAppEvents, AI agent telemetry | 18.20, 18.22, 18.23 | Covered |
| 14.15 | Teams call or message threat | CallActivityEvents, MessageEvents, MessageUrlInfo | 10.12-10.17, 21.1-21.8 | Covered |
| 14.16 | Mailbox rule, forwarding, or delegation abuse | CloudAppEvents, EmailEvents | 10.9, 25.11 | Covered |
| 14.17 | External or anonymous file share creation | CloudAppEvents | 9.5, 11.10, 25.10 | Covered |
| 14.18 | Source-control or DevOps SaaS abuse | CloudAppEvents | 25.9 | Covered |
| 14.19 | Service-principal secret or certificate addition | CloudAppEvents | 11.2, 11.11, 25.12 | Covered |
| 14.20 | PIM or eligible privileged-role activation | CloudAppEvents, IdentityAccountInfo | 20.12, 25.7 | Covered |
| 14.21 | Device-code or browserless authentication flow | AAD/Entra sign-ins | 20.7, 25.8 | Covered |

## 15. Triage, evidence, and response support

| ID | Scenario | Primary telemetry | Current coverage | Status |
|---|---|---|---|---|
| 15.1 | Device activity timeline in an incident window | Multiple device tables | 17.1, 17.12 | Covered |
| 15.2 | User identity timeline across Entra and Defender for Identity | Identity and sign-in tables | 17.2 | Covered |
| 15.3 | Process-tree expansion | DeviceProcessEvents | 17.3, 2.22 | Covered |
| 15.4 | Network activity timeline | DeviceNetworkEvents | 17.4 | Covered |
| 15.5 | File activity timeline | DeviceFileEvents | 17.5 | Covered |
| 15.6 | Logon timeline | DeviceLogonEvents, IdentityLogonEvents | 17.6 | Covered |
| 15.7 | Alert evidence timeline and pivot | AlertInfo, AlertEvidence | 16.12, 17.7 | Covered |
| 15.8 | Email delivery, post-delivery, and click timeline | EmailEvents, EmailPostDeliveryEvents, UrlClickEvents | 17.8 | Covered |
| 15.9 | Cloud app activity timeline | CloudAppEvents | 17.9 | Covered |
| 15.10 | Cross-table incident timeline | Multiple | 17.11, 16.14 | Covered |
| 15.11 | Hash, IP, URL, and account scope pivot | Multiple | 15.12-15.17, 17.10 | Covered |
| 15.12 | Defender response-action history or failed containment | DisruptionAndResponseEvents | 21.9, 21.10 | Covered |
| 15.13 | Evidence of alert-to-process-to-network pivot | Alerts, DeviceProcessEvents, DeviceNetworkEvents | 16.12, 6.12, 16.13 | Covered |

## Summary

- Library after this pass: 26 KQL files and 421 queries: 225 CustomDetection-Ready and 196 Hunting-Only.
- `kql/25_ir_scenario_gap_fill_ir.kql` adds 17 queries for QR-code lures, HTML smuggling, USB/PnP device activity, miner execution and pool traffic, AS-REP roasting, DCSync, PIM role activation, Linux privilege escalation, mailbox delegation, external sharing, source-control SaaS, service-principal credential additions, device-code authentication review, cloud or mailbox mass deletion, Conditional Access policy changes, and device enrollment or registration changes.
- Removable-media execution, collection, and exfiltration remain partial: XDR provides mount and device telemetry, but no reliable path-to-removable-drive indicator for every file or process event.
- Documented telemetry gaps remain where Defender XDR has no adequate table or field: process-injection API telemetry, clipboard/screenshot collection, file time-stomping, named-pipe C2, DDoS/flow volume, and leak-site or negotiation activity.
