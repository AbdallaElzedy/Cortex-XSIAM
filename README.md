```
╔═══════════════════════════════════════════════════════════════════════════════╗
║                                                                               ║
║   ██████╗ ██████╗ ██████╗ ████████╗███████╗██╗  ██╗                           ║
║  ██╔════╝██╔═══██╗██╔══██╗╚══██╔══╝██╔════╝╚██╗██╔╝                           ║
║  ██║     ██║   ██║██████╔╝   ██║   █████╗   ╚███╔╝                            ║
║  ██║     ██║   ██║██╔══██╗   ██║   ██╔══╝   ██╔██╗                            ║
║  ╚██████╗╚██████╔╝██║  ██║   ██║   ███████╗██╔╝ ██╗                           ║
║   ╚═════╝ ╚═════╝ ╚═╝  ╚═╝   ╚═╝   ╚══════╝╚═╝  ╚═╝                           ║
║                                                                               ║
║           ██╗  ██╗███████╗██╗ █████╗ ███╗   ███╗                              ║
║           ╚██╗██╔╝██╔════╝██║██╔══██╗████╗ ████║                              ║
║            ╚███╔╝ ███████╗██║███████║██╔████╔██║                              ║
║            ██╔██╗ ╚════██║██║██╔══██║██║╚██╔╝██║                              ║
║           ██╔╝ ██╗███████║██║██║  ██║██║ ╚═╝ ██║                              ║
║           ╚═╝  ╚═╝╚══════╝╚═╝╚═╝  ╚═╝╚═╝     ╚═╝                              ║
║                                                                               ║
║             ██████╗ ██╗   ██╗███████╗██████╗ ██╗███████╗███████╗              ║
║            ██╔═══██╗██║   ██║██╔════╝██╔══██╗██║██╔════╝██╔════╝              ║
║            ██║   ██║██║   ██║█████╗  ██████╔╝██║█████╗  ███████╗              ║
║            ██║   ██║██║   ██║██╔══╝  ██╔══██╗██║██╔══╝  ╚════██║              ║
║            ╚██████╔╝╚██████╔╝███████╗██║  ██║██║███████╗███████║              ║
║             ╚═════╝  ╚═════╝ ╚══════╝╚═╝  ╚═╝╚═╝╚══════╝╚══════╝              ║
║                                                                               ║
║  ═════════════════════════════════════════════════════════════════════════════║
║                                                                               ║
║                       Cortex XSIAM XQL Security Queries                       ║
║                                                                               ║
║                             Author: Abdalla Elzedy                            ║
║                               Security  Engineer                              ║
║                                                                               ║
║  ═════════════════════════════════════════════════════════════════════════════║
║                                                                               ║
║                    Threat Hunting  |  Incident Response  |                    ║
║                                                                               ║
╚═══════════════════════════════════════════════════════════════════════════════╝
```

A working library of **Cortex XQL** queries for threat hunting and incident response on Palo Alto Cortex XSIAM. Each file is a self-contained investigation: the query, what it surfaces, and how to pivot from the results.

Everything here comes out of day-to-day detection engineering and investigation work, so the queries are written to be read and adapted rather than pasted blind. Start with the [XQL functions reference](xql_functions_ref.md) and the [XDR data model](xdr_datamodel_docs.md) if you are new to the query language.

## Behavioral detection packs

| Query | What it does |
|---|---|
| [Account takeover chain](Account_Takeover_Chain_Detection.md) | Correlates the full ATO sequence rather than isolated events |
| [ClickFix / FileFix pack](ClickFix_FileFix_Detection_Pack.md) | Behavioral coverage for the paste-and-run social engineering family |
| [Process causality chain](Process_Causality_Chain_for%20Suspicious_Network_Destination.md) | Walks parent-child lineage behind a suspicious network destination |
| [Malicious inbox rules](exchange_finance_inbox_rules.md) | Finance and sensitive-keyword rule creation, a common BEC persistence step |

## Identity and cloud

| Query | What it does |
|---|---|
| [O365 risky users](O365-msft_risky_users.md) | Risk-scored identity signals across Microsoft 365 and Entra ID |
| [Entra ID user activity](msft_o365_azure_ad_raw-user.md) | Raw user event analysis over azure_ad datasets |
| [Conditional access changes](cloud_audit_logs_msft_conditional_access_policies.md) | Policy modification monitoring in cloud audit logs |

## Windows event analytics

| Query | What it does |
|---|---|
| [4624 logon](microsoft_windows_raw-4624.md) | Successful logon analysis with type and source breakdown |
| [4648 explicit credentials](microsoft_windows_raw-4648.md) | Logons using explicit credentials, a lateral movement signal |
| [4662 directory service access](microsoft_windows_raw-4662.md) | Object access against Active Directory |
| [4776 NTLM validation](microsoft_windows_raw-4776.md) | Credential validation attempts and failure patterns |
| [5140 network share](microsoft_windows_raw-5140.md) | Share access for lateral movement and staging |

## Network and firewall

| Query | What it does |
|---|---|
| [NGFW threat hunting](ngfw-threat-hunting.md) | Hunting workflows across next-generation firewall traffic |
| [URL analysis](panw_ngfw_url.md) | Palo Alto URL filtering analysis queries |
| [Suspicious TLD contact](panw_ngfw_url-xyz-domain.md) | Investigation of traffic to low-reputation domains |
| [Cryptomining traffic](panw_ngfw_Crypto_Trafic.md) | Identifying mining pool and crypto-related destinations |
| [Internal port scanning](panw_ngfw_internal_port_scan.md) | East-west scan detection from firewall telemetry |
| [Source IP to URL pivot](ngfw_source_ip_url.md) | Pivot from a source address to its full request history |
| [NAT behavior analysis](trace-nat-ip.md) | Understanding address translation before attribution |
| [NAT identification (Forcepoint)](forcepoint_nat_ip_identification.md) | Resolving the true client behind translated addresses |
| [Traffic behind NAT (Forcepoint)](forcepoint_investigate_traffic_behind_nat.md) | Investigating sessions once NAT is resolved |

## Endpoint telemetry

| Query | What it does |
|---|---|
| [PowerShell execution](xdr-powershell.md) | Command line and script block analysis in XDR data |
| [USB disk activity](usb-disk-activities.md) | Removable media use, a data movement indicator |
| [USB and Bluetooth devices](xdr_data_usb_bluetooth.md) | Peripheral connection inventory and anomalies |
| [Bluetooth discovery timeline](xdr_data_bluetooth_disc_timeline.md) | Time-ordered device discovery events |
| [Linux file changes](xdr_data_linux_file_changes.md) | File modification monitoring on Linux endpoints |

## Reference

| Query | What it does |
|---|---|
| [XQL functions reference](xql_functions_ref.md) | Complete function reference for Cortex Query Language |
| [XDR data model](xdr_datamodel_docs.md) | Field-level documentation of the XDR data model |

## Using these

Queries assume the standard XSIAM datasets (`microsoft_windows_raw`, `xdr_data`, `panw_ngfw_*`, `cloud_audit_logs`, `msft_o365_azure_ad_raw`). Timeframes are set inline with `config timeframe`, so adjust the window before running anything against a large tenant. Field names follow the XDR data model documented above.

Contributions and corrections are welcome by issue or pull request.
