# ATT&CK mapping (source of unc5537_layer.json)

| Tactic | Technique | Evidence in the incident |
|---|---|---|
| Resource Development | T1588.002 Obtain Capabilities: Tool | Use of DBeaver Ultimate; custom FROSTBITE utility |
| Resource Development | T1583.003 Acquire Infrastructure: Virtual Private Server | VPS hosts used for exfiltration (Mandiant) |
| Credential Access (upstream) | T1555.003 Credentials from Web Browsers | Infostealers harvesting saved passwords on victims' PCs |
| Credential Access | T1110.004 Brute Force: Credential Stuffing | Trying harvested username/password pairs against Snowflake accounts |
| Initial Access / Persistence | T1078.004 Valid Accounts: Cloud Accounts | Password-only sign-ins with stolen credentials |
| Command and Control | T1090 Proxy | Mullvad / PIA VPN exits hide the operators' origin |
| Discovery | T1033 System Owner/User Discovery | FROSTBITE: `CURRENT_USER()`, `CURRENT_ROLE()`, `CURRENT_IP_ADDRESS()` |
| Discovery | T1087.004 Account Discovery: Cloud Account | Listing users (`SHOW USERS`) |
| Discovery | T1069.003 Permission Groups Discovery: Cloud Groups | `SHOW GRANTS`, role enumeration |
| Discovery | T1619 Cloud Storage Object Discovery (best fit) | `SHOW DATABASES / SCHEMAS / TABLES` |
| Collection | T1213.006 Data from Information Repositories: Databases | `SELECT * … LIMIT 10`, then full-table reads |
| Collection | T1074.002 Data Staged: Remote Data Staging | `CREATE TEMPORARY STAGE` + `COPY INTO @stage` |
| Collection | T1560 Archive Collected Data | `COMPRESSION = GZIP` on unload |
| Exfiltration | T1567 Exfiltration Over Web Service (best fit) | `GET @stage` downloads over Snowflake's HTTPS API |
| Impact | T1657 Financial Theft | Extortion demands and sale of data on forums |
