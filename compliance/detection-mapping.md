# Detection mapping: rule → MITRE ATT&CK → ISO 27001:2022 → evidence

Every custom detection in this repo, what it catches, the attacker technique, the ISO 27001:2022 control it supports, and the record it leaves for an auditor. All rules also support **A.8.15** (logging) and **A.8.16** (monitoring), so those two are not repeated in each row.

Control names are short descriptions in my own words, not the official ISO titles.

## Wazuh host rules (`detections/wazuh/local_rules.xml`)

| Rule | Detects | MITRE ATT&CK | ISO 27001:2022 | Evidence | Response playbook |
|---|---|---|---|---|---|
| 100001 | 5 failed SSH logins from one IP in 5 minutes | T1110.001 Password guessing | A.8.5 Strong login methods | Wazuh alert → TheHive case | [ssh-brute-force](incident-response/ssh-brute-force.md) |
| 100002 | `bash` run through `sudo` | T1059.004 Unix shell | A.8.2 Limiting admin rights | Wazuh alert → TheHive case | [privilege-escalation](incident-response/privilege-escalation.md) |
| 100003 | Cron job changed | T1053.003 Cron | A.8.9 Secure configurations | Wazuh alert (file integrity) | [malware](incident-response/malware.md) |
| 100004 | Executable file created in `/tmp` | T1059.004 Unix shell | A.8.7 Protection against malware | Wazuh alert (file integrity) | [malware](incident-response/malware.md) |
| 100005 | New systemd service file | T1543.002 Systemd service | A.8.19 Software on production systems | Wazuh alert (file integrity) | [malware](incident-response/malware.md), [supply-chain-attack](incident-response/supply-chain-attack.md) |
| 100006 | `/etc/shadow` or `/etc/passwd` read | T1003.008 /etc/passwd and /etc/shadow | A.5.17 Protecting login secrets | Wazuh alert → TheHive case | [privilege-escalation](incident-response/privilege-escalation.md), [insider-threat](incident-response/insider-threat.md) |
| 100007 | SetUID/SetGID binary run | T1548.001 Setuid and setgid | A.8.2 Limiting admin rights | Wazuh alert → TheHive case | [privilege-escalation](incident-response/privilege-escalation.md) |
| 100008 | Outbound connection to a common C2 port | T1071.001 Web protocols | A.8.20 Securing networks | Wazuh alert → TheHive case | [data-exfiltration](incident-response/data-exfiltration.md) |
| 100009 | Log file deletion | T1070.002 Clear Linux logs | A.8.15 Protecting logs | Wazuh alert → TheHive case | [ransomware](incident-response/ransomware.md) |
| 100010 | Possible Docker container escape | T1611 Escape to host | A.8.9 Secure configurations | Wazuh alert → TheHive case | [privilege-escalation](incident-response/privilege-escalation.md) |

## Suricata network rules (`detections/suricata/custom.rules`)

Suricata writes `eve.json`, Wazuh ingests it and promotes these signatures by `signature_id` (role `wazuh_suricata_rules`).

| SID | Detects | MITRE ATT&CK | ISO 27001:2022 | Response playbook |
|---|---|---|---|---|
| 1000001 | SSH brute force | T1110.001 Password guessing | A.8.5 Strong login methods | [ssh-brute-force](incident-response/ssh-brute-force.md) |
| 1000002 | Port scan | T1046 Network service discovery | A.8.20 Securing networks | [ddos](incident-response/ddos.md) |
| 1000003 | ICMP sweep | T1018 Remote system discovery | A.8.20 Securing networks | [ddos](incident-response/ddos.md) |
| 1000004 | SQL injection | T1190 Exploit public-facing application | A.8.26 Application security requirements | [web-application-attack](incident-response/web-application-attack.md) |
| 1000005 | Path traversal | T1190 Exploit public-facing application | A.8.26 Application security requirements | [web-application-attack](incident-response/web-application-attack.md) |
| 1000006 | C2 communication | T1071 Application layer protocol | A.8.7 Protection against malware | [malware](incident-response/malware.md) |
| 1000007 | Beaconing | T1071 Application layer protocol | A.8.7 Protection against malware | [malware](incident-response/malware.md) |
| 1000008 | Large outbound transfer | T1048 Exfiltration over another protocol | A.8.12 Data leakage prevention | [data-exfiltration](incident-response/data-exfiltration.md) |
| 1000009 | DNS tunnelling | T1071.004 DNS | A.8.12 Data leakage prevention | [data-exfiltration](incident-response/data-exfiltration.md) |
| 1000014 | Tor `.onion` DNS lookup | T1090.003 Multi-hop proxy | A.5.10 Acceptable use rules | [insider-threat](incident-response/insider-threat.md) |
| 1000010–1000013, 1000015–1000019 | Access attempts to the SOC tools themselves (OpenSearch, Wazuh, TheHive, MISP, Grafana, Cortex, Velociraptor) | Initial access attempts against the SOC | A.8.2 Limiting admin rights, A.8.20 Securing networks | — |

## Evidence chain

1. **Rule fires:** the Wazuh alert carries the rule ID, the MITRE technique and the host.
2. **Enrichment:** IOCs are checked against MISP (`integrate-wazuh-misp-ioc-enrichment.yml`) and Cortex analyzers.
3. **Case:** high-level alerts become TheHive cases from templates (`deploy-wazuh-thehive-integration.yml`).
4. **Proof it works:** `validate-alert-to-case-workflow.yml` triggers a test alert and checks that a case appears. That is the evidence an auditor asks for under A.5.25 (deciding on events) and A.5.26 (responding to incidents).

## Change from the first public version

The first public release labelled the Suricata rules with **ISO 27001:2013** numbers (for example A.9.4.2, A.13.1.1, A.12.6.1). They now use the **2022** numbering: A.8.5, A.8.20, A.8.26, A.8.7, A.8.12 and A.5.10.
