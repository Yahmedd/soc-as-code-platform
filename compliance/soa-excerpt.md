# ISO 27001:2022 Statement of Applicability: lab excerpt

During the internship I wrote a full Statement of Applicability (93 controls) for the SOC platform. It describes the host environment, so it stays private. This excerpt keeps only the controls this repo **implements in code** and points to the file that does it. Organisational and physical controls depend on the company running the SOC and are out of scope here.

Control names are short descriptions in my own words.

| Control | What it asks for | How this lab implements it | Where |
|---|---|---|---|
| A.5.7 | Collecting and using threat intelligence | MISP with feeds; Wazuh checks IOCs against MISP | `deploy-misp.yml`, `integrate-wazuh-misp-ioc-enrichment.yml` |
| A.5.24 | Being ready to handle incidents | TheHive with case templates; 10 response playbooks | `deploy-thehive.yml`, `compliance/incident-response/` |
| A.5.25 | Deciding whether an event is an incident | Alert levels decide what becomes a case | `configure-wazuh-alert-level.yml` |
| A.5.26 | Responding to incidents | Alerts forwarded to TheHive, enriched by Cortex | `deploy-wazuh-thehive-integration.yml`, `deploy-cortex.yml` |
| A.5.28 | Keeping evidence | Velociraptor artifact collection (partly validated) | `forensics.yml` |
| A.8.2 | Limiting admin rights | Root login disabled; rules on sudo, SetUID and access to SOC tools | `common-hardening.yml`, rules 100002, 100007 |
| A.8.5 | Strong login methods | SSH keys only, password login disabled; brute-force detection | `common-hardening.yml`, rules 100001, 1000001 |
| A.8.7 | Protection against malware | Suricata C2 and beaconing rules; VirusTotal analyzer in Cortex | `detections/`, `scripts/cortex_virustotal_v3_analyzer.py` |
| A.8.9 | Secure, documented configurations | Every server built from Terraform and Ansible, versioned in git | `terraform/`, `ansible/` |
| A.8.12 | Data leakage prevention | Detection of large outbound transfers and DNS tunnelling | rules 1000008, 1000009 |
| A.8.15 | Logging | Central logs in Wazuh with a retention policy; auditd on hosts | `configure-wazuh-retention.yml`, `common-hardening.yml` |
| A.8.16 | Watching for unusual activity | Wazuh and Suricata rules mapped to MITRE ATT&CK; Grafana dashboard | `compliance/detection-mapping.md`, `deploy-grafana.yml` |
| A.8.20 | Securing networks | Host firewall (UFW); Suricata IDS on the lab network | `common-hardening.yml`, `deploy-suricata.yml` |
| A.8.32 | Controlling changes | Changes go through git and are replayed by Ansible | the whole repo |

Status of each part (validated or not) is in the README table "What was validated".
