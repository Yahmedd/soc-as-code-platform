# Incident Response Playbook – Web Application Attack

| MITRE ATT&CK | Detections in this repo | ISO 27001:2022 |
|---|---|---|
| T1190 | Suricata 1000004, 1000005 | A.5.26, A.8.26, A.8.16 |

This playbook provides a step-by-step guide for responding to web application attacks in the SOC lab.

---

## 1. Preparation
- Ensure web application firewall (WAF) and monitoring (Suricata, the Wazuh dashboard) are active.
- Review application logs and baseline behavior.

## 2. Identification
- Receive alert for suspicious web activity (e.g., SQLi, XSS, brute force).
- Analyze logs and correlate with user actions.

## 3. Containment
- Block malicious IPs or user agents at WAF/firewall.
- Disable vulnerable features or endpoints.
- Notify SOC team and management.

## 4. Eradication
## 1. Preparation
- Ensure Suricata and the Wazuh dashboard monitoring are active for web application traffic.
- Review application logs and baseline behavior.

## 5. Recovery
## 3. Containment
- Block malicious IPs or user agents at the firewall.
- Disable vulnerable features or endpoints.
- Notify SOC team and management.
## 6. Lessons Learned
- Document incident in TheHive.
## 6. Lessons Learned
- Document incident in TheHive.
- Share IOCs with MISP.
- Update detection rules in Suricata and the Wazuh dashboard.
---

**How this lab supports it:**
- Use Suricata and the Wazuh dashboard to detect web application attacks (SQLi, XSS, brute force) by monitoring HTTP traffic and application logs.
- Block malicious IPs or user agents at the firewall.
- Patch vulnerabilities and update web application software.
- Restore from clean backups if needed and monitor for further attacks.
- Document the incident in TheHive and share web attack IOCs with MISP.
- Restore from clean backups if needed and monitor for further attacks.
- Document the incident in TheHive and share web attack IOCs with MISP.