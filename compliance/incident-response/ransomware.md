# Incident Response Playbook – Ransomware

| MITRE ATT&CK | Detections in this repo | ISO 27001:2022 |
|---|---|---|
| T1486, T1070.002 | Wazuh 100009 (log deletion) | A.5.26, A.5.29, A.8.7, A.8.13 |

This playbook provides a step-by-step guide for responding to ransomware incidents in the SOC lab.

---

## 1. Preparation
- Ensure regular backups and test recovery procedures.
- Monitor for ransomware indicators (Wazuh, the Wazuh dashboard).

## 2. Identification
- Receive alert for ransomware activity or user report of encrypted files.
- Review logs and affected systems.

## 3. Containment
- Isolate infected systems from the network.
- Disable shared drives and storage.
- Notify SOC team and management.

## 4. Eradication
- Remove ransomware and malicious files.
- Patch vulnerabilities exploited.

## 5. Recovery
- Restore systems from clean backups.
- Monitor for reinfection.

## 6. Lessons Learned
- Document incident in TheHive.
- Share IOCs with MISP.
- Update backup and recovery plans.

---

**How this lab supports it:**

- Use Wazuh to detect ransomware activity (file encryption, ransom notes, process anomalies).
- Isolate infected systems and disable shared drives/storage.
- Restore systems from clean backups as per your backup & recovery policy.
- Patch vulnerabilities and monitor for reinfection.
- Document the incident in TheHive and share ransomware IOCs with MISP.