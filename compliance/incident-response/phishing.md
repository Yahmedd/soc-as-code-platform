# Incident Response Playbook – Phishing

| MITRE ATT&CK | Detections in this repo | ISO 27001:2022 |
|---|---|---|
| T1566 | MISP IOC enrichment in Wazuh | A.5.26, A.5.7, A.6.3 |

This playbook provides a step-by-step guide for responding to phishing incidents in the SOC lab.

---

## 1. Preparation
- Ensure user awareness training and reporting mechanisms are in place.
- Monitor email gateways and endpoints (Wazuh, the Wazuh dashboard).

## 2. Identification
- Receive report or alert of phishing email or compromised credentials.
- Analyze email headers, links, and attachments.

## 3. Containment
- Block malicious domains/URLs at firewall or proxy.
- Reset credentials for affected users.
- Notify SOC team and management.

## 4. Eradication
- Remove phishing emails from mailboxes.
- Scan affected endpoints for malware.

## 5. Recovery
- Restore user access after confirming no compromise.
- Reinforce user awareness.

## 6. Lessons Learned
- Document incident in TheHive.
- Share IOCs with MISP.
- Update email filtering and awareness training.

---

**How this lab supports it:**

- Use Wazuh to monitor for phishing indicators (malicious email attachments, credential harvesting attempts).
- Analyze suspicious emails and URLs, and block them at the firewall or proxy.
- Reset credentials for affected users and scan endpoints for malware.
- Remove phishing emails from mailboxes using your email gateway or manually.
- Document the incident in TheHive and share phishing IOCs with MISP.