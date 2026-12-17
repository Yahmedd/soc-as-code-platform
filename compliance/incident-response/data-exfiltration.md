# Incident Response Playbook – Data Exfiltration

| MITRE ATT&CK | Detections in this repo | ISO 27001:2022 |
|---|---|---|
| T1048, T1071.004 | Suricata 1000008, 1000009 | A.5.26, A.8.12, A.8.16 |

This playbook provides a step-by-step guide for responding to data exfiltration incidents in the SOC lab.

---

## 1. Preparation
- Ensure monitoring of outbound traffic (the Wazuh dashboard, Suricata, Wazuh).
- Define sensitive data and exfiltration indicators.

## 2. Identification
- Receive alert for unusual outbound data transfer or access to sensitive files.
- Review logs and correlate with user activity.

## 3. Containment
- Isolate affected host from the network.
- Revoke credentials or access tokens if insider threat suspected.
- Notify SOC team and management.

## 4. Eradication
- Remove malicious tools or accounts used for exfiltration.
- Patch vulnerabilities exploited.

## 5. Recovery
- Restore systems and access after confirming no ongoing exfiltration.
- Monitor for recurrence.

## 6. Lessons Learned
- Document incident in TheHive.
- Share IOCs with MISP.
- Update monitoring and DLP rules.

---

**How this lab supports it:**

- Use Wazuh to detect and alert on unusual outbound connections or large data transfers from monitored endpoints.
- Correlate the Wazuh dashboard logs (firewall, proxy, endpoint) to identify the source, destination, and type of exfiltrated data.
- Use Suricata IDS to inspect network traffic for signatures of data exfiltration (e.g., DNS tunneling, suspicious protocols).
- If insider threat is suspected, use TheHive to open a case and track investigation steps, and MISP to check for related threat intelligence.
- For containment, use firewall rules or network segmentation to immediately block the affected host’s outbound traffic.
- Revoke or reset credentials using your IAM solution or directly on affected systems.
- For eradication, use Wazuh agent to scan for and remove malicious tools/scripts, and update endpoint security policies.
- For recovery, restore affected systems from backups stored according to your backup & recovery policy, and verify with Wazuh that no further exfiltration occurs.
- Lessons learned and IOCs should be documented in TheHive and shared with MISP for future detection and prevention.