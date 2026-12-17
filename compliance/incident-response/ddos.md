# Incident Response Playbook – DDoS

| MITRE ATT&CK | Detections in this repo | ISO 27001:2022 |
|---|---|---|
| T1498, T1046 | Suricata 1000002, 1000003 | A.5.26, A.8.6, A.8.20 |

This playbook provides a step-by-step guide for responding to Distributed Denial of Service (DDoS) attacks in the SOC lab.

---

## 1. Preparation
- Ensure monitoring of network traffic (Suricata, the Wazuh dashboard).
- Confirm firewall and rate-limiting controls are in place.

## 2. Identification
- Receive alert for abnormal traffic spikes or service unavailability.
- Analyze traffic patterns and sources.

## 3. Containment
- Block or rate-limit malicious IPs at firewall/load balancer.
- Engage ISP or upstream provider if needed.
- Notify SOC team and management.

## 4. Eradication
- Remove malicious traffic sources if possible.
- Patch exposed services.

## 5. Recovery
- Restore normal service after attack subsides.
- Monitor for further attacks.

## 6. Lessons Learned
- Document incident in TheHive.
- Share IOCs with MISP.
- Update DDoS mitigation strategies.

---

**How this lab supports it:**

- Use Suricata and the Wazuh dashboard to detect abnormal traffic spikes and DDoS patterns.
- Block or rate-limit malicious IPs at the firewall or load balancer.
- Engage your ISP or upstream provider for large-scale attacks.
- Patch and harden exposed services.
- Document the incident in TheHive and share DDoS indicators with MISP.