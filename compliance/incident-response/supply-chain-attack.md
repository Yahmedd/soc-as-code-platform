# Incident Response Playbook – Supply Chain Attack

| MITRE ATT&CK | Detections in this repo | ISO 27001:2022 |
|---|---|---|
| T1195 | Wazuh 100005 (new services), MISP IOCs | A.5.21, A.5.26, A.8.19 |

This playbook provides a step-by-step guide for responding to supply chain attacks in the SOC lab.

---

## 1. Preparation
- Maintain inventory of third-party software, dependencies, and vendors.
- Monitor for supply chain threat intelligence (MISP, TheHive).

## 2. Identification
- Receive alert or report of compromise via third-party software or service.
- Review logs and correlate with vendor notifications.

## 3. Containment
- Isolate affected systems or applications.
- Disable or remove compromised third-party components.
- Notify SOC team and management.

## 4. Eradication
- Remove malicious components and patch vulnerabilities.
- Work with vendors to resolve issues.

## 5. Recovery
- Restore systems from clean backups.
- Monitor for further compromise.

## 6. Lessons Learned
- Document incident in TheHive.
- Share IOCs with MISP.
- Update vendor management and monitoring processes.

---

**How this lab supports it:**

- Maintain an inventory of third-party software, dependencies, and vendors in your documentation.
- Use MISP and TheHive to monitor for supply chain threat intelligence and track incidents.
- Isolate affected systems and remove compromised third-party components.
- Work with vendors to resolve issues and patch vulnerabilities.
- Document the incident in TheHive and share supply chain IOCs with MISP.