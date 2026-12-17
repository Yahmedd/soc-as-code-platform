# Incident Response Playbook – Insider Threat

| MITRE ATT&CK | Detections in this repo | ISO 27001:2022 |
|---|---|---|
| T1078, T1005 | Wazuh 100006, Suricata 1000008 | A.5.26, A.8.2, A.8.15 |

This playbook provides a step-by-step guide for responding to insider threat incidents in the SOC lab.

---

## 1. Preparation
- Monitor user activity and access logs (Wazuh, the Wazuh dashboard).
- Define privileged and sensitive data access.

## 2. Identification
- Receive alert or report of suspicious user behavior or data access.
- Review logs and correlate with user actions.

## 3. Containment
- Suspend or restrict access for suspected user.
- Isolate affected systems if needed.
- Notify SOC team and management.

## 4. Eradication
- Remove unauthorized access or privileges.
- Conduct HR and legal review if necessary.

## 5. Recovery
- Restore access after confirming no ongoing threat.
- Monitor for recurrence.

## 6. Lessons Learned
- Document incident in TheHive.
- Share IOCs with MISP.
- Update monitoring and access controls.

---

**How this lab supports it:**

- Use Wazuh to monitor user activity, access logs, and detect suspicious behavior.
- Correlate logs to identify unauthorized access or data movement.
- Suspend or restrict access for suspected users using IAM or system controls.
- Document the incident in TheHive and share insider threat indicators with MISP.