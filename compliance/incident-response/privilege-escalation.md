# Incident Response Playbook – Privilege Escalation

| MITRE ATT&CK | Detections in this repo | ISO 27001:2022 |
|---|---|---|
| T1548.001, T1059.004, T1003.008 | Wazuh 100002, 100006, 100007 | A.5.26, A.8.2, A.8.16 |

This playbook provides a step-by-step guide for responding to privilege escalation incidents in the SOC lab.

---

## 1. Preparation
- Ensure Wazuh monitor for suspicious privilege changes and sudo/su activity.
- Review baseline privilege assignments.

## 2. Identification
- Receive alert for unauthorized privilege escalation.
- Review logs for user, method, and scope of escalation.

## 3. Containment
- Disable or lock compromised accounts.
- Isolate affected systems if needed.
- Notify SOC team and management.

## 4. Eradication
- Remove unauthorized privileges or accounts.
- Patch vulnerabilities exploited.

## 5. Recovery
- Restore correct privilege assignments.
- Monitor for further escalation attempts.

## 6. Lessons Learned
- Document incident in TheHive.
- Share IOCs with MISP.
- Update detection rules and access controls.

---

**How this lab supports it:**

- Use Wazuh to monitor for privilege escalation events (sudo/su, group changes, new admin accounts).
- Investigate logs for the user, method, and scope of escalation.
- Disable or lock compromised accounts using your IAM or directly on the system.
- Remove unauthorized privileges and patch exploited vulnerabilities.
- Document the incident in TheHive and share privilege escalation indicators with MISP.