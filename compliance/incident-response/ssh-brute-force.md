# Incident Response Playbook – SSH Brute Force

| MITRE ATT&CK | Detections in this repo | ISO 27001:2022 |
|---|---|---|
| T1110.001 | Wazuh 100001, Suricata 1000001 | A.5.26, A.8.5, A.8.16 |

This playbook provides a step-by-step guide for responding to SSH brute force attacks in the SOC lab.

---

## 1. Preparation
- Ensure Wazuh are monitoring SSH logs and alerting on brute force patterns.
- Confirm firewall and fail2ban (or similar) are configured.

## 2. Identification
- Receive alert from Wazuh for multiple failed SSH login attempts.
- Review source IPs, targeted accounts, and timeframes.

## 3. Containment
- Block offending IP addresses at the firewall or with fail2ban.
- Disable affected accounts if compromise is suspected.
- Notify SOC team and management.

## 4. Eradication
- Investigate for successful logins or lateral movement.
- Reset credentials for affected accounts.
- Patch and harden SSH configuration (disable password auth, use keys, limit users).

## 5. Recovery
- Monitor for further brute force attempts.
- Restore normal access after confirming security.

## 6. Lessons Learned
- Document incident in TheHive.
- Share IOCs with MISP.
- Update detection rules and firewall policies as needed.

---

**How this lab supports it:**

- Use Wazuh to detect and alert on SSH brute force attempts (multiple failed logins, rapid connection attempts).
- Use firewall rules or fail2ban to automatically block offending IPs.
- Investigate successful logins in the Wazuh dashboard and Wazuh for signs of lateral movement or privilege escalation.
- Harden SSH configuration: disable password authentication, enforce SSH keys, restrict allowed users/groups.
- Document the incident in TheHive and share brute force indicators (IPs, usernames) with MISP.