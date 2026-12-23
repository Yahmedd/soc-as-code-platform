# SOC as Code Platform

[![Detection tests](https://github.com/Yahmedd/soc-as-code-platform/actions/workflows/detection-tests.yml/badge.svg)](https://github.com/Yahmedd/soc-as-code-platform/actions/workflows/detection-tests.yml)

A security monitoring platform written as code. It detects an attack, opens a case, adds threat intelligence and collects the evidence.

I designed it for my final-year engineering project and ran it on the test server of a real company, in its own environment. This repository is the public version: company data, addresses and secrets are removed, and you can deploy it on your own Proxmox server.

Results measured during the project:

- Alerts went from about 50 an hour to 10 or fewer after I tuned the rules.
- Controlled attacks were detected in under 2 minutes.

```mermaid
flowchart LR
  Terraform[Terraform / Proxmox] --> Ansible[Ansible deployment]
  Ansible --> Infra[SOC services]
  Ansible --> Detect[Detection engineering]
  Ansible --> Validate[Validation playbooks]

  Infra --> Suricata[Suricata]
  Infra --> Wazuh[Wazuh]
  Infra --> TheHive[TheHive]
  Infra --> Cortex[Cortex]
  Infra --> MISP[MISP]
  Infra --> Velociraptor[Velociraptor]
  Infra --> Grafana[Grafana]

  Detect --> Rules[Custom Suricata and Wazuh rules]
  Validate --> Workflow[Alert-to-case and enrichment checks]
```

## Architecture Views

### SOC architecture

![SOC architecture](assets/soc-architecture.png)

### Infrastructure as Code

![Infrastructure as Code architecture](assets/iac-architecture.png)

### SOC data flow

![SOC data flow](assets/data-flow.png)

### Detection pipeline

![Detection pipeline](assets/detection-pipeline.png)

Incident response workflow coverage is provided by the validation playbooks, especially `ansible/playbooks/validate-alert-to-case-workflow.yml`, `ansible/playbooks/validate-thehive-cortex-enrichment.yml`, and `ansible/playbooks/task6_validate_soc_workflow.yml`.

## Key Capabilities

- Terraform-based Proxmox provisioning.
- Ansible-driven SOC deployment, hardening, and integration setup.
- Detection engineering for Suricata and Wazuh.
- Alert enrichment and triage across TheHive, Cortex, and MISP.
- Velociraptor-backed endpoint investigation and workflow validation.
- Attack-scenario and end-to-end SOC validation scripts.

## Technology Stack

- Terraform and Proxmox for infrastructure.
- Ansible and YAML for deployment and configuration.
- Suricata and Wazuh for detection.
- TheHive, Cortex, and MISP for case management and enrichment.
- Velociraptor for endpoint forensics.
- Grafana for visualization.
- Python and Bash for validation and helper automation.

## Deployment Overview

- `terraform/proxmox/` provisions the virtual machines.
- `ansible/playbooks/` orchestrates service deployment, tuning, and validation.
- `ansible/roles/` contains the reusable service and integration roles.
- `detections/` stores the public Suricata and Wazuh rule examples.
- `scripts/` contains operational helpers and validation utilities.

Quick start:

```bash
cd terraform/proxmox
terraform init && terraform plan

cd ../..
bash scripts/get-dependencies.sh      # official Wazuh and MISP roles, pinned, plus the Ubuntu 24.04 MISP patch
ansible-playbook -i ansible/inventories/lab/hosts.yml ansible/playbooks/site.yml
```

`site.yml` deploys the whole platform in order. Each step can also be run alone (for example `deploy-suricata.yml`).

## What was validated

Built and tested on the company's Proxmox test server during my end-of-studies internship in 2026.

| Part | Status |
|---|---|
| Proxmox VMs with Terraform (bpg provider), host hardening | Validated |
| Wazuh single node (official wazuh-ansible v4.14.3), alert level and index retention | Validated |
| Suricata with ET rules and custom rules, eve.json ingested by Wazuh | Validated |
| MISP 2.5 on Ubuntu 24.04 (my patch to the upstream role), feeds, IOC enrichment in Wazuh | Validated |
| Wazuh alerts forwarded to TheHive, alert-to-case workflow with case templates | Validated |
| Grafana with a Wazuh data source and dashboard | Validated |
| Cortex analyzers (including a custom VirusTotal v3 analyzer) | Built, partly validated |
| Velociraptor forensics pipeline (`forensics.yml`) | Validated |
| Purple-team preparation with Atomic Red Team | Built, not yet run end to end |

## GRC layer

The SOC is mapped to the audit side, so it shows both what is detected and which control it proves:

- [Detection mapping](compliance/detection-mapping.md): every custom Wazuh and Suricata rule → MITRE ATT&CK technique → ISO 27001:2022 control → evidence → response playbook.
- [Incident response playbooks](compliance/incident-response/): 10 scenarios (SSH brute force, ransomware, phishing, data exfiltration...), each linked to its detections.
- [Statement of Applicability excerpt](compliance/soa-excerpt.md): the 14 Annex A controls this repo implements in code, with the file that does it.

## Repository Structure

- `ansible/` - deployment playbooks, roles, inventory, and integration helpers.
- `assets/` - portfolio diagrams used by this README.
- `compliance/` - MITRE ATT&CK and ISO 27001:2022 mapping, incident playbooks, SoA excerpt.
- `detections/` - retained detection rules and rule examples.
- `scripts/` - dependency fetch, validation and maintenance helpers.
- `patches/` - my fixes to upstream roles (MISP on Ubuntu 24.04).
- `terraform/` - Proxmox infrastructure code.
- `tests/` - attack-scenario inputs and environment checks.

## Detection tests

![19 of 19 custom Suricata rules fire on their attack traffic](assets/detection-tests.gif)

`tests/detections/test_suricata_rules.py` builds attack traffic for each of the 19 custom Suricata rules, replays it through the real engine and checks the alert. It also replays normal browsing to catch false alarms. The first run found two bugs, now fixed: the Tor rule (1000014) could never match a real DNS packet, and the large transfer rule (1000008) fired on ordinary web requests.

The traffic is generated and uses documentation IP ranges. The 10 Wazuh host rules are not covered by this test.

```bash
sudo apt-get install suricata python3-scapy
sudo python3 tests/detections/test_suricata_rules.py
```

## Validation and Results

- `scripts/validate_complete_deployment.py` validates the full deployment flow.
- `scripts/validate_enrichment.py` and the Ansible validation playbooks cover enrichment and case promotion.
- `tests/attack-scenarios/` contains scenario mapping and environment checks used for release validation.
- Validation outputs are generated at runtime; no captured logs or evidence bundles are committed in this public repo.

## Security and Sanitization

- Secrets, private keys, Terraform state, logs, backups, and temporary files are excluded from the public release.
- Reserved documentation IP ranges, placeholder org names, and example credentials are used in place of live production identifiers.
- For repository security guidance, see [SECURITY.md](SECURITY.md).
