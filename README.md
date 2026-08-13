# SOC as Code Platform

SOC portfolio repository for an Infrastructure-as-Code lab that deploys, detects, enriches, and validates an end-to-end security operations workflow.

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

- Terraform-based Proxmox lab provisioning.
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

- `terraform/proxmox/` provisions the lab foundation.
- `ansible/playbooks/` orchestrates service deployment, tuning, and validation.
- `ansible/roles/` contains the reusable service and integration roles.
- `detections/` stores the public Suricata and Wazuh rule examples.
- `scripts/` contains operational helpers and validation utilities.

Quick start:

```bash
cd terraform/proxmox
terraform init
terraform plan

cd ../../ansible
ANSIBLE_CONFIG=./ansible.cfg ansible-playbook -i inventories/production/hosts.yml playbooks/deploy-misp.yml
```

## Repository Structure

- `ansible/` - deployment playbooks, roles, inventory, and integration helpers.
- `assets/` - portfolio diagrams used by this README.
- `detections/` - retained detection rules and rule examples.
- `scripts/` - validation and maintenance helpers.
- `terraform/` - Proxmox infrastructure code.
- `tests/` - attack-scenario inputs and environment checks.

## Validation and Results

- `scripts/validate_complete_deployment.py` validates the full deployment flow.
- `scripts/validate_enrichment.py` and the Ansible validation playbooks cover enrichment and case promotion.
- `tests/attack-scenarios/` contains scenario mapping and environment checks used for release validation.
- Validation outputs are generated at runtime; no captured logs or evidence bundles are committed in this public repo.

## Security and Sanitization

- Secrets, private keys, Terraform state, logs, backups, and temporary files are excluded from the public release.
- Reserved documentation IP ranges, placeholder org names, and example credentials are used in place of live production identifiers.
- For repository security guidance, see [SECURITY.md](SECURITY.md).
