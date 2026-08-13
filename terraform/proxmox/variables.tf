##############################################
# Proxmox Connection Variables
##############################################

variable "pm_api_url" {
  description = "Proxmox API URL (e.g., https://192.0.2.10:8006/api2/json)"
  type        = string
}

variable "pm_api_token_id" {
  description = "Proxmox API Token ID (e.g., root@pam!terraform)"
  type        = string
}

variable "pm_api_token_secret" {
  description = "Proxmox API Token Secret"
  type        = string
  sensitive   = true
}

variable "pm_tls_insecure" {
  description = "Skip TLS verification (set to true for self-signed certificates)"
  type        = bool
  default     = true
}

variable "pm_node" {
  description = "Proxmox target node name (e.g., pve)"
  type        = string
  default     = "pve"
}

variable "pm_storage" {
  description = "Storage pool for VM disks (e.g., local-lvm, nfs-storage)"
  type        = string
  default     = "USB-DATA"
}

##############################################
# Template Variables
##############################################

variable "template_ubuntu_22" {
  description = "Ubuntu 22.04 template VMID (numeric)"
  type        = number
}

variable "template_ubuntu_24" {
  description = "Ubuntu 24.04 template VMID (numeric)"
  type        = number
}

##############################################
# Network Configuration
##############################################

variable "vm_bridge" {
  description = "Network bridge (e.g., vmbr0)"
  type        = string
  default     = "vmbr1"
}

variable "vm_vlan_tag" {
  description = "VLAN tag for VMs (set to -1 for no VLAN)"
  type        = number
  default     = -1
}

variable "vm_gateway" {
  description = "Default gateway for VMs"
  type        = string
  default     = "192.0.2.2"
}

variable "vm_dns_servers" {
  description = "DNS servers for VMs (space-separated)"
  type        = string
  default     = "8.8.8.8 8.8.4.4"
}

variable "vm_search_domain" {
  description = "DNS search domain"
  type        = string
  default     = "portfolio.local"
}

##############################################
# VM Naming and User Configuration
##############################################

variable "vm_name_prefix" {
  description = "Prefix for VM names (e.g., 'soc' produces 'soc-suricata-01')"
  type        = string
  default     = "soc"
}

variable "vm_user" {
  description = "Primary user for VMs (created via cloud-init)"
  type        = string
  default     = "ubuntu"
}

variable "ssh_public_key" {
  description = "SSH public key to inject into VMs"
  type        = string
}

##############################################
# Optional Purple Team Test VM (Ubuntu 22.04)
# Recommended for Atomic Red Team + CALDERA testing
##############################################

variable "deploy_test_endpoint" {
  description = "Whether to deploy the purple-team test endpoint VM"
  type        = bool
  default     = false
}

variable "test_endpoint_vmid" {
  description = "VM ID for purple-team test endpoint"
  type        = number
  default     = 110
}

variable "test_endpoint_ip" {
  description = "IP address for purple-team test endpoint"
  type        = string
  default     = "192.0.2.55"
}

variable "test_endpoint_cores" {
  description = "CPU cores for purple-team test endpoint (recommended for Atomic Red Team + CALDERA)"
  type        = number
  default     = 2
}

variable "test_endpoint_memory" {
  description = "RAM (MB) for purple-team test endpoint (recommended for Atomic Red Team + CALDERA)"
  type        = number
  default     = 8192
}

variable "test_endpoint_disk_size" {
  description = "Disk size (GB) for purple-team test endpoint (recommended for Atomic Red Team + CALDERA)"
  type        = number
  default     = 60
}

##############################################
# CALDERA Server VM (Ubuntu 22.04)
##############################################

variable "caldera_server_vmid" {
  description = "VM ID for CALDERA server"
  type        = number
  default     = 112
}

variable "caldera_server_ip" {
  description = "IP address for CALDERA server"
  type        = string
  default     = "192.0.2.55"
}

variable "caldera_server_cores" {
  description = "CPU cores for CALDERA server"
  type        = number
  default     = 2
}

variable "caldera_server_memory" {
  description = "RAM (MB) for CALDERA server"
  type        = number
  default     = 8192
}

variable "caldera_server_disk_size" {
  description = "Disk size (GB) for CALDERA server"
  type        = number
  default     = 60
}

##############################################
# VM Resource Configuration
# CONSOLIDATED ARCHITECTURE (5 VMs)
# Optimized for 40 employees / 50 endpoints
##############################################

# Suricata IDS
variable "suricata_vmid" {
  description = "VM ID for Suricata"
  type        = number
  default     = 105
}

variable "suricata_ip" {
  description = "IP address for Suricata"
  type        = string
  default     = "192.0.2.50"
}

variable "suricata_cores" {
  description = "CPU cores for Suricata (optimized for 40 employees)"
  type        = number
  default     = 4
}

variable "suricata_memory" {
  description = "RAM (MB) for Suricata"
  type        = number
  default     = 8192
}

variable "suricata_disk_size" {
  description = "Disk size for Suricata"
  type        = number
  default     = 100
}

# Velociraptor EDR
variable "velociraptor_vmid" {
  description = "VM ID for Velociraptor EDR"
  type        = number
  default     = 106
}

variable "velociraptor_ip" {
  description = "IP address for Velociraptor"
  type        = string
  default     = "192.0.2.51"
}

variable "velociraptor_cores" {
  description = "CPU cores for Velociraptor (handles 40 endpoints)"
  type        = number
  default     = 4
}

variable "velociraptor_memory" {
  description = "RAM (MB) for Velociraptor"
  type        = number
  default     = 8192
}

variable "velociraptor_disk_size" {
  description = "Disk size for Velociraptor (stores artifacts from 40 endpoints)"
  type        = number
  default     = 200
}

# Wazuh All-in-One (Manager + Indexer + Dashboard + Grafana)
variable "wazuh_aio_vmid" {
  description = "VM ID for Wazuh All-in-One"
  type        = number
  default     = 107
}

variable "wazuh_aio_ip" {
  description = "IP address for Wazuh All-in-One"
  type        = string
  default     = "192.0.2.52"
}

variable "wazuh_aio_cores" {
  description = "CPU cores for Wazuh AIO (Manager + Indexer + Dashboard + Grafana, 40-50 agents)"
  type        = number
  default     = 8
}

variable "wazuh_aio_memory" {
  description = "RAM (MB) for Wazuh AIO (sufficient for all-in-one with 40 agents)"
  type        = number
  default     = 16384 # 16 GB
}

variable "wazuh_aio_disk_size" {
  description = "Disk size for Wazuh AIO (logs + indices + dashboards)"
  type        = number
  default     = 150
}

# TheHive + Cortex Combined
variable "thehive_cortex_vmid" {
  description = "VM ID for TheHive + Cortex"
  type        = number
  default     = 108
}

variable "thehive_cortex_ip" {
  description = "IP address for TheHive + Cortex"
  type        = string
  default     = "192.0.2.53"
}

variable "thehive_cortex_cores" {
  description = "CPU cores for TheHive + Cortex (shared resources)"
  type        = number
  default     = 6
}

variable "thehive_cortex_memory" {
  description = "RAM (MB) for TheHive + Cortex (case management + analyzers)"
  type        = number
  default     = 12288 # 12 GB
}

variable "thehive_cortex_disk_size" {
  description = "Disk size for TheHive + Cortex (cases + analyzer cache)"
  type        = number
  default     = 150
}

# MISP Threat Intelligence
variable "misp_vmid" {
  description = "VM ID for MISP"
  type        = number
  default     = 109
}

variable "misp_ip" {
  description = "IP address for MISP"
  type        = string
  default     = "192.0.2.54"
}

variable "misp_cores" {
  description = "CPU cores for MISP"
  type        = number
  default     = 4
}

variable "misp_memory" {
  description = "RAM (MB) for MISP"
  type        = number
  default     = 8192
}

variable "misp_disk_size" {
  description = "Disk size for MISP (threat intel database)"
  type        = number
  default     = 100
}

##############################################
# Cloud-Init Packages
##############################################

variable "cloudinit_packages" {
  description = "List of packages to install via cloud-init"
  type        = list(string)
  default = [
    "qemu-guest-agent",
    "vim",
    "curl",
    "wget",
    "git",
    "htop",
    "net-tools",
    "python3",
    "python3-pip",
    "python3-apt"
  ]
}
