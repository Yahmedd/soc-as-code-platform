##############################################
# Proxmox VMs (bpg/proxmox provider)
# Consolidated Architecture (5 VMs)
##############################################

locals {
  dns_servers = split(" ", trimspace(var.vm_dns_servers))
}

##############################################
# Suricata IDS
##############################################

resource "proxmox_virtual_environment_vm" "suricata" {
  name      = "${var.vm_name_prefix}-suricata-01"
  node_name = var.pm_node
  vm_id     = var.suricata_vmid

  description = "Suricata IDS/IPS - Network Intrusion Detection"
  on_boot     = true

  clone {
    vm_id = var.template_ubuntu_22
    full  = true
  }

  agent {
    enabled = true
  }

  cpu {
    cores = var.suricata_cores
    type  = "host"
  }

  memory {
    dedicated = var.suricata_memory
  }

  disk {
    datastore_id = var.pm_storage
    interface    = "scsi0"
    size         = var.suricata_disk_size
    ssd          = true
    iothread     = true
  }

  network_device {
    bridge  = var.vm_bridge
    model   = "virtio"
    vlan_id = var.vm_vlan_tag != -1 ? var.vm_vlan_tag : null
  }

  initialization {
    datastore_id = var.pm_storage

    ip_config {
      ipv4 {
        address = "${var.suricata_ip}/24"
        gateway = var.vm_gateway
      }
    }

    user_account {
      username = var.vm_user
      keys     = [trimspace(var.ssh_public_key)]
    }

    dns {
      domain  = var.vm_search_domain
      servers = local.dns_servers
    }
  }
}

##############################################
# Velociraptor EDR
##############################################

resource "proxmox_virtual_environment_vm" "velociraptor" {
  name      = "${var.vm_name_prefix}-velociraptor-01"
  node_name = var.pm_node
  vm_id     = var.velociraptor_vmid

  description = "Velociraptor - Endpoint Detection and Response (40 agents)"
  on_boot     = true

  clone {
    vm_id = var.template_ubuntu_22
    full  = true
  }

  agent {
    enabled = true
  }

  cpu {
    cores = var.velociraptor_cores
    type  = "host"
  }

  memory {
    dedicated = var.velociraptor_memory
  }

  disk {
    datastore_id = var.pm_storage
    interface    = "scsi0"
    size         = var.velociraptor_disk_size
    ssd          = true
    iothread     = true
  }

  network_device {
    bridge  = var.vm_bridge
    model   = "virtio"
    vlan_id = var.vm_vlan_tag != -1 ? var.vm_vlan_tag : null
  }

  initialization {
    datastore_id = var.pm_storage

    ip_config {
      ipv4 {
        address = "${var.velociraptor_ip}/24"
        gateway = var.vm_gateway
      }
    }

    user_account {
      username = var.vm_user
      keys     = [trimspace(var.ssh_public_key)]
    }

    dns {
      domain  = var.vm_search_domain
      servers = local.dns_servers
    }
  }
}

##############################################
# Wazuh All-in-One (Manager + Indexer + Dashboard + Grafana)
##############################################

resource "proxmox_virtual_environment_vm" "wazuh_aio" {
  name      = "${var.vm_name_prefix}-wazuh-aio-01"
  node_name = var.pm_node
  vm_id     = var.wazuh_aio_vmid

  description = "Wazuh All-in-One - SIEM Manager + Indexer + Dashboard + Grafana (40 agents)"
  on_boot     = true

  clone {
    vm_id = var.template_ubuntu_22
    full  = true
  }

  agent {
    enabled = true
  }

  cpu {
    cores = var.wazuh_aio_cores
    type  = "host"
  }

  memory {
    dedicated = var.wazuh_aio_memory
  }

  disk {
    datastore_id = var.pm_storage
    interface    = "scsi0"
    size         = var.wazuh_aio_disk_size
    ssd          = true
    iothread     = true
  }

  network_device {
    bridge  = var.vm_bridge
    model   = "virtio"
    vlan_id = var.vm_vlan_tag != -1 ? var.vm_vlan_tag : null
  }

  initialization {
    datastore_id = var.pm_storage

    ip_config {
      ipv4 {
        address = "${var.wazuh_aio_ip}/24"
        gateway = var.vm_gateway
      }
    }

    user_account {
      username = var.vm_user
      keys     = [trimspace(var.ssh_public_key)]
    }

    dns {
      domain  = var.vm_search_domain
      servers = local.dns_servers
    }
  }
}

##############################################
# TheHive + Cortex (combined)
##############################################

resource "proxmox_virtual_environment_vm" "thehive_cortex" {
  name      = "${var.vm_name_prefix}-thehive-cortex-01"
  node_name = var.pm_node
  vm_id     = var.thehive_cortex_vmid

  description = "TheHive + Cortex - Incident Response Platform + Observable Analysis"
  on_boot     = true

  clone {
    vm_id = var.template_ubuntu_22
    full  = true
  }

  agent {
    enabled = true
  }

  cpu {
    cores = var.thehive_cortex_cores
    type  = "host"
  }

  memory {
    dedicated = var.thehive_cortex_memory
  }

  disk {
    datastore_id = var.pm_storage
    interface    = "scsi0"
    size         = var.thehive_cortex_disk_size
    ssd          = true
    iothread     = true
  }

  network_device {
    bridge  = var.vm_bridge
    model   = "virtio"
    vlan_id = var.vm_vlan_tag != -1 ? var.vm_vlan_tag : null
  }

  initialization {
    datastore_id = var.pm_storage

    ip_config {
      ipv4 {
        address = "${var.thehive_cortex_ip}/24"
        gateway = var.vm_gateway
      }
    }

    user_account {
      username = var.vm_user
      keys     = [trimspace(var.ssh_public_key)]
    }

    dns {
      domain  = var.vm_search_domain
      servers = local.dns_servers
    }
  }
}

##############################################
# MISP Threat Intelligence
##############################################

resource "proxmox_virtual_environment_vm" "misp" {
  name      = "${var.vm_name_prefix}-misp-01"
  node_name = var.pm_node
  vm_id     = var.misp_vmid

  description = "MISP - Threat Intelligence Sharing Platform"
  on_boot     = true

  clone {
    vm_id = var.template_ubuntu_24
    full  = true
  }

  agent {
    enabled = true
  }

  cpu {
    cores = var.misp_cores
    type  = "host"
  }

  memory {
    dedicated = var.misp_memory
  }

  disk {
    datastore_id = var.pm_storage
    interface    = "scsi0"
    size         = var.misp_disk_size
    ssd          = true
    iothread     = true
  }

  network_device {
    bridge  = var.vm_bridge
    model   = "virtio"
    vlan_id = var.vm_vlan_tag != -1 ? var.vm_vlan_tag : null
  }

  initialization {
    datastore_id = var.pm_storage

    ip_config {
      ipv4 {
        address = "${var.misp_ip}/24"
        gateway = var.vm_gateway
      }
    }

    user_account {
      username = var.vm_user
      keys     = [trimspace(var.ssh_public_key)]
    }

    dns {
      domain  = var.vm_search_domain
      servers = local.dns_servers
    }
  }
}

##############################################
# Optional Purple Team Test Endpoint
# Recommended for Atomic Red Team + CALDERA
##############################################

resource "proxmox_virtual_environment_vm" "test_endpoint" {
  count     = var.deploy_test_endpoint ? 1 : 0
  name      = "${var.vm_name_prefix}-ubuntu-endpoint-01"
  node_name = var.pm_node
  vm_id     = var.test_endpoint_vmid

  description = "Ubuntu 22.04 purple-team test endpoint for Atomic Red Team + CALDERA"
  on_boot     = true

  clone {
    vm_id = var.template_ubuntu_22
    full  = true
  }

  agent {
    enabled = true
  }

  cpu {
    cores = var.test_endpoint_cores
    type  = "host"
  }

  memory {
    dedicated = var.test_endpoint_memory
  }

  disk {
    datastore_id = var.pm_storage
    interface    = "scsi0"
    size         = var.test_endpoint_disk_size
    ssd          = true
    iothread     = true
  }

  network_device {
    bridge  = var.vm_bridge
    model   = "virtio"
    vlan_id = var.vm_vlan_tag != -1 ? var.vm_vlan_tag : null
  }

  initialization {
    datastore_id = var.pm_storage

    ip_config {
      ipv4 {
        address = "${var.test_endpoint_ip}/24"
        gateway = var.vm_gateway
      }
    }

    user_account {
      username = var.vm_user
      keys     = [trimspace(var.ssh_public_key)]
    }

    dns {
      domain  = var.vm_search_domain
      servers = local.dns_servers
    }
  }
}

##############################################
# CALDERA Server VM
##############################################

resource "proxmox_virtual_environment_vm" "caldera_server" {
  name      = "${var.vm_name_prefix}-caldera-01"
  node_name = var.pm_node
  vm_id     = var.caldera_server_vmid

  description = "CALDERA server for purple-team adversary emulation"
  on_boot     = true

  clone {
    vm_id = var.template_ubuntu_22
    full  = true
  }

  agent {
    enabled = true
  }

  cpu {
    cores = var.caldera_server_cores
    type  = "host"
  }

  memory {
    dedicated = var.caldera_server_memory
  }

  disk {
    datastore_id = var.pm_storage
    interface    = "scsi0"
    size         = var.caldera_server_disk_size
    ssd          = true
    iothread     = true
  }

  network_device {
    bridge  = var.vm_bridge
    model   = "virtio"
    vlan_id = var.vm_vlan_tag != -1 ? var.vm_vlan_tag : null
  }

  initialization {
    datastore_id = var.pm_storage

    ip_config {
      ipv4 {
        address = "${var.caldera_server_ip}/24"
        gateway = var.vm_gateway
      }
    }

    user_account {
      username = var.vm_user
      keys     = [trimspace(var.ssh_public_key)]
    }

    dns {
      domain  = var.vm_search_domain
      servers = local.dns_servers
    }
  }
}
