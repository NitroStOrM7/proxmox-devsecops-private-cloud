terraform {
  required_providers {
    proxmox = {
      source  = "bpg/proxmox"
      version = "~> 0.125"
    }
  }
}

provider "proxmox" {
  endpoint  = var.proxmox_endpoint
  api_token = var.proxmox_api_token
  insecure  = true # Lab-only: replace with step-ca internal PKI in Phase 2
}

resource "proxmox_virtual_environment_pool" "tenant_a" {
  comment = "Managed declaratively via GitHub Actions + OpenTofu"
  pool_id = "tenant-a"
}

resource "proxmox_virtual_environment_container" "tenant_iac_01" {
  description  = "Managed declaratively via GitHub Actions + OpenTofu"
  node_name    = var.proxmox_node
  vm_id        = 502
  pool_id      = proxmox_virtual_environment_pool.tenant_a.id
  unprivileged = true

  operating_system {
    template_file_id = var.lxc_template
    type             = "alpine"
  }

  cpu {
    cores = 1
  }

  memory {
    dedicated = 512
  }

  disk {
    datastore_id = "local-lvm"
    size         = 4
  }

  network_interface {
    name     = "eth0"
    bridge   = "vnetA"
    firewall = true
  }

  initialization {
    hostname = "tenant-iac-01"
    ip_config {
      ipv4 {
        address = "10.10.1.20/24"
        gateway = "10.10.1.1"
      }
    }
  }

  # Prevents reactive auto-scaling from fighting declarative IaC plans
  lifecycle {
    ignore_changes = [
      cpu,
      memory,
    ]
  }
}
