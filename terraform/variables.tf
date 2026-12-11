variable "proxmox_endpoint" {
  type        = string
  description = "Proxmox VE API URL (e.g., https://100.x.y.z:8006/)"
}

variable "proxmox_api_token" {
  type        = string
  sensitive   = true
  description = "Format: root@pam!token-name=secret"
}

variable "proxmox_node" {
  type    = string
  default = "proxmox"
}

variable "lxc_template" {
  type    = string
  default = "local:vztmpl/alpine-3.24-default_20261105_amd64.tar.xz"
}
