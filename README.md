# Private Cloud DevSecOps Lab on Proxmox VE

An end-to-end automated private cloud orchestration, multi-tenant isolation, declarative IaC, incident response, and auto-scaling pipeline built on **Proxmox VE 9.2.10** and remotely orchestrated from **Google Colab** over a **Tailscale** userspace SOCKS5 proxy.

---

## Architecture Overview

```text
Google Colab Controller (Python + OpenTofu + Ansible)
        │
        │  Tailscale Userspace Tunnel (socks5h://localhost:1055)
        ▼
Proxmox VE 9.2.10 Node (12 vCPU / 15.55 GB RAM / local-lvm)
  ├── SDN Simple Zone: tenantz
  │     ├── vnetA (10.10.1.0/24, isolate-ports=1, SNAT)
  │     │     ├── LXC 500 (tenant-a-app)   [Pool: tenant-a | Python API]
  │     │     └── LXC 502 (tenant-iac-01)  [Pool: tenant-a | OpenTofu + Ansible]
  │     └── vnetB (10.10.2.0/24, isolate-ports=1, SNAT)
  │           └── LXC 501 (tenant-b-app)   [Pool: tenant-b | Python API]
  ├── Cross-Tenant Firewall: Bidirectional DROP between 10.10.1.0/24 <-> 10.10.2.0/24
  └── Scoped RBAC: tenant-a@pve -> /pool/tenant-a | tenant-b@pve -> /pool/tenant-b (PVEVMUser)
```

---

## Pipeline Modules

| Module / Track | Notebook Cells | Core Capabilities | Tooling |
| :--- | :--- | :--- | :--- |
| **Remote Control Plane** | Cells 1–2 | Userspace Tailscale SOCKS5 tunnel and authenticated Proxmox API session | Tailscale, `proxmoxer` |
| **Module 1: NIST Cloud Lifecycle** | Cells 3, 5 | Resource pooling inspection, on-demand LXC provisioning (`500`), elastic full cloning (`501`), and teardown | Python, Proxmox API |
| **Module 2: Security & Posture Audit** | Cell 4 | Detects `0.0.0.0/0` firewall exposure, checks API token `privsep`, validates unprivileged isolation, and auto-remediates | Python, `tabulate` |
| **Track 1: Multi-Tenant SDN & RBAC** | Cells 6–7 | Deploys `tenantz` Simple Zone, isolated VNets (`vnetA`/`vnetB`) with SNAT, cross-tenant `DROP` rules, and pool-scoped `PVEVMUser` accounts | Proxmox SDN, Firewall, RBAC |
| **Track 2: Declarative IaC & Hardening** | Cells 8–9 | Declaratively provisions `LXC 502` under state tracking, then enforces default-deny inbound firewall, cross-tenant blocks, and a `hardened-baseline` snapshot | OpenTofu (`bpg/proxmox`), Ansible |
| **Track 3: Forensic IR & Alerting** | Cell 10 | Detects simulated SSH drift (`DEMO-DRIFT-SSH`), captures a pre-remediation forensic snapshot, disables the rule, and formats/dispatches a Discord/Slack webhook alert | Python, Proxmox Snapshots, Webhooks |
| **Track 4: Reactive Auto-Scaling** | Cell 11 | Polls live CPU/RAM metrics via `status/current` and live-scales `LXC 502` from `1 vCPU / 512 MB` to `2 vCPU / 1024 MB` without reboot | Python, Proxmox API |
| **Master Teardown** | Cell 12 | Reverse-dependency reset: `tofu destroy`, container purge, RBAC user deletion, pool cleanup, and SDN teardown | OpenTofu, Python |

---

## Verified Execution Highlights

* **OpenTofu Provisioning:** `proxmox_virtual_environment_container.tenant_iac_01` (`LXC 502`) created in **5s** (`1 added, 0 changed, 0 destroyed`).
* **Ansible Hardening:** `harden_tenant.yml` completed with `ok=4, changed=4, failed=0` (default-deny `policy_in=DROP`, cross-tenant `DROP` rules, and `hardened-baseline` snapshot).
* **Forensic Incident Response:** Detected `DEMO-DRIFT-SSH`, captured `forensic-20261211-024647` prior to remediation, disabled rule `pos 0`, and generated a structured alert payload.
* **Live Vertical Scaling & IaC Drift:** Auto-scaled `LXC 502` live to `2 vCPU / 1024 MB RAM`; `tofu destroy` automatically refreshed state and reflected the scaled allocation (`cores = 2`, `dedicated = 1024`) prior to destroying the container in **6s**.

---

## Prerequisites & Secrets Setup

Store the following keys in **Google Colab Secrets** (never hardcode credentials in notebooks or `.tf` files):

| Secret Name | Purpose |
| :--- | :--- |
| `TS_AUTHKEY` | Reusable/ephemeral Tailscale Auth Key to join Colab to your Tailnet |
| `PVE_HOST` | Tailscale IP of the Proxmox VE host (e.g., `100.x.y.z`) |
| `PVE_NODE` | Proxmox node name (e.g., `proxmox`) |
| `PVE_TOKEN_NAME` | Proxmox API token ID (e.g., `colab-controller`) |
| `PVE_TOKEN_SECRET` | Proxmox API token secret |
| `WEBHOOK_URL` | *(Optional)* Discord or Slack webhook URL for Track 3 compliance alerts |

---

## Quick Start

1. Upload `PrivateCloudAdvanced.ipynb` to Google Colab and populate the secrets above.
2. Confirm the Alpine template (`alpine-3.24-default_20261105_amd64.tar.xz`) exists in `local` storage and `local-lvm` is available on your Proxmox node.
3. Run **Cells 1–2** to establish the Tailscale SOCKS5 proxy and verify the Proxmox API connection.
4. Execute **Cells 3–5** for the baseline NIST lifecycle and security scanner, then **Cells 6–11** for the full multi-tenant DevSecOps pipeline.
5. Run **Cell 12 (Master Teardown)** to cleanly reset the Proxmox host back to its original state.

For detailed module breakdowns and troubleshooting notes (including proxy quirks and Proxmox Realm login), see the **GitHub Wiki**.colab.userdata`), and the Colab orchestration node joins the Tailnet as an ephemeral device that automatically expires upon disconnect.
