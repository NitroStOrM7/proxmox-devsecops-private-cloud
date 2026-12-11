# Proxmox DevSecOps Private Cloud

A fully automated, declarative DevSecOps pipeline for provisioning, hardening, and auditing isolated multi-tenant workloads on **Proxmox VE**. Built with **OpenTofu**, **Ansible**, **GitHub Actions**, **Tailscale**, **Neon PostgreSQL**, and **Checkov**, featuring automated **NIST OSCAL 1.1.2** compliance reporting on every pipeline run.

---

## Architecture Overview

```text
GitHub PR / Push (main)
       │
       ▼
┌──────────────────────────────────────────────────────────┐
│ Job 1: Static Security & Lint Gates (Runs on PR & Push)  │
│  1. Secret Scanning       → Gitleaks                     │
│  2. IaC Hygiene           → tofu fmt -check / validate   │
│  3. Playbook Linting      → ansible-lint                 │
│  4. Policy-as-Code        → Checkov (CKV_PROXMOX_1, _2)  │
│  5. Continuous Compliance → NIST OSCAL 1.1.2 Artifact    │
└──────────────────────────┬───────────────────────────────┘
                           │ (Blocked if any gate fails)
                           ▼ (main branch only)
┌──────────────────────────────────────────────────────────┐
│ Job 2: Deploy & Harden via Tailscale                     │
│  1. Ephemeral VPN Tunnel  → Tailscale GitHub Action      │
│  2. Stateful IaC Apply    → OpenTofu + Neon Postgres     │
│  3. Post-Deploy Hardening → Ansible (Proxmox API)        │
└──────────────────────────┬───────────────────────────────┘
                           │
                           ▼
┌──────────────────────────────────────────────────────────┐
│ Proxmox VE Private Cloud                                 │
│  • SDN Simple Zone (tenantz) → VNet (vnetA, L2 isolated) │
│  • Subnet 10.10.1.0/24 (SNAT) + Resource Pool (tenant-a) │
│  • Unprivileged Alpine LXC 502 (Firewall Enforced)       │
└──────────────────────────────────────────────────────────┘
```

---

## Key Capabilities

### 1. Shift-Left Security & Policy-as-Code Gates
Every Pull Request and push to `main` is gated by automated static analysis before any credentials are used or infrastructure is touched:
* **Secret Scanning (`Gitleaks`):** Blocks commits containing hardcoded API tokens, keys, or credentials.
* **IaC & Playbook Validation:** Enforces formatting and syntax checks via `tofu fmt -check`, `tofu validate`, and `ansible-lint`.
* **Custom Checkov Policies (`policies/`):** Enforces Proxmox-specific security baselines on `proxmox_virtual_environment_container` resources:
  * `CKV_PROXMOX_1`: Requires `unprivileged = true` to enforce user-namespace isolation.
  * `CKV_PROXMOX_2`: Requires `firewall = true` on all container network interfaces.
* **Live Proof:** See the open demo Pull Request in this repository showing `CKV_PROXMOX_1` automatically blocking an insecure `unprivileged = false` change while skipping deployment.

### 2. Continuous Compliance-as-Code (NIST OSCAL 1.1.2)
Rather than relying on static compliance tables, `scripts/checkov_to_oscal.py` parses Checkov's JSON output on every run—pass or fail—and generates a machine-readable **NIST OSCAL 1.1.2 `assessment-results`** report uploaded as a GitHub Actions artifact (`oscal-assessment-results`).

| Checkov Rule | Security Requirement | NIST SP 800-53 Control |
| :--- | :--- | :--- |
| `CKV_PROXMOX_1` | Unprivileged LXC container isolation | **AC-6** (Least Privilege) |
| `CKV_PROXMOX_2` | LXC network interface firewall enabled | **SC-7** (Boundary Protection) |

### 3. Stateful Declarative Infrastructure & Remote Locking
* **OpenTofu + `bpg/proxmox`:** Declaratively manages the Proxmox SDN stack (`tenantz` zone, `vnetA` with `isolate_ports = true`, `10.10.1.0/24` SNAT subnet), the `tenant-a` resource pool, and `LXC 502` (`tenant-iac-01`).
* **Neon PostgreSQL Backend (`pg`):** Stores OpenTofu state remotely with automatic state locking, enabling idempotent, repeatable runs from ephemeral GitHub Actions runners.
* **Drift-Aware Lifecycle:** Uses `lifecycle { ignore_changes = [cpu, memory] }` on `LXC 502` so reactive auto-scaling does not conflict with declarative IaC plans.

### 4. Zero-Exposure CI/CD Networking & Hardening
* **Tailscale Mesh Tunnel:** GitHub Actions runners join the private Tailnet ephemerally to reach the Proxmox API without exposing port `8006` to the public internet.
* **Ansible Post-Provisioning:** Executes `ansible/harden_tenant.yml` directly against the Proxmox API to apply tenant-level firewall rules and baseline hardening.

---

## Repository Structure

```text
.
├── .github/
│   └── workflows/
│       └── devsecops.yml          # CI/CD, Checkov, OSCAL, Tailscale, OpenTofu & Ansible pipeline
├── ansible/
│   └── harden_tenant.yml          # Post-deployment Proxmox API hardening playbook
├── policies/
│   ├── proxmox_unprivileged.yaml  # Custom Checkov policy (CKV_PROXMOX_1)
│   └── proxmox_firewall.yaml      # Custom Checkov policy (CKV_PROXMOX_2)
├── scripts/
│   └── checkov_to_oscal.py        # Converts Checkov JSON results to NIST OSCAL 1.1.2
└── terraform/
    ├── main.tf                    # Proxmox SDN, Pool, and LXC definitions + pg backend
    └── variables.tf               # Input variables for endpoint, node, token, and template
```

---

## Required GitHub Secrets

Configure these under **Settings → Secrets and variables → Actions**:

| Secret | Purpose |
| :--- | :--- |
| `PVE_HOST` | Tailscale IP or hostname of the Proxmox VE node |
| `PVE_NODE` | Proxmox node name (e.g., `pve`) |
| `PVE_TOKEN_NAME` | Proxmox API token ID under `root@pam` |
| `PVE_TOKEN_SECRET` | Proxmox API token secret |
| `TS_AUTHKEY` | Ephemeral/reusable Tailscale auth key for CI runners |
| `TF_STATE_PG_CONN_STR` | Neon PostgreSQL connection URI for OpenTofu remote state |

---

## Roadmap

- [x] **Phase 1:** Automated GitHub Actions CI/CD, Tailscale zero-exposure tunnel, Neon remote state, Ansible hardening, and Checkov PR gates
- [x] **Continuous Compliance-as-Code:** Automated NIST OSCAL 1.1.2 JSON assessment reports mapped to NIST SP 800-53 (`AC-6`, `SC-7`)
- [ ] **Zero-Standing Privileges & Internal PKI:** Replace static Proxmox tokens and `insecure = true` with OpenBao OIDC JIT credentials and `step-ca` internal TLS
- [ ] **Cryptographic Supply Chain Security:** Packer golden LXC templates with Syft SBOMs, Grype CVE gating, and Sigstore Cosign verification
- [ ] **Weaponization-Proof SOAR:** Tiered autonomous vs. Human-in-the-Loop approvals and cluster-wide circuit breakers
- [ ] **Automated Chaos Engineering:** Scheduled fault injection on `LXC 502` and `vnetA` to verify self-healing RTO
