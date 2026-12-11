# Private Cloud Provisioning & Security Auditing Controller

A remote **Private Cloud Orchestration and Security Auditing Plane** built in a **Google Colab** Python notebook. It connects securely to a locally hosted **Proxmox VE 9.2.10** hypervisor over a **Zero-Trust Tailscale tunnel** (userspace networking + local SOCKS5 proxy) to automate infrastructure lifecycle management, audit security posture, and programmatically remediate misconfigurations—without exposing Proxmox management ports to the public internet.

> **Full Documentation & Screenshots:** See the **[Project Wiki](./wiki)** for architecture diagrams, module walkthroughs, and verified Proxmox/Colab screenshots.

---

## System Architecture

```text
[Google Colab Notebook (colab-cloud-controller)]
   ├── Cell 1–2: Tailscale Userspace Tunnel & Proxmox API Auth
   ├── Cell 3:   Module 1 — Provisioning & Rapid Elasticity (proxmoxer)
   ├── Cell 4:   Module 2 — Security Scanner & Auto-Remediation
   └── Cell 5:   Clean Teardown & Deprovisioning
           │
           ▼  (HTTPS via socks5h://localhost:1055)
[Tailscale Userspace Daemon] ══ Encrypted WireGuard Tunnel ══▶ [Proxmox VE 9.2.10 (:8006)]
                                                                   ├── Node: proxmox (12 vCPU / 15.55 GB RAM)
                                                                   ├── Compute: LXC 500 & LXC 501 (Alpine 3.24)
                                                                   ├── Storage: local-lvm (4 GB volumes)
                                                                   └── Security: PVE Firewall & IAM API Tokens
```

---

## Core Modules

### Module 1 – Automated Private Cloud Provisioning & Elasticity (Cell 3 & Cell 5)
Demonstrates core NIST cloud computing characteristics programmatically via `proxmoxer`:
* **Resource Pooling:** Queries live hypervisor capacity (`12 CPU Cores | 15.55 GB RAM` on node `proxmox`).
* **On-Demand Self-Service:** Provisions an isolated, unprivileged Alpine Linux container (`LXC 500` / `tenant-app-01`) with 1 CPU core, 512 MB RAM, a 4 GB `local-lvm` rootfs volume, and a firewall-enabled `vmbr0` DHCP interface.
* **Rapid Elasticity:** Clones `LXC 500` into `LXC 501` (`tenant-app-02`) as a full clone (`full=1`) and boots both instances together.
* **Clean Deprovisioning (Cell 5):** Stops and purges (`purge=1`) both `LXC 500` and `LXC 501` to prevent resource sprawl.

### Module 2 – Private Cloud Security & Misconfiguration Scanner (Cell 4)
Audits the live Proxmox VE environment and automatically remediates network exposure:
* **Firewall Exposure Audit:** Injects a test `0.0.0.0/0` inbound SSH rule (`DEMO-INSECURE-SSH` on TCP port 22) on `LXC 500` and scans for active `ACCEPT` rules with unrestricted sources.
* **IAM Token Privilege Separation:** Audits all Proxmox user API tokens for missing Privilege Separation (`privsep=0`).
* **Workload Isolation:** Verifies that `LXC 500` runs in unprivileged mode (`unprivileged=1`).
* **Automated Remediation:** Programmatically disables all detected `0.0.0.0/0` firewall rules via the Proxmox API (`enable=0`).

---

## Verified Execution Output

**Module 1 — Provisioning & Scale-Out (Cell 3):**
```text
=== Resource Pool (proxmox) ===
CPU Cores: 12 | RAM: 2.45/15.55 GB used

Provisioning Tenant LXC 500...
Tenant 500 provisioned.
Scaling out: Cloning 500 -> 501...
Elastic scale-out complete. Running instances: 500, 501
```

**Module 2 — Compliance Report & Automated Remediation (Cell 4):**
```text
Injected test misconfiguration (0.0.0.0/0 SSH rule) for audit demonstration.

=== PRIVATE CLOUD SECURITY COMPLIANCE REPORT ===
| Security Control               | Status   | Details                                  |
|--------------------------------|----------|------------------------------------------|
| Firewall Exposure (LXC 500)    | FAIL     | 1 rule(s) allow 0.0.0.0/0                |
| IAM Token Privilege Separation | FAIL     | Unrestricted tokens: root@pam!prometheus |
| Workload Isolation (LXC 500)   | PASS     | Container is unprivileged                |

[REMEDIATION] Disabling overly permissive 0.0.0.0/0 firewall rules...
 -> Disabled rule at position 0 (Comment: DEMO-INSECURE-SSH)
[REMEDIATION] Complete. Re-run audit to confirm PASS.
```

**Clean Teardown (Cell 5):**
```text
Stopping and removing LXC 500...
 -> LXC 500 cleanly deprovisioned.
Stopping and removing LXC 501...
 -> LXC 501 cleanly deprovisioned.
```

---

## Repository Structure

```text
.
├── PrivateCloud.ipynb   # Google Colab orchestration & security auditing notebook
└── README.md            # Project overview, verified outputs, and replication guide
```

---

## Replication Tutorial

Follow these steps to reproduce the full pipeline against your own Proxmox VE host.

### Prerequisites
* A **Proxmox VE** host connected to your **Tailscale** Tailnet.
* An LXC container template downloaded in Proxmox under **local → CT Templates** (this project uses `alpine-3.24-default_20261105_amd64.tar.xz`).
* A **Google Colab** account.

### Step 1: Create a Proxmox API Token
1. In the Proxmox VE web UI, go to **Datacenter → Permissions → API Tokens** and click **Add**.
2. Set **User** to `root@pam`, **Token ID** to `colab-controller`, and uncheck **Privilege Separation** (or assign the `Administrator` role on path `/`).
3. Copy the generated **Token Secret** (UUID) immediately.

### Step 2: Generate an Ephemeral Tailscale Auth Key
1. Open the **Tailscale Admin Console → Settings → Keys**.
2. Click **Generate auth key...**, toggle **Reusable** ON and **Ephemeral** ON, and copy the `tskey-auth-...` key.

### Step 3: Add Credentials to Google Colab Secrets
1. Open `PrivateCloud.ipynb` in Google Colab.
2. Click the **Secrets (🔑)** icon on the left sidebar and add these five secrets with **Notebook access** toggled **ON**:
   * `TS_AUTHKEY` – Your ephemeral Tailscale auth key
   * `PVE_HOST` – Your Proxmox host's Tailscale IP (`100.x.y.z`)
   * `PVE_NODE` – Your Proxmox node name (e.g., `proxmox`)
   * `PVE_TOKEN_NAME` – Your Proxmox API Token ID (e.g., `colab-controller`)
   * `PVE_TOKEN_SECRET` – Your Proxmox API Token UUID secret

### Step 4: Run the Notebook Cells in Order
1. **Cell 1:** Installs `proxmoxer`, `requests[socks]`, `tabulate`, and Tailscale; launches `tailscaled` in userspace mode (`localhost:1055`); and routes Python traffic through the SOCKS5 proxy.
2. **Cell 2:** Authenticates to the Proxmox VE REST API and prints the Proxmox version and connected node name.
3. **Cell 3:** Update `STORAGE_POOL` and `TEMPLATE_PATH` if needed, then run to query resource pools, provision `LXC 500`, clone to `LXC 501`, and boot both containers.
4. **Cell 4:** Injects the test `0.0.0.0/0` SSH rule on `LXC 500`, outputs the Pass/Fail compliance table, and automatically disables the insecure firewall rule.
5. **Cell 5:** Stops and purges `LXC 500` and `LXC 501` to release all compute and storage resources back to the host.

---

## Security & Secrets Hygiene
No passwords, API token secrets, or Tailscale auth keys are hardcoded in the notebook. All credentials are injected at runtime via Google Colab Secrets (`google.colab.userdata`), and the Colab orchestration node joins the Tailnet as an ephemeral device that automatically expires upon disconnect.
