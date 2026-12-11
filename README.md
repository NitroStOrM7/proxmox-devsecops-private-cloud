# Proxmox VE Zero-Trust DevSecOps Private Cloud

An end-to-end, production-style **DevSecOps private cloud** built on **Proxmox VE 9.2.10**. It combines declarative Infrastructure-as-Code (**OpenTofu** + **Neon PostgreSQL** remote state), zero-exposure CI/CD over **Tailscale**, shift-left Policy-as-Code (**Checkov** + **NIST OSCAL 1.1.2**), **SLSA Build Level 3** supply-chain provenance with pre-deploy cryptographic verification, **SPIFFE/SPIRE** mutual-TLS workload identity, automated runtime defense (firewall drift remediation, forensic snapshotting, reactive auto-scaling), and a persistent **Explainable ML Intrusion Detection System (XAI-IDS)** on the tenant SDN bridge.

---

## Architecture & Capabilities

| Layer | Implementation | Security / Engineering Outcome |
| :--- | :--- | :--- |
| **Multi-Tenant Isolation** | Proxmox SDN (`vnetA`, `10.10.1.0/24`) + Pool RBAC (`tenant-a@pve`) | Strict tenant isolation with zero host-level visibility or cross-tenant L2 access |
| **IaC & Remote State** | OpenTofu (`terraform/main.tf`) + Neon PostgreSQL backend | Declarative provisioning with state locking and auto-scale drift protection (`ignore_changes`) |
| **Zero-Exposure CI/CD** | GitHub Actions + Tailscale ephemeral runner join | Deploys and hardens private Proxmox nodes with zero public ports exposed |
| **Shift-Left Policy-as-Code** | Gitleaks, `tofu validate`, `ansible-lint`, custom Checkov (`CKV_PROXMOX_1/2`) | Fails closed on PRs violating least privilege (`AC-6`) or network isolation (`SC-7`) |
| **Continuous Compliance** | `scripts/checkov_to_oscal.py` → NIST OSCAL 1.1.2 JSON | Emits machine-readable `assessment-results` artifacts on every pipeline run |
| **Supply-Chain Security** | Reusable workflow (`slsa-attest.yml`) + `gh attestation verify` | Signs IaC bundles at **SLSA Build L3** and cryptographically verifies before deploy |
| **Workload Identity** | SPIFFE / SPIRE `v1.11.2` (`spiffe://proxmox.lab`) + `systemd` | Auto-rotating 1-hour X.509 SVIDs and enforced mTLS with zero static secrets |
| **Runtime Defense** | Ansible hardening + drift remediation + forensic snapshots | Automatically neutralizes unauthorized firewall changes and preserves forensic state |
| **Behavioral IDS (XAI)** | Python 3 + `tcpdump` sensor (`xai-ids-vneta.service`) | Scores live `vnetA` traffic windows and logs feature-level anomaly attributions to JSONL |

---

## Repository Structure

```text
.
├── .github/
│   └── workflows/
│       ├── devsecops.yml          # Main CI/CD: Lint, Checkov, OSCAL, SLSA Verify, Deploy
│       └── slsa-attest.yml        # Isolated reusable workflow for SLSA L3 signing
├── terraform/
│   └── main.tf                    # OpenTofu config (Neon PG backend + LXC 502)
├── ansible/
│   └── harden_tenant.yml          # Baseline tenant firewall rules & hardening
├── policies/
│   ├── proxmox_unprivileged.py    # CKV_PROXMOX_1 (NIST AC-6: enforce unprivileged LXC)
│   └── proxmox_firewall.py        # CKV_PROXMOX_2 (NIST SC-7: enforce firewall enabled)
├── scripts/
│   └── checkov_to_oscal.py        # Converts Checkov JSON to NIST OSCAL 1.1.2 JSON
└── README.md
```

---

## Prerequisites

1. **Proxmox VE Host** (tested on Proxmox VE `9.2.10`) with an Alpine Linux LXC template downloaded.
2. **Tailscale Account** with an ephemeral/reusable Auth Key (`TS_AUTHKEY`) and Tailscale installed on the Proxmox host.
3. **Neon PostgreSQL Database** (free tier) for OpenTofu remote state storage.
4. **Public GitHub Repository** (required for GitHub Artifact Attestations on Free/Pro plans).

---

## Full Replication Guide

### Phase 1: Proxmox VE Host Setup (Tailscale, SDN, RBAC & API Token)

1. **Install Tailscale on Proxmox Host** (run in Proxmox `>_ Shell`):
   ```bash
   curl -fsSL [https://tailscale.com/install.sh](https://tailscale.com/install.sh) | sh
   tailscale up
   tailscale ip -4   # Save this IP as PVE_HOST
   ```
2. **Create Isolated Tenant SDN (`vnetA`)**:
   * In Proxmox Web UI: **Datacenter → SDN → Zones → Add → Simple** (ID: `tenantZ`).
   * **SDN → VNets → Create**: Name `vnetA`, Zone `tenantZ`.
   * **SDN → VNets → `vnetA` → Subnets → Create**: Subnet `10.10.1.0/24`, Gateway `10.10.1.1`, enable **SNAT**.
   * Click **SDN → Apply**.
3. **Create Scoped Tenant RBAC**:
   * **Datacenter → Permissions → Pools → Create**: ID `tenant-a`.
   * **Datacenter → Permissions → Users → Add**: Username `tenant-a`, Realm `pve`.
   * **Datacenter → Permissions → Add → User Permission**: Path `/pool/tenant-a`, User `tenant-a@pve`, Role `PVEVMUser`.
4. **Create Proxmox API Token**:
   * **Datacenter → Permissions → API Tokens → Add**: User `root@pam`, Token ID `devsecops`, uncheck **Privilege Separation**.
   * Save the Token ID (`PVE_TOKEN_NAME`) and Secret (`PVE_TOKEN_SECRET`).

---

### Phase 2: Configure GitHub Secrets & Trigger CI/CD

Add the following **Repository Secrets** under **Settings → Secrets and variables → Actions**:

| Secret Name | Value |
| :--- | :--- |
| `PVE_HOST` | Proxmox host Tailscale IPv4 address |
| `PVE_NODE` | Proxmox node name (e.g., `proxmox` or `pve`) |
| `PVE_TOKEN_NAME` | API Token ID (e.g., `devsecops`) |
| `PVE_TOKEN_SECRET` | API Token Secret UUID |
| `TS_AUTHKEY` | Tailscale Auth Key for GitHub Actions runners |
| `TF_STATE_PG_CONN_STR` | Neon PostgreSQL connection string (`postgres://...`) |

Push to `main` (or trigger **Actions → Proxmox DevSecOps Pipeline → Run workflow**):
1. **`security-gates`** runs Gitleaks, `tofu fmt/validate`, `ansible-lint`, custom Checkov policies (`CKV_PROXMOX_1`, `CKV_PROXMOX_2`), generates `oscal-assessment-results.json`, and packages `proxmox-iac-bundle.tar.gz`.
2. **`slsa-provenance`** invokes `.github/workflows/slsa-attest.yml` to mint a signed **SLSA Build Level 3** provenance attestation via `actions/attest-build-provenance@v2`.
3. **`deploy-and-harden`** downloads `proxmox-iac-bundle.tar.gz`, verifies its cryptographic signature via `gh attestation verify`, joins Tailscale, applies OpenTofu (`LXC 502`), and runs `ansible/harden_tenant.yml`.

*(Optional: Test the Policy-as-Code gate by opening a PR that sets `unprivileged = false` in `terraform/main.tf`—`CKV_PROXMOX_1` will block deployment while still uploading the NIST OSCAL 1.1.2 artifact.)*

---

### Phase 3: Deploy SPIFFE / SPIRE Workload Identity (`v1.11.2`)

Run all commands below in your **Proxmox VE Host Shell**.

#### 1. Install & Configure `spire-server`
```bash
SPIRE_VER="1.11.2"
curl -sSL "[https://github.com/spiffe/spire/releases/download/v$](https://github.com/spiffe/spire/releases/download/v$){SPIRE_VER}/spire-${SPIRE_VER}-linux-amd64-musl.tar.gz" -o /tmp/spire.tar.gz
tar -xzf /tmp/spire.tar.gz -C /opt/
ln -sfn "/opt/spire-${SPIRE_VER}" /opt/spire

cat << 'EOF' > /opt/spire/conf/server/lab-server.conf
server {
    bind_address = "0.0.0.0"
    bind_port = "8081"
    trust_domain = "proxmox.lab"
    data_dir = "/opt/spire/data/server"
    log_level = "INFO"
}

plugins {
    DataStore "sql" {
        plugin_data {
            database_type = "sqlite3"
            connection_string = "/opt/spire/data/server/datastore.sqlite3"
        }
    }
    NodeAttestor "join_token" {
        plugin_data {}
    }
    KeyManager "disk" {
        plugin_data {
            keys_path = "/opt/spire/data/server/keys.json"
        }
    }
}
EOF

mkdir -p /opt/spire/data/server
```

#### 2. Push `spire-agent` into `LXC 502` & Bootstrap Node Attestation
```bash
cat << 'EOF' > /etc/systemd/system/spire-server.service
[Unit]
Description=SPIRE Server (proxmox.lab)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/opt/spire/bin/spire-server run -config /opt/spire/conf/server/lab-server.conf
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now spire-server.service
sleep 2
/opt/spire/bin/spire-server healthcheck

# Export trust bundle and mint one-time join token
/opt/spire/bin/spire-server bundle show -format pem > /tmp/spire-bundle.pem
TOKEN=$(/opt/spire/bin/spire-server token generate -spiffeID spiffe://proxmox.lab/node/lxc-502 | awk '{print $2}')

# Push binary and config into LXC 502
pct exec 502 -- mkdir -p /opt/spire/bin /opt/spire/conf /opt/spire/data /tmp/spire-agent/public
pct push 502 /opt/spire/bin/spire-agent /opt/spire/bin/spire-agent
pct push 502 /tmp/spire-bundle.pem /opt/spire/conf/bundle.pem
pct exec 502 -- chmod +x /opt/spire/bin/spire-agent

pct exec 502 -- sh -c 'cat << EOF > /opt/spire/conf/agent.conf
agent {
    data_dir = "/opt/spire/data"
    log_level = "INFO"
    server_address = "10.10.1.1"
    server_port = "8081"
    socket_path = "/tmp/spire-agent/public/api.sock"
    trust_bundle_path = "/opt/spire/conf/bundle.pem"
    trust_domain = "proxmox.lab"
}

plugins {
    NodeAttestor "join_token" { plugin_data {} }
    KeyManager "disk" { plugin_data { directory = "/opt/spire/data" } }
    WorkloadAttestor "unix" { plugin_data {} }
}
EOF'

# Run one-time bootstrap attestation (saves node SVID to /opt/spire/data)
pct exec 502 -- timeout 5 /opt/spire/bin/spire-agent run -config /opt/spire/conf/agent.conf -joinToken "$TOKEN" || true
```

#### 3. Enable Persistent `systemd` Service for `spire-agent` & Register Workload
```bash
cat << 'EOF' > /etc/systemd/system/spire-agent-502.service
[Unit]
Description=SPIRE Agent for LXC 502
After=spire-server.service pve-container@502.service
Requires=spire-server.service

[Service]
Type=simple
ExecStart=/usr/sbin/pct exec 502 -- /opt/spire/bin/spire-agent run -config /opt/spire/conf/agent.conf
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now spire-agent-502.service
sleep 3

# Register workload identity for LXC 502
/opt/spire/bin/spire-server entry create \
  -parentID spiffe://proxmox.lab/node/lxc-502 \
  -spiffeID spiffe://proxmox.lab/tenant-a/app \
  -selector unix:uid:0
```

---

### Phase 4: End-to-End Verification (SLSA, SVID & mTLS)

#### 1. Verify SLSA L3 Attestation Locally
```bash
gh attestation verify proxmox-iac-bundle.tar.gz \
  --owner <your-github-username> \
  --signer-workflow <your-github-username>/<your-repo>/.github/workflows/slsa-attest.yml
```

#### 2. Verify Live X.509 SVID Issuance
```bash
pct exec 502 -- /opt/spire/bin/spire-agent api fetch x509 -socketPath /tmp/spire-agent/public/api.sock
```
Expected output: `SPIFFE ID: spiffe://proxmox.lab/tenant-a/app` with a 1-hour auto-rotating TTL.

#### 3. Verify Fail-Closed Mutual TLS (mTLS) Enforcement
```bash
pct exec 502 -- mkdir -p /tmp/svid
pct exec 502 -- /opt/spire/bin/spire-agent api fetch x509 -socketPath /tmp/spire-agent/public/api.sock -write /tmp/svid

mkdir -p /tmp/svid-502
pct pull 502 /tmp/svid/svid.0.pem /tmp/svid-502/svid.0.pem
pct pull 502 /tmp/svid/svid.0.key /tmp/svid-502/svid.0.key
pct pull 502 /tmp/svid/bundle.0.pem /tmp/svid-502/bundle.0.pem

openssl s_server -accept 127.0.0.1:8443 \
  -cert /tmp/svid-502/svid.0.pem -key /tmp/svid-502/svid.0.key \
  -CAfile /tmp/svid-502/bundle.0.pem -Verify 1 -quiet >/dev/null 2>&1 &
SRV_PID=$!
sleep 1

# Valid SVID -> Expect: Verify return code: 0 (ok)
echo "Q" | openssl s_client -connect 127.0.0.1:8443 \
  -cert /tmp/svid-502/svid.0.pem -key /tmp/svid-502/svid.0.key \
  -CAfile /tmp/svid-502/bundle.0.pem 2>/dev/null | grep -E "Verify return code|subject=|issuer="

# Missing SVID -> Expect: tlsv13 alert certificate required (SSL alert 116)
echo "Q" | openssl s_client -connect 127.0.0.1:8443 \
  -CAfile /tmp/svid-502/bundle.0.pem 2>&1 | grep -iE "alert|handshake" | head -n 3

kill $SRV_PID 2>/dev/null || true
```

---

### Phase 5: Explainable ML Intrusion Detection (XAI-IDS) on `vnetA`

To close the gap between static firewall drift checks and behavioral threats, `/opt/xai-ids/vneta_ids.py` monitors live traffic on the `vnetA` SDN bridge in 5-second windows, learns a baseline distribution, computes standardized per-feature reconstruction errors (`pkt_count`, `byte_vol`, `avg_pkt_len`, `unique_dst_ports`, `syn_ratio`), and logs structured JSONL alerts to `/var/log/xai-ids-alerts.jsonl`.

#### 1. Deploy the Sensor & Enable `systemd` Service
Run in your **Proxmox VE Host Shell**:
```bash
mkdir -p /opt/xai-ids

cat << 'EOF' > /opt/xai-ids/vneta_ids.py
#!/usr/bin/env python3
import subprocess, time, math, json, re, sys

IFACE = sys.argv[1] if len(sys.argv) > 1 else "vnetA"
WINDOW_SEC = 5
BASELINE_WINDOWS = 3
THRESHOLD = 30.0
FEATURES = ["pkt_count", "byte_vol", "avg_pkt_len", "unique_dst_ports", "syn_ratio"]

def parse_line(line):
    length_m = re.search(r"length (\d+)", line)
    pkt_len = int(length_m.group(1)) if length_m else 64
    is_syn = 1 if "Flags [S]" in line else 0
    port_m = re.search(r"> [0-9a-fA-F.:]+\.(\d+):", line)
    dst_port = port_m.group(1) if port_m else "0"
    return pkt_len, is_syn, dst_port

def compute_features(pkts):
    n = len(pkts)
    if n == 0:
        return [0.0, 0.0, 0.0, 0.0, 0.0]
    total_bytes = sum(p[0] for p in pkts)
    avg_len = total_bytes / n
    uniq_ports = len(set(p[2] for p in pkts))
    syn_ratio = sum(p[1] for p in pkts) / n
    return [float(n), float(total_bytes), avg_len, float(uniq_ports), syn_ratio]

proc = subprocess.Popen(
    ["tcpdump", "-i", IFACE, "-l", "-n", "-q", "-tt"],
    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1
)

baseline, mean, std = [], None, None
window_start, pkts = time.time(), []

try:
    for line in proc.stdout:
        pkts.append(parse_line(line))
        now = time.time()
        if now - window_start >= WINDOW_SEC:
            vec = compute_features(pkts)
            pkts, window_start = [], now

            if len(baseline) < BASELINE_WINDOWS:
                baseline.append(vec)
                if len(baseline) == BASELINE_WINDOWS:
                    mean = [sum(r[i] for r in baseline)/BASELINE_WINDOWS for i in range(len(FEATURES))]
                    std = [max(math.sqrt(sum((r[i]-mean[i])**2 for r in baseline)/BASELINE_WINDOWS), 1.0) for i in range(len(FEATURES))]
                continue

            errors = [abs(vec[i] - mean[i]) / std[i] for i in range(len(FEATURES))]
            score = math.sqrt(sum(e**2 for e in errors))
            total_err = sum(errors) or 1.0
            attributions = sorted(
                [(FEATURES[i], round((errors[i] / total_err) * 100, 1), round(vec[i], 2)) for i in range(len(FEATURES))],
                key=lambda x: x[1], reverse=True
            )

            if score >= THRESHOLD:
                alert = {
                    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "interface": IFACE,
                    "anomaly_score": round(score, 2),
                    "threshold": THRESHOLD,
                    "top_xai_features": [{"feature": f, "contribution_pct": pct, "observed": val} for f, pct, val in attributions[:3]]
                }
                with open("/var/log/xai-ids-alerts.jsonl", "a") as f:
                    f.write(json.dumps(alert) + "\n")
except KeyboardInterrupt:
    proc.terminate()
EOF

chmod +x /opt/xai-ids/vneta_ids.py

cat << 'EOF' > /etc/systemd/system/xai-ids-vneta.service
[Unit]
Description=Explainable ML Intrusion Detection Sensor (vnetA)
After=network-online.target spire-agent-502.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 -u /opt/xai-ids/vneta_ids.py vnetA
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now xai-ids-vneta.service
systemctl is-active xai-ids-vneta.service
```

#### 2. Simulate a Port Scan & Inspect Forensic XAI Alert
```bash
TARGET_IP=$(pct exec 502 -- ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1)
for p in $(seq 20 80); do (timeout 1 bash -c "echo >/dev/tcp/$TARGET_IP/$p") >/dev/null 2>&1 & done; wait
sleep 6
tail -n 1 /var/log/xai-ids-alerts.jsonl
```

---

## Troubleshooting Notes

* **Checkov `pyOpenSSL` conflict on Ubuntu GitHub Runners:** Always install Checkov inside an isolated virtual environment (`/tmp/checkov-venv`) rather than globally via `pip`.
* **Auto-Scaling vs. OpenTofu Drift:** `terraform/main.tf` includes `lifecycle { ignore_changes = [cpu, memory] }` so reactive compute scaling does not get overwritten on subsequent CI/CD runs.
* **SPIRE Agent Persistence in Minimal Alpine LXC:** Running `spire-agent` via a host-managed `systemd` unit (`ExecStart=/usr/sbin/pct exec 502 -- ...`) avoids background process termination when `pct exec` exits and guarantees automatic restart on reboot.
* **XAI-IDS Baseline Sensitivity:** Setting `THRESHOLD = 30.0` prevents normal SPIRE keepalive traffic (`score ~5–22`) from triggering false positives while reliably catching port scans (`score > 290`).
* **SPIRE Agent Persistence in Minimal Alpine LXC:** Running `spire-agent` via a host-managed `systemd` unit (`ExecStart=/usr/sbin/pct exec 502 -- ...`) avoids background process termination when `pct exec` exits and guarantees automatic restart on reboot.
