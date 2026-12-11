# Proxmox VE Zero-Trust DevSecOps Private Cloud

A multi-tenant, self-defending private cloud built on **Proxmox VE** featuring **Zero-Trust workload identity (SPIFFE/SPIRE)**, **short-lived secrets & internal PKI (OpenBao + GitHub OIDC)**, **eBPF kernel-level runtime enforcement (Cilium Tetragon)**, a **live Deep-Learning Autoencoder XAI-IDS**, a **weaponization-proof SOAR responder**, and **continuous NIST 800-53 Rev. 5 OSCAL 1.1.2 compliance**.

---

## Architecture Overview

| Layer | Technology | Function | NIST 800-53 Control |
| :--- | :--- | :--- | :--- |
| **Compute & Isolation** | Proxmox VE, Unprivileged LXC (`502`), SDN (`vnetA`) | Multi-tenant isolation (`10.10.1.0/24`) with default-deny firewalling | `AC-6`, `SC-7` |
| **Workload Identity** | SPIFFE / SPIRE (`proxmox.lab`) | Short-lived cryptographic mTLS SVIDs (`spiffe://proxmox.lab/tenant-a/app`) | `IA-3` |
| **Secrets & PKI** | OpenBao `v2.7.3` (Raft + GitHub OIDC) | Zero static CI/CD secrets; internal `proxmox.lab` Root CA (1h–24h certs) | `IA-5`, `SC-12` |
| **Kernel Enforcement** | Cilium Tetragon `v1.8.0` (eBPF) | Real-time `fd_install` kprobe hooking with kernel-level `SIGKILL` | `AC-3`, `SI-7` |
| **Explainable ML-IDS** | `OnlineAutoencoder-6-3-6` (`dl_xai_ids.py`) | Live `vnetA` traffic anomaly detection, online concept-drift retraining, and MSE XAI attribution | `SI-4` |
| **Automated Response** | SOAR Responder (`soar_responder.py`) | Automated Proxmox forensic snapshots with a 3-layer anti-weaponization circuit breaker | `IR-4` |
| **Continuous Compliance** | Live OSCAL 1.1.2 SSP (`generate_live_oscal_ssp.py`) | Queries live host services to emit machine-readable NIST 800-53 SSP JSON | `CA-7`, `PL-2` |

---

## Repository Structure

```text
.
├── scripts/
│   ├── dl_xai_ids.py                 # Live 6->3->6 Deep-Learning Autoencoder XAI-IDS
│   ├── soar_responder.py             # Weaponization-proof SOAR & forensic snapshot daemon
│   └── generate_live_oscal_ssp.py    # Live NIST 800-53 Rev. 5 OSCAL 1.1.2 SSP generator
├── policies/
│   ├── tetragon/
│   │   └── enforce-secret-block.yaml # eBPF kprobe TracingPolicy (SIGKILL enforcement)
│   └── openbao/
│       └── openbao.hcl               # OpenBao Raft storage & listener configuration
└── .github/workflows/                # CI/CD IaC scanning, Tailscale OAuth, and SLSA L3
```

---

## Prerequisites

* **Proxmox VE** host with Linux kernel BTF enabled (`/sys/kernel/btf/vmlinux`)
* **Unprivileged LXC Container (`502`)** attached to Proxmox SDN bridge `vnetA` with `firewall=1`
* **SPIRE Server & Agent** active for trust domain `proxmox.lab`
* **Python 3** and `tcpdump` installed on the Proxmox host
* **Tailscale OAuth Client** (non-expiring) configured in GitHub Repository Secrets (`TS_OAUTH_CLIENT_ID`, `TS_OAUTH_SECRET`) for CI/CD connectivity

---

## Replication Guide

Run all host setup commands as `root` on the **Proxmox VE host** after cloning this repository.

### Phase 1: Deploy the Live Deep-Learning Autoencoder XAI-IDS

The `6 → 3 → 6` online Autoencoder monitors `vnetA` in 5-second windows, trains on baseline traffic (250 epochs), adapts to benign concept drift (`lr = 0.01`), freezes weights during anomalies, and logs per-feature squared reconstruction-error XAI to `/var/log/xai-ids-alerts.jsonl`.

```bash
mkdir -p /opt/xai-ids
cp scripts/dl_xai_ids.py /opt/xai-ids/dl_xai_ids.py
chmod +x /opt/xai-ids/dl_xai_ids.py

cat << 'EOF' > /etc/systemd/system/xai-ids-vneta.service
[Unit]
Description=Live Deep-Learning Autoencoder XAI-IDS (vnetA)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 -u /opt/xai-ids/dl_xai_ids.py
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now xai-ids-vneta.service
systemctl is-active xai-ids-vneta.service
```

---

### Phase 2: Deploy the Weaponization-Proof SOAR Responder

The SOAR daemon tails `/var/log/xai-ids-alerts.jsonl` and triggers automated Proxmox LXC forensic snapshots (`pct snapshot 502 soar-<timestamp>`). To prevent attackers from weaponizing automation into a storage or availability DoS, it enforces a **3-layer circuit breaker**:
1. **Cooldown Gate:** 60-second suppression between actions.
2. **Hourly Trip Limit:** Trips to `OPEN` (alert-only) after 3 automated actions/hour.
3. **Snapshot Storage Cap:** Caps automated snapshots at 3 (`MAX_SOAR_SNAPSHOTS = 3`).

```bash
cp scripts/soar_responder.py /opt/xai-ids/soar_responder.py
chmod +x /opt/xai-ids/soar_responder.py

cat << 'EOF' > /etc/systemd/system/soar-responder.service
[Unit]
Description=Weaponization-Proof SOAR Responder (LXC 502)
After=xai-ids-vneta.service
Wants=xai-ids-vneta.service

[Service]
Type=simple
ExecStart=/usr/bin/python3 -u /opt/xai-ids/soar_responder.py
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now soar-responder.service
systemctl is-active soar-responder.service
```

---

### Phase 3: Enable eBPF Kernel-Level Runtime Enforcement (Tetragon)

Install Cilium Tetragon `v1.8.0` and load the `fd_install` `TracingPolicy` to enforce kernel-level `SIGKILL` against unauthorized access to protected paths inside `LXC 502`.

```bash
# Verify kernel BTF support
ls -lh /sys/kernel/btf/vmlinux

# Install Tetragon v1.8.0
cd /tmp
curl -LO [https://github.com/cilium/tetragon/releases/download/v1.8.0/tetragon-v1.8.0-amd64.tar.gz](https://github.com/cilium/tetragon/releases/download/v1.8.0/tetragon-v1.8.0-amd64.tar.gz)
tar -xvf tetragon-v1.8.0-amd64.tar.gz
cd tetragon-v1.8.0-amd64
./install.sh

# Deploy TracingPolicy
mkdir -p /etc/tetragon/tetragon.tp.d
cp /path/to/repo/policies/tetragon/enforce-secret-block.yaml /etc/tetragon/tetragon.tp.d/

systemctl restart tetragon.service
systemctl is-active tetragon.service
```

---

### Phase 4: Deploy OpenBao (GitHub OIDC + Internal PKI)

Deploy OpenBao `v2.7.3` with Raft storage, configure GitHub Actions JWT/OIDC authentication (zero static CI/CD tokens), and initialize an internal `proxmox.lab` Root CA.

```bash
# 1. Install OpenBao v2.7.3
cd /tmp
curl -sSLO [https://github.com/openbao/openbao/releases/download/v2.7.3/openbao_2.7.3_linux_amd64.tar.gz](https://github.com/openbao/openbao/releases/download/v2.7.3/openbao_2.7.3_linux_amd64.tar.gz)
tar -xzf openbao_2.7.3_linux_amd64.tar.gz
mv bao /usr/local/bin/bao
chmod +x /usr/local/bin/bao

# 2. Configure systemd service
mkdir -p /etc/openbao /opt/openbao/data
chmod 700 /opt/openbao/data
cp /path/to/repo/policies/openbao/openbao.hcl /etc/openbao/openbao.hcl

cat << 'EOF' > /etc/systemd/system/openbao.service
[Unit]
Description=OpenBao Zero-Trust Secrets & PKI Engine
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/bao server -config=/etc/openbao/openbao.hcl
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now openbao.service
```

Initialize, unseal, and configure OIDC + PKI *(never commit `/root/.openbao-init.json`)*:

```bash
export BAO_ADDR="[http://127.0.0.1:8200](http://127.0.0.1:8200)"

bao operator init -key-shares=1 -key-threshold=1 -format=json > /root/.openbao-init.json
chmod 600 /root/.openbao-init.json

UNSEAL_KEY=$(python3 -c "import json; print(json.load(open('/root/.openbao-init.json'))['unseal_keys_b64'][0])")
export BAO_TOKEN=$(python3 -c "import json; print(json.load(open('/root/.openbao-init.json'))['root_token'])")
bao operator unseal "$UNSEAL_KEY"

# Enable GitHub Actions OIDC/JWT Auth
bao auth enable jwt
bao write auth/jwt/config \
  oidc_discovery_url="[https://token.actions.githubusercontent.com](https://token.actions.githubusercontent.com)" \
  bound_issuer="[https://token.actions.githubusercontent.com](https://token.actions.githubusercontent.com)"

bao policy write github-ci - << 'EOF'
path "secret/data/proxmox/*" { capabilities = ["read"] }
path "pki/issue/proxmox-lab" { capabilities = ["create", "update"] }
EOF

bao write auth/jwt/role/github-actions \
  role_type="jwt" \
  user_claim="actor" \
  bound_audiences="[https://github.com/NitroStOrM7](https://github.com/NitroStOrM7)" \
  bound_claims='{"repository":"NitroStOrM7/proxmox-devsecops-private-cloud"}' \
  policies="github-ci" \
  ttl="5m"

# Enable Internal PKI Root CA
bao secrets enable pki
bao secrets tune -max-lease-ttl=8760h pki
bao write pki/root/generate/internal common_name="proxmox.lab Root CA" ttl=8760h
bao write pki/roles/proxmox-lab allowed_domains="proxmox.lab" allow_subdomains=true max_ttl="24h"
```

---

### Phase 5: Generate Live NIST 800-53 OSCAL 1.1.2 SSP

```bash
cp scripts/generate_live_oscal_ssp.py /opt/xai-ids/generate_live_oscal_ssp.py
chmod +x /opt/xai-ids/generate_live_oscal_ssp.py
python3 /opt/xai-ids/generate_live_oscal_ssp.py
```

Outputs live runtime compliance evidence to `/var/log/proxmox-oscal-ssp.json`.

---

## End-to-End Verification & Proof

### 1. Live Autoencoder XAI-IDS + SOAR Forensic Snapshot + Circuit Breaker
Wait 18 seconds after starting `xai-ids-vneta.service` for Autoencoder warm-up, then run a 60-port scan against `LXC 502`:

```bash
TARGET_IP=$(pct exec 502 -- ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1)
for p in $(seq 100 160); do (timeout 1 bash -c "echo >/dev/tcp/$TARGET_IP/$p") >/dev/null 2>&1 & done; wait
sleep 6

tail -n 1 /var/log/xai-ids-alerts.jsonl
tail -n 2 /var/log/soar-audit.jsonl
pct listsnapshot 502
```
* **Verified Result:** `OnlineAutoencoder-6-3-6` flags the scan (`mse: 0.110639`, `anomaly_score: 616.47`), attributes `unique_dst_ports` (`56.8%`), `syn_ratio` (`20.3%`), and `pkt_count` (`14.0%`), triggers `FORENSIC_RESPONSE_EXECUTED` (`pct_snapshot:soar-...`), and suppresses repeat floods with `SUPPRESSED_COOLDOWN`.

### 2. eBPF Kernel-Level `SIGKILL` Enforcement
```bash
pct exec 502 -- sh -c 'cat /tmp/ebpf-protected-secret || touch /tmp/ebpf-protected-secret'
echo "Exit code: $?"
```
* **Verified Result:** Kernel intercepts `fd_install` and terminates the process immediately (`Exit code: 137`).

### 3. OpenBao Short-Lived X.509 Certificate Issuance
```bash
bao write pki/issue/proxmox-lab common_name="lxc-502.proxmox.lab" ttl="1h"
```
* **Verified Result:** Issues a live 1-hour certificate signed by `proxmox.lab Root CA`.

### 4. Continuous NIST 800-53 OSCAL 1.1.2 Compliance
```bash
python3 /opt/xai-ids/generate_live_oscal_ssp.py
```
* **Verified Result:** All 5 controls (`AC-6`, `SC-7`, `IA-3`, `SI-4`, `IR-4`) report `IMPLEMENTED` with live runtime evidence written to `/var/log/proxmox-oscal-ssp.json`.
