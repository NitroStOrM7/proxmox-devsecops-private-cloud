# Proxmox VE Zero-Trust DevSecOps Private Cloud

A multi-tenant, self-defending private cloud built on **Proxmox VE** combining Infrastructure as Code (**OpenTofu + Neon PostgreSQL**), automated hardening (**Ansible**), supply-chain security (**GitHub Actions + Checkov + SLSA Level 3 + Tailscale OAuth**), Zero-Trust identity (**SPIFFE/SPIRE mTLS** + **OpenBao OIDC/PKI**), kernel-level eBPF enforcement (**Cilium Tetragon**), an **anti-poisoning Deep-Learning Autoencoder XAI-IDS**, a **Zero-Hallucination XAI-to-eBPF Policy Synthesizer**, a **weaponization-proof SOAR responder**, and **continuous NIST 800-53 Rev. 5 OSCAL 1.1.2 compliance**.

---

## Full Architecture Overview

| Layer | Technology | Function | NIST 800-53 Control |
| :--- | :--- | :--- | :--- |
| **IaC & Remote State** | OpenTofu (`main.tf`) + Neon PostgreSQL | Declarative provisioning of unprivileged LXC `502` with remote state locking | `CM-2`, `CM-3` |
| **CI/CD & Supply Chain** | GitHub Actions, Checkov, SLSA L3, Tailscale OAuth | Fail-closed IaC security gating, signed build provenance, zero-expiring OAuth tunnel | `SA-11`, `SR-3` |
| **Network & Compute** | Proxmox VE, SDN (`vnetA`), Unprivileged LXC `502` | Multi-tenant subnet isolation (`10.10.1.0/24`) with default-deny firewalling | `AC-6`, `SC-7` |
| **Hardening & Baseline** | Ansible (`harden_tenant.yml`) + `pct snapshot` | Automated OS hardening and immutable `hardened-baseline` snapshot | `CM-6` |
| **Workload Identity** | SPIFFE / SPIRE `v1.11.2` (`proxmox.lab`) | Cryptographic mTLS workload SVIDs (`spiffe://proxmox.lab/tenant-a/app`) | `IA-3`, `SC-8` |
| **Secrets & Internal PKI** | OpenBao `v2.7.3` (Raft + GitHub OIDC) | Zero static CI/CD secrets; internal `proxmox.lab` Root CA (1h–24h certs) | `IA-5`, `SC-12` |
| **Kernel Enforcement** | Cilium Tetragon `v1.8.0` (eBPF) | Real-time `fd_install` and `tcp_connect` kprobe hooking with kernel-level `SIGKILL` | `AC-3`, `SI-7` |
| **Explainable ML-IDS** | `OnlineAutoencoder-6-3-6` (`dl_xai_ids.py`) | Live `vnetA` anomaly detection, MSE XAI, safe-margin gate (`< 12.0`), and `±0.15` golden weight clamp | `SI-4` |
| **XAI-to-eBPF Synthesis** | Policy Synthesizer v3 (`xai_ebpf_synthesizer.py`) | Zero-LLM deterministic `tcp_connect` containment scoped by NetNS, CIDR, and SPIRE allowlist with 45s TTL rollback | `SC-7`, `IR-4` |
| **Automated Response** | SOAR Responder (`soar_responder.py`) | Automated Proxmox forensic snapshots with a 3-layer anti-weaponization circuit breaker | `IR-4` |
| **Continuous Compliance** | Live OSCAL 1.1.2 SSP (`generate_live_oscal_ssp.py`) | Queries live host services to emit machine-readable NIST 800-53 SSP JSON | `CA-7`, `PL-2` |

---

## Repository Structure

```text
.
├── .github/
│   └── workflows/
│       └── devsecops.yml              # Checkov gate, Tailscale OAuth, OpenTofu, Ansible, SLSA L3
├── terraform/
│   └── main.tf                        # OpenTofu Proxmox LXC 502 + Neon PostgreSQL backend
├── ansible/
│   └── harden_tenant.yml              # Automated tenant hardening & baseline verification
├── scripts/
│   ├── dl_xai_ids.py                  # Live 6->3->6 Deep-Learning Autoencoder XAI-IDS (anti-poisoning guarded)
│   ├── xai_ebpf_synthesizer.py        # v3 Zero-Hallucination XAI-to-eBPF Synthesizer (auto-TTL rollback)
│   ├── soar_responder.py              # Weaponization-proof SOAR & forensic snapshot daemon
│   └── generate_live_oscal_ssp.py     # Live NIST 800-53 Rev. 5 OSCAL 1.1.2 SSP generator
└── policies/
    ├── tetragon/
    │   └── enforce-secret-block.yaml  # eBPF kprobe TracingPolicy (SIGKILL enforcement)
    └── openbao/
        └── openbao.hcl                # OpenBao Raft storage & listener configuration
```

---

## Prerequisites

1. **Proxmox VE Host** (Linux kernel with BTF enabled at `/sys/kernel/btf/vmlinux`, Python 3, `tcpdump`, `curl`, `tar`, `git`).
2. **Proxmox API Token** (`PVE_TOKEN_ID` and `PVE_TOKEN_SECRET` with *Expire* left blank for permanent access).
3. **Neon PostgreSQL Database** (free tier) for OpenTofu remote state (`PG_CONN_STR`).
4. **Tailscale Account** with Tailscale installed on the Proxmox host and a non-expiring **OAuth Client** (`Devices Core: Write`, tag `tag:ci`).
5. **GitHub Repository Secrets:**
   - `PVE_API_URL`, `PVE_TOKEN_ID`, `PVE_TOKEN_SECRET`
   - `PG_CONN_STR`
   - `TS_OAUTH_CLIENT_ID`, `TS_OAUTH_SECRET`

---

## Full End-to-End Replication Guide

### Phase 1: Proxmox VE SDN (`vnetA`) & Firewall Setup

Configure an isolated multi-tenant Software-Defined Network (SDN) zone on the Proxmox host:

1. In the Proxmox Web UI, navigate to **Datacenter → SDN → Zones → Add → Simple** and create zone `tenantZ`.
2. Navigate to **Datacenter → SDN → VNets → Create**:
   - **Name:** `vnetA`
   - **Zone:** `tenantZ`
3. Select `vnetA` → **Subnets → Create**:
   - **Subnet:** `10.10.1.0/24`
   - **Gateway:** `10.10.1.1`
   - **SNAT:** Enabled
4. Navigate to **Datacenter → SDN** and click **Apply**.
5. Enable the **Datacenter Firewall** (**Datacenter → Firewall → Options → Firewall: Yes**).

---

### Phase 2: Infrastructure as Code (OpenTofu + Neon) & CI/CD Pipeline

1. **Provisioning (`terraform/main.tf`):** Defines unprivileged LXC `502` (Alpine/Debian template) attached to `bridge = "vnetA"`, `firewall = true`, `unprivileged = true`, storing state in Neon PostgreSQL (`backend "pg"`).
2. **Tailscale OAuth in `.github/workflows/devsecops.yml`:** Uses non-expiring OAuth credentials so the pipeline requires zero token rotation:

```yaml
- name: Connect to Tailscale
  uses: tailscale/github-action@v3
  with:
    oauth-client-id: ${{ secrets.TS_OAUTH_CLIENT_ID }}
    oauth-secret: ${{ secrets.TS_OAUTH_SECRET }}
    tags: tag:ci
```

3. **Pipeline Flow:**
   - **Checkov** scans `terraform/` (fail-closed: blocks PRs with misconfigurations).
   - **OpenTofu** runs `init`, `plan`, and `apply` against Proxmox over Tailscale.
   - **Ansible** runs `ansible/harden_tenant.yml` to harden LXC `502` and creates the clean baseline snapshot:
     ```bash
     pct snapshot 502 hardened-baseline --description "Automated post-hardening baseline via GitHub Actions"
     ```
   - **SLSA Level 3** reusable workflow generates signed build provenance for release artifacts.

---

### Phase 3: Zero-Trust Workload Identity (SPIFFE / SPIRE `v1.11.2`)

Install SPIRE on the Proxmox host and attest `LXC 502` under trust domain `proxmox.lab`:

```bash
# 1. Install SPIRE v1.11.2
mkdir -p /opt/spire
cd /tmp
curl -sSLO [https://github.com/spiffe/spire/releases/download/v1.11.2/spire-1.1.2-linux-amd64-musl.tar.gz](https://github.com/spiffe/spire/releases/download/v1.11.2/spire-1.1.2-linux-amd64-musl.tar.gz)
tar -xzf spire-1.1.2-linux-amd64-musl.tar.gz
cp -r spire-1.1.2/* /opt/spire/

# 2. Start spire-server.service (trust_domain = "proxmox.lab") and verify
systemctl enable --now spire-server.service
systemctl is-active spire-server.service

# 3. Mint a join token for LXC 502 and register workload SVID
TOKEN=$(/opt/spire/bin/spire-server token generate -spiffeID spiffe://proxmox.lab/node/lxc-502 | awk '/Token:/ {print $2}')

/opt/spire/bin/spire-server entry create \
  -parentID spiffe://proxmox.lab/node/lxc-502 \
  -spiffeID spiffe://proxmox.lab/tenant-a/app \
  -selector unix:uid:0
```

*Start `spire-agent` inside `LXC 502` with `-joinToken "$TOKEN"`. Once running, `spire-agent` automatically rotates short-lived X.509 SVIDs indefinitely. Unauthenticated TLS clients are rejected with `SSL alert 116`.*

---

### Phase 4: Zero-Trust Secrets & Internal PKI (OpenBao `v2.7.3`)

Deploy OpenBao with Raft storage, GitHub Actions OIDC/JWT authentication, and an internal `proxmox.lab` Root CA:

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
cp policies/openbao/openbao.hcl /etc/openbao/openbao.hcl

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

### Phase 5: eBPF Kernel-Level Runtime Enforcement (Cilium Tetragon `v1.8.0`)

Install Tetragon on the Proxmox host and load the `fd_install` `TracingPolicy` to enforce kernel-level `SIGKILL` against unauthorized access inside `LXC 502`:

```bash
ls -lh /sys/kernel/btf/vmlinux

cd /tmp
curl -LO [https://github.com/cilium/tetragon/releases/download/v1.8.0/tetragon-v1.8.0-amd64.tar.gz](https://github.com/cilium/tetragon/releases/download/v1.8.0/tetragon-v1.8.0-amd64.tar.gz)
tar -xvf tetragon-v1.8.0-amd64.tar.gz
cd tetragon-v1.8.0-amd64
./install.sh

mkdir -p /etc/tetragon/tetragon.tp.d
cp /path/to/repo/policies/tetragon/enforce-secret-block.yaml /etc/tetragon/tetragon.tp.d/

systemctl restart tetragon.service
systemctl is-active tetragon.service
```

---

### Phase 6: Live Deep-Learning Autoencoder XAI-IDS (`vnetA`)

Deploy the `6 → 3 → 6` online Autoencoder (`scripts/dl_xai_ids.py`). It extracts 6 live traffic features in 5-second windows, trains for 250 epochs on baseline traffic, and writes per-feature reconstruction-error XAI to `/var/log/xai-ids-alerts.jsonl`. To resist low-and-slow adversarial poisoning, online adaptation enforces a **Safe-Margin Training Gate** (`score < 12.0`, freezing weight updates in the `12.0–30.0` gray zone) and a **Golden-Baseline Weight Clamp** (`±0.15` around post-warmup weights):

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

### Phase 7: Weaponization-Proof SOAR Responder & Automated Forensics

Deploy `scripts/soar_responder.py` to tail `/var/log/xai-ids-alerts.jsonl`, snapshot `LXC 502` on high-confidence alerts, and prevent self-DoS via a **3-layer circuit breaker** (60s cooldown gate, 3 actions/hour trip to `OPEN`, and a hard cap of 3 automated snapshots):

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

### Phase 8: Continuous NIST 800-53 Rev. 5 OSCAL 1.1.2 SSP

Deploy and run the live compliance evidence generator:

```bash
cp scripts/generate_live_oscal_ssp.py /opt/xai-ids/generate_live_oscal_ssp.py
chmod +x /opt/xai-ids/generate_live_oscal_ssp.py
python3 /opt/xai-ids/generate_live_oscal_ssp.py
```

Outputs machine-readable OSCAL 1.1.2 JSON to `/var/log/proxmox-oscal-ssp.json`.

---

### Phase 9: Zero-Hallucination, Workload-Aware XAI-to-eBPF Containment (v3)

Deploy `scripts/xai_ebpf_synthesizer.py` to bridge `OnlineAutoencoder-6-3-6` directly into **Cilium Tetragon** with zero LLM involvement. On high-confidence recon alerts, it dynamically resolves `LXC 502`'s live Linux Network Namespace inode (`lxc-info` + `/proc/<pid>/ns/net`), hot-loads a `tcp_connect` `SIGKILL` policy scoped to `10.10.1.0/24` (`DAddr`) while exempting `/opt/spire/bin/spire-agent` (`matchBinaries: NotIn`), and automatically rolls it back after 45 seconds (`POLICY_TTL_SEC`):

```bash
cp scripts/xai_ebpf_synthesizer.py /opt/xai-ids/xai_ebpf_synthesizer.py
chmod +x /opt/xai-ids/xai_ebpf_synthesizer.py

cat << 'EOF' > /etc/systemd/system/xai-ebpf-synth.service
[Unit]
Description=Deterministic XAI-to-eBPF Policy Synthesizer (Auto-TTL Rollback)
After=xai-ids-vneta.service tetragon.service
Wants=xai-ids-vneta.service tetragon.service

[Service]
Type=simple
ExecStart=/usr/bin/python3 -u /opt/xai-ids/xai_ebpf_synthesizer.py
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now xai-ebpf-synth.service
systemctl is-active xai-ebpf-synth.service
```

---

## End-to-End Verification & Proof

### 1. Live Autoencoder XAI-IDS + SOAR Forensic Snapshot + Circuit Breaker
Wait 25 seconds after starting `xai-ids-vneta.service` for Autoencoder warm-up, then fire a 60-port scan against `LXC 502`:

```bash
TARGET_IP=$(pct exec 502 -- ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1)
for p in $(seq 100 160); do (timeout 1 bash -c "echo >/dev/tcp/$TARGET_IP/$p") >/dev/null 2>&1 & done; wait
sleep 6

tail -n 1 /var/log/xai-ids-alerts.jsonl
tail -n 2 /var/log/soar-audit.jsonl
pct listsnapshot 502
```
- **Verified Result:** `OnlineAutoencoder-6-3-6` flags the scan (`mse: 0.110639`, `anomaly_score: 616.47`), attributes `unique_dst_ports` (`56.8%`), `syn_ratio` (`20.3%`), and `pkt_count` (`14.0%`), triggers `FORENSIC_RESPONSE_EXECUTED` (`pct_snapshot:soar-...`), and blocks repeat floods with `SUPPRESSED_COOLDOWN`.

### 2. eBPF Kernel-Level `SIGKILL` Enforcement
```bash
pct exec 502 -- sh -c 'cat /tmp/ebpf-protected-secret || touch /tmp/ebpf-protected-secret'
echo "Exit code: $?"
```
- **Verified Result:** Kernel intercepts `fd_install` and terminates the process immediately (`Exit code: 137`).

### 3. OpenBao Short-Lived X.509 Certificate Issuance
```bash
bao write pki/issue/proxmox-lab common_name="lxc-502.proxmox.lab" ttl="1h"
```
- **Verified Result:** Issues a live 1-hour certificate signed by `proxmox.lab Root CA`.

### 4. Continuous NIST 800-53 OSCAL 1.1.2 Compliance
```bash
python3 /opt/xai-ids/generate_live_oscal_ssp.py
```
- **Verified Result:** All 5 controls (`AC-6`, `SC-7`, `IA-3`, `SI-4`, `IR-4`) report `IMPLEMENTED` with live runtime evidence written to `/var/log/proxmox-oscal-ssp.json`.

### 5. Workload-Aware, Tenant-Scoped XAI-to-eBPF Containment (v3)
```bash
# 1. Pre-attack baseline (expect 0)
pct exec 502 -- nc -zv -w 2 10.10.1.1 8081 >/dev/null 2>&1; echo "Pre-attack: $?"

# 2. Trigger 60-port scan on vnetA -> Autoencoder XAI -> v3 tetra_hotload
TARGET_IP=$(pct exec 502 -- ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1)
for p in $(seq 100 160); do (timeout 1 bash -c "echo >/dev/tcp/$TARGET_IP/$p") >/dev/null 2>&1 & done; wait
sleep 7

# 3. During containment: unauthorized nc killed (137), spire-agent survives (0), host unaffected (0)
pct exec 502 -- nc -zv -w 2 10.10.1.1 8081 >/dev/null 2>&1; echo "Unauthorized nc: $?"
pct exec 502 -- /opt/spire/bin/spire-agent api fetch x509 -socketPath /tmp/spire-agent/public/api.sock >/dev/null 2>&1; echo "Protected spire-agent: $?"
curl -sI --max-time 2 [http://127.0.0.1:8200/v1/sys/health](http://127.0.0.1:8200/v1/sys/health) >/dev/null 2>&1; echo "Proxmox Host TCP: $?"

# 4. Wait for 45s TTL rollback -> LXC 502 recovers automatically (0)
sleep 46
pct exec 502 -- nc -zv -w 2 10.10.1.1 8081 >/dev/null 2>&1; echo "Post-TTL rollback nc: $?"
tail -n 2 /var/log/xai-ebpf-synth.jsonl
```
- **Verified Result:** `OnlineAutoencoder-6-3-6` flags the scan (`anomaly_score: 1066.11`, `75.2%` recon XAI) and hot-loads `xai-v3-contain-ct502` on `tcp_connect` (`netns_inode: 4026532775`, `scoped_cidr: 10.10.1.0/24`). Unauthorized `nc` is killed (`Exit code: 137`) while `/opt/spire/bin/spire-agent` (`0`) and Proxmox Host TCP (`0`) remain unaffected; 45 seconds later, `tetra_hotunload` rolls back the policy and `nc` recovers (`0`)[cite: 9].

---

## Known Limitations & Future Work
- **Multi-Node Topology Correlation:** `TARGET_CT` and `INTERFACE_CIDR_MAP` are scoped to the single-node Proxmox lab; hyperscale clusters require dynamic IP-to-cgroup/NetNS correlation across overlays and NAT.
- **Template Parameterization vs. Arbitrary Synthesis:** Deterministic synthesis currently parameterizes pre-vetted `tcp_connect` templates for recon anomalies rather than synthesizing arbitrary policies for non-TCP or memory-only exploits.
- **Allowlist Evasion & Benchmarking:** Exempting `spire-agent` assumes the allowlisted binary is uncompromised; formal false-positive and adversarial poisoning resistance require evaluation across full enterprise packet captures.
