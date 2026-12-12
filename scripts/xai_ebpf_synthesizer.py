#!/usr/bin/env python3
"""
Zero-Hallucination Deterministic XAI-to-eBPF Policy Synthesizer (v3).
Solves all 5 production gaps:
  1. Tenant-Scoped Blast Radius (dynamic LXC NetNS inode via matchNamespaces)
  2. VFS/Symlink Evasion (kernel tcp_connect socket hook, no file paths)
  3. Process Attribution & Workload Safety (matchBinaries NotIn allowlist for SPIRE)
  4. Dynamic Parameterization (live DAddr CIDR scoping via sock matchArgs)
  5. Anti-Self-DoS (cooldown gate + automatic TTL rollback)
"""

import json
import os
import re
import shutil
import subprocess
import time

ALERT_LOG = "/var/log/xai-ids-alerts.jsonl"
SYNTH_AUDIT_LOG = "/var/log/xai-ebpf-synth.jsonl"
TP_DIR = "/etc/tetragon/tetragon.tp.d"
TARGET_CT = "502"
SYNTH_SCORE_THRESHOLD = 50.0
POLICY_TTL_SEC = 45
COOLDOWN_SEC = 60

# Critical tenant binaries exempt from SIGKILL containment
PROTECTED_BINARIES = [
    "/opt/spire/bin/spire-agent",
]

# Map monitored SDN interfaces to their CIDR for dynamic DAddr scoping
INTERFACE_CIDR_MAP = {
    "vnetA": "10.10.1.0/24",
}

active_policies: dict[str, dict] = {}
last_synth_time: dict[str, float] = {}


def log_event(event: str, details: dict):
    rec = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "event": event,
        **details,
    }
    print(f"[XAI-eBPF-v3] {event}: {json.dumps(rec)}", flush=True)
    with open(SYNTH_AUDIT_LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")


def get_lxc_netns_inode(ctid: str) -> str | None:
    pid_res = subprocess.run(["lxc-info", "-n", ctid, "-p", "-H"], capture_output=True, text=True)
    pid = pid_res.stdout.strip()
    if not pid.isdigit():
        return None
    try:
        ns_link = os.readlink(f"/proc/{pid}/ns/net")
        m = re.search(r"net:\[(\d+)\]", ns_link)
        return m.group(1) if m else None
    except OSError:
        return None


def classify_xai_alert(alert: dict) -> tuple[str | None, dict]:
    feats = {f["feature"]: float(f["contribution_pct"]) for f in alert.get("top_xai_features", [])}
    recon_weight = feats.get("unique_dst_ports", 0.0) + feats.get("syn_ratio", 0.0)
    if recon_weight >= 50.0:
        return "RECON_PORT_SCAN", {"recon_xai_pct": round(recon_weight, 1), "features": feats}
    return None, {"features": feats}


def render_v3_policy(policy_name: str, netns_inode: str, target_cidr: str, xai_meta: dict) -> str:
    protected_yaml = "\n".join(f'        - "{b}"' for b in PROTECTED_BINARIES)
    return f"""# Auto-synthesized deterministically from XAI-IDS attribution (v3 - Zero-Hallucination)
# Target: LXC {TARGET_CT} (NetNS: {netns_inode}) | Scope: {target_cidr} | XAI: {json.dumps(xai_meta)}
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "{policy_name}"
spec:
  kprobes:
  - call: "tcp_connect"
    syscall: false
    args:
    - index: 0
      type: "sock"
    selectors:
    - matchNamespaces:
      - namespace: Net
        operator: In
        values:
        - "{netns_inode}"
      matchBinaries:
      - operator: "NotIn"
        values:
{protected_yaml}
      matchArgs:
      - index: 0
        operator: "DAddr"
        values:
        - "{target_cidr}"
      matchActions:
      - action: Sigkill
"""


def load_policy(yaml_path: str) -> str:
    tetra_bin = shutil.which("tetra")
    if tetra_bin:
        res = subprocess.run([tetra_bin, "tracingpolicy", "add", yaml_path], capture_output=True, text=True)
        if res.returncode == 0:
            return "tetra_hotload"
    subprocess.run(["systemctl", "restart", "tetragon.service"], check=False)
    return "systemd_reload"


def unload_policy(policy_name: str, yaml_path: str) -> str:
    if os.path.exists(yaml_path):
        os.remove(yaml_path)
    tetra_bin = shutil.which("tetra")
    if tetra_bin:
        res = subprocess.run([tetra_bin, "tracingpolicy", "delete", policy_name], capture_output=True, text=True)
        if res.returncode == 0:
            return "tetra_hotunload"
    subprocess.run(["systemctl", "restart", "tetragon.service"], check=False)
    return "systemd_reload"


def check_ttl_expirations():
    now = time.time()
    expired = [name for name, meta in active_policies.items() if now >= meta["expires_at"]]
    for name in expired:
        meta = active_policies.pop(name)
        method = unload_policy(name, meta["yaml_path"])
        log_event("EBPF_POLICY_EXPIRED_ROLLBACK", {
            "policy_name": name,
            "target_ct": TARGET_CT,
            "netns_inode": meta["netns_inode"],
            "scoped_cidr": meta["target_cidr"],
            "ttl_sec": POLICY_TTL_SEC,
            "unload_method": method,
        })


def handle_alert(alert: dict):
    score = float(alert.get("anomaly_score", 0.0))
    if score < SYNTH_SCORE_THRESHOLD:
        return

    attack_class, xai_meta = classify_xai_alert(alert)
    if not attack_class:
        return

    policy_name = f"xai-v3-contain-ct{TARGET_CT}"
    now = time.time()

    if policy_name in active_policies:
        return
    if (now - last_synth_time.get(policy_name, 0.0)) < COOLDOWN_SEC:
        log_event("SYNTHESIS_SUPPRESSED_COOLDOWN", {
            "policy_name": policy_name,
            "cooldown_remaining_sec": round(COOLDOWN_SEC - (now - last_synth_time[policy_name]), 1),
        })
        return

    netns_inode = get_lxc_netns_inode(TARGET_CT)
    if not netns_inode:
        log_event("SYNTHESIS_ABORTED_NO_NETNS", {"target_ct": TARGET_CT})
        return

    iface = alert.get("interface", "vnetA")
    target_cidr = INTERFACE_CIDR_MAP.get(iface, "10.10.1.0/24")

    os.makedirs(TP_DIR, exist_ok=True)
    yaml_path = os.path.join(TP_DIR, f"{policy_name}.yaml")
    with open(yaml_path, "w", encoding="utf-8") as f:
        f.write(render_v3_policy(policy_name, netns_inode, target_cidr, xai_meta))

    method = load_policy(yaml_path)
    expires_at = now + POLICY_TTL_SEC
    last_synth_time[policy_name] = now
    active_policies[policy_name] = {
        "attack_class": attack_class,
        "netns_inode": netns_inode,
        "target_cidr": target_cidr,
        "yaml_path": yaml_path,
        "expires_at": expires_at,
    }

    log_event("EBPF_V3_WORKLOAD_AWARE_CONTAINMENT_LOADED", {
        "policy_name": policy_name,
        "target_ct": TARGET_CT,
        "netns_inode": netns_inode,
        "scoped_cidr": target_cidr,
        "exempt_binaries": PROTECTED_BINARIES,
        "kernel_hook": "tcp_connect",
        "attack_class": attack_class,
        "anomaly_score": score,
        "xai_justification": xai_meta,
        "load_method": method,
        "ttl_sec": POLICY_TTL_SEC,
        "expires_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(expires_at)),
    })


def main():
    print(f"[*] Starting Workload-Aware XAI-to-eBPF Synthesizer v3 (CT {TARGET_CT}, TTL={POLICY_TTL_SEC}s)...", flush=True)
    open(ALERT_LOG, "a").close()
    with open(ALERT_LOG, "r", encoding="utf-8") as f:
        f.seek(0, os.SEEK_END)
        while True:
            check_ttl_expirations()
            line = f.readline()
            if not line:
                time.sleep(0.5)
                continue
            try:
                handle_alert(json.loads(line.strip()))
            except json.JSONDecodeError:
                continue


if __name__ == "__main__":
    main()
