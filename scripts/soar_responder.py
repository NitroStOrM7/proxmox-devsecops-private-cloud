#!/usr/bin/env python3
"""
Weaponization-Proof SOAR Responder for Proxmox VE (LXC 502).
Tails /var/log/xai-ids-alerts.jsonl, enforces a 3-layer circuit breaker,
captures forensic state/snapshots, and logs audit records to /var/log/soar-audit.jsonl.
"""

import json
import os
import subprocess
import time
from collections import deque

ALERT_LOG = "/var/log/xai-ids-alerts.jsonl"
AUDIT_LOG = "/var/log/soar-audit.jsonl"
TARGET_CT = "502"
SOAR_SCORE_THRESHOLD = 50.0

# Circuit Breaker Settings
COOLDOWN_SEC = 60
MAX_ACTIONS_PER_HOUR = 3
MAX_SOAR_SNAPSHOTS = 3

action_timestamps = deque()
circuit_open = False
last_action_time = 0.0


def log_audit(event_type: str, details: dict):
    record = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "event": event_type,
        "target_ct": TARGET_CT,
        **details,
    }
    print(f"[SOAR] {event_type}: {json.dumps(record)}", flush=True)
    with open(AUDIT_LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")


def count_soar_snapshots() -> int:
    res = subprocess.run(
        ["pct", "listsnapshot", TARGET_CT],
        capture_output=True, text=True
    )
    return sum(1 for line in res.stdout.splitlines() if "soar-" in line)


def capture_forensics(snap_name: str) -> str:
    # 1. Try native Proxmox LXC snapshot
    res = subprocess.run(
        ["pct", "snapshot", TARGET_CT, snap_name, "--description", "XAI-IDS Automated Forensic Snapshot"],
        capture_output=True, text=True
    )
    if res.returncode == 0:
        return f"pct_snapshot:{snap_name}"

    # 2. Fallback if storage backend doesn't support snapshots: dump live volatile state
    dump_path = f"/var/log/{snap_name}-forensics.txt"
    net_state = subprocess.run(
        ["pct", "exec", TARGET_CT, "--", "ss", "-tulpn"],
        capture_output=True, text=True
    ).stdout
    proc_state = subprocess.run(
        ["pct", "exec", TARGET_CT, "--", "ps", "aux"],
        capture_output=True, text=True
    ).stdout
    with open(dump_path, "w", encoding="utf-8") as f:
        f.write(f"=== SNAPSHOT FALLBACK ({res.stderr.strip()}) ===\n")
        f.write("=== NETWORK SOCKETS ===\n" + net_state + "\n")
        f.write("=== PROCESSES ===\n" + proc_state + "\n")
    return f"volatile_dump:{dump_path}"


def handle_alert(alert: dict):
    global circuit_open, last_action_time
    score = alert.get("anomaly_score", 0.0)
    if score < SOAR_SCORE_THRESHOLD:
        return

    now = time.time()

    # Prune timestamps older than 1 hour
    while action_timestamps and (now - action_timestamps[0]) > 3600:
        action_timestamps.popleft()

    # Layer 1: Circuit already OPEN
    if circuit_open:
        log_audit("BLOCKED_CIRCUIT_OPEN", {"anomaly_score": score, "reason": "Manual reset required"})
        return

    # Layer 2: Cooldown Gate
    if (now - last_action_time) < COOLDOWN_SEC:
        remaining = round(COOLDOWN_SEC - (now - last_action_time), 1)
        log_audit("SUPPRESSED_COOLDOWN", {"anomaly_score": score, "cooldown_remaining_sec": remaining})
        return

    # Layer 3: Hourly Rate Limit Trip
    if len(action_timestamps) >= MAX_ACTIONS_PER_HOUR:
        circuit_open = True
        log_audit("CIRCUIT_BREAKER_TRIPPED", {
            "anomaly_score": score,
            "reason": f"Exceeded {MAX_ACTIONS_PER_HOUR} automated actions/hour (anti-weaponization)"
        })
        return

    # Layer 4: Snapshot Storage Cap
    existing_snaps = count_soar_snapshots()
    if existing_snaps >= MAX_SOAR_SNAPSHOTS:
        log_audit("SNAPSHOT_CAP_REACHED", {
            "anomaly_score": score,
            "existing_soar_snapshots": existing_snaps,
            "action": "Alert-only (storage protection)"
        })
        last_action_time = now
        action_timestamps.append(now)
        return

    # Execute Forensic Capture
    snap_name = f"soar-{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}"
    artifact = capture_forensics(snap_name)

    last_action_time = now
    action_timestamps.append(now)
    log_audit("FORENSIC_RESPONSE_EXECUTED", {
        "anomaly_score": score,
        "top_xai_features": alert.get("top_xai_features", []),
        "forensic_artifact": artifact,
        "actions_this_hour": len(action_timestamps)
    })


def main():
    print(f"[*] Starting SOAR Responder watching {ALERT_LOG} (threshold={SOAR_SCORE_THRESHOLD})...", flush=True)
    open(ALERT_LOG, "a").close()

    with open(ALERT_LOG, "r", encoding="utf-8") as f:
        f.seek(0, os.SEEK_END)  # Only process new alerts
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5)
                continue
            try:
                alert = json.loads(line.strip())
                handle_alert(alert)
            except json.JSONDecodeError:
                continue


if __name__ == "__main__":
    main()
