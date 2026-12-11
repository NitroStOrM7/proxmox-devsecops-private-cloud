#!/usr/bin/env python3
"""
Explainable ML Intrusion Detection Sensor (XAI-IDS) for Proxmox SDN bridges.
Captures live traffic via tcpdump in fixed time windows, learns a baseline
distribution, computes standardized per-feature reconstruction errors, and
logs structured JSONL alerts with feature-level anomaly attributions.
"""

import json
import math
import re
import subprocess
import sys
import time

IFACE = sys.argv[1] if len(sys.argv) > 1 else "vnetA"
WINDOW_SEC = 5
BASELINE_WINDOWS = 3
THRESHOLD = 30.0
ALERT_LOG = "/var/log/xai-ids-alerts.jsonl"
FEATURES = ["pkt_count", "byte_vol", "avg_pkt_len", "unique_dst_ports", "syn_ratio"]


def parse_line(line: str):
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


def main():
    print(f"[*] Starting XAI-IDS on interface '{IFACE}' (window={WINDOW_SEC}s, threshold={THRESHOLD})...", flush=True)
    proc = subprocess.Popen(
        ["tcpdump", "-i", IFACE, "-l", "-n", "-q", "-tt"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        bufsize=1,
    )

    baseline = []
    mean, std = None, None
    window_start = time.time()
    pkts = []

    try:
        for line in proc.stdout:
            pkts.append(parse_line(line))
            now = time.time()
            if now - window_start >= WINDOW_SEC:
                vec = compute_features(pkts)
                pkts = []
                window_start = now

                if len(baseline) < BASELINE_WINDOWS:
                    baseline.append(vec)
                    print(
                        f"[BASELINE {len(baseline)}/{BASELINE_WINDOWS}] "
                        f"{dict(zip(FEATURES, [round(x, 2) for x in vec]))}",
                        flush=True,
                    )
                    if len(baseline) == BASELINE_WINDOWS:
                        mean = [
                            sum(row[i] for row in baseline) / BASELINE_WINDOWS
                            for i in range(len(FEATURES))
                        ]
                        std = [
                            max(
                                math.sqrt(
                                    sum((row[i] - mean[i]) ** 2 for row in baseline)
                                    / BASELINE_WINDOWS
                                ),
                                1.0,
                            )
                            for i in range(len(FEATURES))
                        ]
                        print("[+] Baseline locked. Monitoring live traffic with XAI attribution...", flush=True)
                    continue

                errors = [abs(vec[i] - mean[i]) / std[i] for i in range(len(FEATURES))]
                score = math.sqrt(sum(e ** 2 for e in errors))
                total_err = sum(errors) or 1.0
                attributions = sorted(
                    [
                        (FEATURES[i], round((errors[i] / total_err) * 100, 1), round(vec[i], 2))
                        for i in range(len(FEATURES))
                    ],
                    key=lambda x: x[1],
                    reverse=True,
                )

                if score >= THRESHOLD:
                    alert = {
                        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        "interface": IFACE,
                        "anomaly_score": round(score, 2),
                        "threshold": THRESHOLD,
                        "top_xai_features": [
                            {"feature": f, "contribution_pct": pct, "observed": val}
                            for f, pct, val in attributions[:3]
                        ],
                    }
                    print(f"[!!!] ANOMALY DETECTED (Score: {alert['anomaly_score']} >= {THRESHOLD})", flush=True)
                    print(json.dumps(alert, indent=2), flush=True)
                    with open(ALERT_LOG, "a", encoding="utf-8") as f:
                        f.write(json.dumps(alert) + "\n")
    except KeyboardInterrupt:
        pass
    finally:
        proc.terminate()


if __name__ == "__main__":
    main()
