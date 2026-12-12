import json
import math
import random
import re
import select
import subprocess
import time

INTERFACE = "vnetA"
WINDOW_SEC = 5.0
WARMUP_WINDOWS = 3
ALERT_LOG = "/var/log/xai-ids-alerts.jsonl"

FEATURES = [
    "pkt_count",
    "byte_volume",
    "unique_src_ips",
    "unique_dst_ports",
    "syn_ratio",
    "avg_pkt_size",
]

IP_RE = re.compile(r"IP\s+(\d+\.\d+\.\d+\.\d+)(?:\.\d+)?\s+>\s+(\d+\.\d+\.\d+\.\d+)(?:\.(\d+))?:")
LEN_RE = re.compile(r"length\s+(\d+)")


def sigmoid(z: float) -> float:
    z = max(-20.0, min(20.0, z))
    return 1.0 / (1.0 + math.exp(-z))


class OnlineAutoencoder:
    def __init__(self, in_dim=6, hid_dim=3, seed=42):
        rng = random.Random(seed)
        self.in_dim = in_dim
        self.hid_dim = hid_dim
        self.W1 = [[rng.uniform(-0.5, 0.5) for _ in range(in_dim)] for _ in range(hid_dim)]
        self.b1 = [0.0] * hid_dim
        self.W2 = [[rng.uniform(-0.5, 0.5) for _ in range(hid_dim)] for _ in range(in_dim)]
        self.b2 = [0.0] * in_dim

    def forward(self, x: list[float]) -> tuple[list[float], list[float]]:
        h = [
            sigmoid(sum(self.W1[j][i] * x[i] for i in range(self.in_dim)) + self.b1[j])
            for j in range(self.hid_dim)
        ]
        y = [
            sigmoid(sum(self.W2[k][j] * h[j] for j in range(self.hid_dim)) + self.b2[k])
            for k in range(self.in_dim)
        ]
        return h, y

    def reconstruction_errors(self, x: list[float]) -> tuple[float, list[float]]:
        _, y = self.forward(x)
        sq_errs = [(x[i] - y[i]) ** 2 for i in range(self.in_dim)]
        mse = sum(sq_errs) / self.in_dim
        return mse, sq_errs

    def train_step(self, x: list[float], lr: float = 0.08):
        h, y = self.forward(x)
        d_out = [(y[k] - x[k]) * y[k] * (1.0 - y[k]) for k in range(self.in_dim)]
        d_hid = [
            sum(d_out[k] * self.W2[k][j] for k in range(self.in_dim)) * h[j] * (1.0 - h[j])
            for j in range(self.hid_dim)
        ]
        for k in range(self.in_dim):
            for j in range(self.hid_dim):
                self.W2[k][j] -= lr * d_out[k] * h[j]
            self.b2[k] -= lr * d_out[k]
        for j in range(self.hid_dim):
            for i in range(self.in_dim):
                self.W1[j][i] -= lr * d_hid[j] * x[i]
            self.b1[j] -= lr * d_hid[j]
        if getattr(self, "golden_W1", None) is not None:
            for k in range(self.in_dim):
                for j in range(self.hid_dim):
                    g = self.golden_W2[k][j]
                    self.W2[k][j] = max(g - 0.15, min(g + 0.15, self.W2[k][j]))
                gb = self.golden_b2[k]
                self.b2[k] = max(gb - 0.15, min(gb + 0.15, self.b2[k]))
            for j in range(self.hid_dim):
                for i in range(self.in_dim):
                    g = self.golden_W1[j][i]
                    self.W1[j][i] = max(g - 0.15, min(g + 0.15, self.W1[j][i]))
                gb = self.golden_b1[j]
                self.b1[j] = max(gb - 0.15, min(gb + 0.15, self.b1[j]))


def extract_features(pkts, byte_vol, src_ips, dst_ports, syn_pkts) -> tuple[list[float], list[float]]:
    avg_sz = (byte_vol / pkts) if pkts > 0 else 0.0
    syn_ratio = (syn_pkts / pkts) if pkts > 0 else 0.0
    raw = [float(pkts), float(byte_vol), float(len(src_ips)), float(len(dst_ports)), syn_ratio, avg_sz]
    norm = [
        min(1.0, math.log1p(pkts) / 8.0),
        min(1.0, math.log1p(byte_vol) / 14.0),
        min(1.0, math.log1p(len(src_ips)) / 4.0),
        min(1.0, math.log1p(len(dst_ports)) / 6.0),
        min(1.0, syn_ratio),
        min(1.0, math.log1p(avg_sz) / 8.0),
    ]
    return raw, norm


def main():
    print(f"[*] Starting Deep-Learning Autoencoder XAI-IDS (6->3->6) on {INTERFACE}...", flush=True)
    ae = OnlineAutoencoder(in_dim=6, hid_dim=3, seed=42)
    baseline_samples = []
    baseline_mse = 0.002
    trained = False

    proc = subprocess.Popen(
        ["tcpdump", "-l", "-nn", "-i", INTERFACE],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        bufsize=1,
    )

    win_start = time.time()
    pkts, byte_vol, syn_pkts = 0, 0, 0
    src_ips, dst_ports = set(), set()

    while True:
        ready, _, _ = select.select([proc.stdout], [], [], 0.5)
        if ready:
            line = proc.stdout.readline()
            if line:
                pkts += 1
                m = IP_RE.search(line)
                if m:
                    src_ips.add(m.group(1))
                    if m.group(3):
                        dst_ports.add(m.group(3))
                lm = LEN_RE.search(line)
                if lm:
                    byte_vol += int(lm.group(1))
                if "Flags [S]" in line:
                    syn_pkts += 1

        now = time.time()
        if (now - win_start) < WINDOW_SEC:
            continue

        raw, x = extract_features(pkts, byte_vol, src_ips, dst_ports, syn_pkts)

        if not trained:
            baseline_samples.append(x)
            print(f"[WARMUP] Collected window {len(baseline_samples)}/{WARMUP_WINDOWS} (pkts={pkts})", flush=True)
            if len(baseline_samples) >= WARMUP_WINDOWS:
                for _ in range(250):
                    for sample in baseline_samples:
                        ae.train_step(sample, lr=0.12)
                mses = [ae.reconstruction_errors(s)[0] for s in baseline_samples]
                baseline_mse = max(0.0015, (sum(mses) / len(mses)) * 4.0)
                ae.golden_W1 = [row[:] for row in ae.W1]
                ae.golden_b1 = ae.b1[:]
                ae.golden_W2 = [row[:] for row in ae.W2]
                ae.golden_b2 = ae.b2[:]
                trained = True
                print(f"[*] Autoencoder trained! Dynamic MSE threshold={baseline_mse:.6f}", flush=True)
        else:
            mse, sq_errs = ae.reconstruction_errors(x)
            # Normalized anomaly score (threshold = 30.0 for SOAR compatibility)
            score = round((mse / baseline_mse) * 30.0, 2)

            if score >= 30.0:
                total_err = sum(sq_errs) or 1e-9
                ranked = sorted(
                    [
                        {
                            "feature": FEATURES[i],
                            "contribution_pct": round((sq_errs[i] / total_err) * 100.0, 1),
                            "observed": round(raw[i], 2),
                        }
                        for i in range(len(FEATURES))
                    ],
                    key=lambda d: d["contribution_pct"],
                    reverse=True,
                )[:3]

                alert = {
                    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "interface": INTERFACE,
                    "model": "OnlineAutoencoder-6-3-6",
                    "mse": round(mse, 6),
                    "anomaly_score": score,
                    "threshold": 30.0,
                    "top_xai_features": ranked,
                }
                print(f"[DL-XAI-ALERT] {json.dumps(alert)}", flush=True)
                with open(ALERT_LOG, "a", encoding="utf-8") as f:
                    f.write(json.dumps(alert) + "\n")
            elif score < 12.0:
                # Anti-poisoning safe-margin gate (0.4x threshold): freeze updates in gray zone
                ae.train_step(x, lr=0.01)

        # Reset window
        win_start = now
        pkts, byte_vol, syn_pkts = 0, 0, 0
        src_ips, dst_ports = set(), set()


if __name__ == "__main__":
    main()
