#!/usr/bin/env python3
"""D1: entropy + EWMA, the statistical-threshold detector.

Every second it observes four quantities and compares them with their own
recent history:

    source-IP entropy      a flood from few sources pushes this down
    destination-port entropy   a single-target flood pushes this down
    SYN share              connection floods raise this
    new connection count   the same floods raise this

Each quantity is tracked with an EWMA mean and variance (alpha 0.3), and the
window score is the Euclidean norm of the positive deviations. Positive only,
because a drop in entropy is as suspicious as a rise in SYNs and the sign
depends on the feature.

Calibration: run over benign captures, keep the post-warmup scores, freeze the
(1 - fpr) quantile as the threshold.

    detector.py --calibrate calib.json benign/*.pcap
    detector.py --pcap run.pcap --calib calib.json --out d1.jsonl --run-id t2_s17
"""

import argparse
import glob
import json
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.features import bin_packets, window_vector  # noqa: E402
from common.metrics import quantile  # noqa: E402
from common.pcapio import read_packets  # noqa: E402
from common.schema import record, write_jsonl  # noqa: E402

DETECTOR_ID = "d1_entropy"
ALPHA = 0.3
WARMUP = 30
GATE = 4.0
EPS = 1e-6


class EntropyEWMA:
    """Gated EWMA baseline.

    The score is computed against the baseline first; the baseline only moves
    when the score stays under `gate`. Without the gate a 30 s flood becomes
    the new normal after roughly ten windows and the alarm goes quiet while the
    attack is still running — the exact failure a slow detector must avoid.
    """

    def __init__(self, alpha=ALPHA, warmup=WARMUP, gate=GATE):
        self.alpha = alpha
        self.warmup = warmup
        self.gate = gate

    def score_series(self, bins):
        """Return (times, scores) for every second in the capture."""
        if not bins:
            return [], []
        n = max(bins) + 1
        empty = {"n": 0, "syn": 0, "src": {}, "dport": {}}
        mu = [0.0, 0.0, 0.0, 0.0]
        var = [1.0, 1.0, 1.0, 1.0]
        seen = 0
        times, scores = [], []
        for idx in range(n):
            x = window_vector(bins.get(idx, empty))
            if seen == 0:
                mu = list(x)
                seen += 1
                times.append(float(idx))
                scores.append(0.0)
                continue
            z2 = 0.0
            for i in range(4):
                z = (x[i] - mu[i]) / math.sqrt(max(var[i], EPS))
                if z > 0:
                    z2 += z * z
            s = math.sqrt(z2)
            seen += 1
            if seen > self.warmup and s > self.gate:
                pass  # freeze the baseline while the window looks anomalous
            else:
                for i in range(4):
                    diff = x[i] - mu[i]
                    mu[i] += self.alpha * diff
                    var[i] = (1 - self.alpha) * (var[i] + self.alpha * diff * diff)
            times.append(float(idx))
            scores.append(0.0 if seen <= self.warmup else s)
        return times, scores


def calibrate(paths, fpr=0.01):
    det = EntropyEWMA()
    all_scores = []
    for p in paths:
        _, scores = det.score_series(bin_packets(read_packets(p)))
        all_scores.extend(scores[WARMUP:])
    thr = quantile(all_scores, 1.0 - fpr)
    return {"detector": DETECTOR_ID, "threshold": round(thr, 6), "alpha": ALPHA,
            "warmup": WARMUP, "fpr": fpr, "n_scores": len(all_scores)}


def run(pcap, calib, run_id):
    det = EntropyEWMA(alpha=calib.get("alpha", ALPHA), warmup=calib.get("warmup", WARMUP))
    times, scores = det.score_series(bin_packets(read_packets(pcap)))
    thr = calib["threshold"]
    return [record(run_id, DETECTOR_ID, t, t + 1.0, s, s > thr and t >= WARMUP)
            for t, s in zip(times, scores)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap")
    ap.add_argument("--calib")
    ap.add_argument("--out")
    ap.add_argument("--run-id", default="unknown")
    ap.add_argument("--calibrate", nargs="+", metavar="BENIGN_PCAP")
    args = ap.parse_args()

    if args.calibrate:
        paths = []
        for pat in args.calibrate:
            paths.extend(sorted(glob.glob(pat)))
        calib = calibrate(paths)
        with open(args.out, "w") as f:
            json.dump(calib, f, indent=1)
        print(json.dumps(calib))
        return 0

    if not (args.pcap and args.calib and args.out):
        raise SystemExit("need --pcap, --calib and --out (or --calibrate)")
    calib = json.load(open(args.calib))
    recs = run(args.pcap, calib, args.run_id)
    write_jsonl(args.out, recs)
    alarms = sum(1 for r in recs if r["alarm"])
    print("%s: %d windows, %d alarms, threshold %.3f" % (DETECTOR_ID, len(recs), alarms, calib["threshold"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
