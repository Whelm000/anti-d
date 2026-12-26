#!/usr/bin/env python3
"""D2: spectral detector over per-source arrival series.

The question this detector answers is whether a source's traffic has a rhythm.
It builds a 1 Hz arrival series per source, cuts non-overlapping 60 s windows,
removes the mean, and evaluates the DFT on the integer bins 1..30 (0.017-0.5 Hz).
Two numbers come out:

    peak-to-mean ratio   high when one period dominates (a pulsing source)
    spectral flatness    near 1 for noise, near 0 for a single tone

The window score is the maximum peak-to-mean ratio over sources. The group
flatness (the same measure on the summed series of all sources) is recorded as
an extra field, because a staggered group can keep every source periodic while
flattening the aggregate, and that contrast is one of the study's measurements.

    detector.py --calibrate calib.json benign/*.pcap
    detector.py --pcap run.pcap --calib calib.json --out d2.jsonl --run-id t2_s17
"""

import argparse
import glob
import json
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.features import bin_packets, group_series, source_series  # noqa: E402
from common.metrics import quantile  # noqa: E402
from common.pcapio import read_packets  # noqa: E402
from common.schema import record, write_jsonl  # noqa: E402

DETECTOR_ID = "d2_spectral"
WINDOW = 60
MIN_PACKETS = 20
MAX_BIN = 30  # 0.5 Hz at a 60 s window


def power_spectrum(x):
    """|X_k|^2 / N for k = 1..MAX_BIN, mean removed."""
    n = len(x)
    mean = sum(x) / n
    d = [v - mean for v in x]
    out = []
    for k in range(1, MAX_BIN + 1):
        re = im = 0.0
        w = -2.0 * math.pi * k / n
        for t, v in enumerate(d):
            ang = w * t
            re += v * math.cos(ang)
            im += v * math.sin(ang)
        out.append((re * re + im * im) / n)
    return out


def peak_to_mean(p):
    mean = sum(p) / len(p)
    return max(p) / mean if mean > 0 else 0.0


def flatness(p):
    mean = sum(p) / len(p)
    if mean <= 0:
        return 1.0
    logs = [math.log(v) if v > 0 else -30.0 for v in p]
    return math.exp(sum(logs) / len(logs)) / mean


def window_scores(series, window=WINDOW):
    """Non-overlapping windows; returns [(t_end, score, group_flatness, active_sources)]."""
    n = len(next(iter(series.values()))) if series else 0
    out = []
    for start in range(0, n - window + 1, window):
        best, active = 0.0, 0
        for s in series.values():
            seg = s[start:start + window]
            if sum(seg) < MIN_PACKETS:
                continue
            active += 1
            best = max(best, peak_to_mean(power_spectrum(seg)))
        g = group_series(series)[start:start + window]
        gf = flatness(power_spectrum(g)) if sum(g) > 0 else 1.0
        out.append((float(start + window), best, gf, active))
    return out


def calibrate(paths, fpr=0.01):
    all_scores = []
    for p in paths:
        series = source_series(bin_packets(read_packets(p)))
        all_scores.extend(s for _, s, _, _ in window_scores(series))
    thr = quantile(all_scores, 1.0 - fpr)
    return {"detector": DETECTOR_ID, "threshold": round(thr, 6), "window_s": WINDOW,
            "fpr": fpr, "n_scores": len(all_scores)}


def run(pcap, calib, run_id):
    series = source_series(bin_packets(read_packets(pcap)))
    thr = calib["threshold"]
    recs = []
    for t_end, score, gf, active in window_scores(series, calib.get("window_s", WINDOW)):
        recs.append(record(run_id, DETECTOR_ID, t_end - calib.get("window_s", WINDOW), t_end,
                           score, score > thr, group_flatness=round(gf, 6), active_sources=active))
    return recs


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
