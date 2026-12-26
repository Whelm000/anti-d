#!/usr/bin/env python3
"""D3: Kitsune (KitNET autoencoder ensemble) behind a stable adapter.

Kitsune scores packets one at a time and returns a reconstruction error (RMSE).
Three things have to happen around that core to make it comparable with the
other detectors:

  sampling     the Python implementation cannot parse a full 8-minute capture,
               1:10 by default, and the paper reports the rate and the scaling
  alignment    RMSE has no timestamp, so the sample schedule is decided here
               and the timestamps come from the same packets
  windows      RMSE per packet becomes one score per second (the maximum),
               then a threshold at the benign 1% FPR quantile

The upstream process is reached through one command (KITSUNE_CMD, default
/opt/kitsune/run.py) that takes a pcap and a model directory and prints one
RMSE per line. That keeps every upstream assumption in one file
(lab/images/d3/run_kitsune.py) instead of spread through the adapter.

    detector.py --train benign/*.pcap --model /models/d3
    detector.py --calibrate benign/*.pcap --model /models/d3 --out calib.json
    detector.py --pcap run.pcap --calib calib.json --model /models/d3 --out d3.jsonl
"""

import argparse
import glob
import json
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.metrics import quantile  # noqa: E402
from common.pcapio import read_frames, write_pcap  # noqa: E402
from common.schema import record, write_jsonl  # noqa: E402

DETECTOR_ID = "d3_kitsune"
KITSUNE_CMD = os.environ.get("KITSUNE_CMD", "/opt/kitsune/run.py")
SAMPLE = 10
FPR = 0.01


def sample_pcap(src, dst, every):
    """Write every `every`-th frame to dst; return the kept timestamps."""
    ts = []
    frames = []
    for i, (t, raw) in enumerate(read_frames(src)):
        if i % every == 0:
            ts.append(t)
            frames.append((t, raw))
    write_pcap(dst, frames)
    return ts


def upstream(cmd, pcap, model, train=False):
    args = [sys.executable, cmd, "--pcap", pcap, "--model", model]
    if train:
        args.append("--train")
    out = subprocess.run(args, capture_output=True, text=True)
    if out.returncode != 0:
        raise SystemExit("kitsune failed (%s):\n%s" % (cmd, (out.stderr or out.stdout)[-800:]))
    vals = []
    for line in out.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            vals.append(float(line))
        except ValueError:
            continue
    return vals


def score_pcap(pcap, model, every=SAMPLE, cmd=KITSUNE_CMD):
    """[(ts, rmse)] aligned to the sampled packets."""
    with tempfile.TemporaryDirectory(prefix="d3_") as d:
        sub = os.path.join(d, "sample.pcap")
        ts = sample_pcap(pcap, sub, every)
        rmse = upstream(cmd, sub, model)
    n = min(len(ts), len(rmse))
    if len(rmse) != len(ts):
        print("d3: upstream returned %d scores for %d packets, truncating to %d"
              % (len(rmse), len(ts), n), file=sys.stderr)
    return list(zip(ts[:n], rmse[:n]))


def windows(samples, window=1.0):
    """[(t_start, score)] with the max RMSE in each second."""
    if not samples:
        return []
    t0 = samples[0][0]
    bins = {}
    for ts, rmse in samples:
        idx = int((ts - t0) // window)
        bins[idx] = max(bins.get(idx, 0.0), rmse)
    return [(float(i) * window, bins[i]) for i in sorted(bins)]


def train(paths, model, every=SAMPLE, cmd=KITSUNE_CMD):
    os.makedirs(model, exist_ok=True)
    for p in paths:
        with tempfile.TemporaryDirectory(prefix="d3_") as d:
            sub = os.path.join(d, "sample.pcap")
            sample_pcap(p, sub, every)
            upstream(cmd, sub, model, train=True)
        print("d3: trained on %s (1:%d)" % (os.path.basename(p), every))


def calibrate(paths, model, every=SAMPLE, fpr=FPR, cmd=KITSUNE_CMD):
    scores = []
    for p in paths:
        scores.extend(s for _, s in windows(score_pcap(p, model, every, cmd)))
    thr = quantile(scores, 1.0 - fpr)
    return {"detector": DETECTOR_ID, "threshold": round(thr, 6), "sample": every,
            "fpr": fpr, "n_scores": len(scores)}


def run(pcap, calib, model, run_id, every=SAMPLE, cmd=KITSUNE_CMD):
    recs = []
    thr = calib["threshold"]
    for t_start, score in windows(score_pcap(pcap, model, every, cmd)):
        recs.append(record(run_id, DETECTOR_ID, t_start, t_start + 1.0, score, score > thr,
                           sample=every))
    return recs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap")
    ap.add_argument("--train", nargs="*", metavar="BENIGN_PCAP")
    ap.add_argument("--calibrate", nargs="*", metavar="BENIGN_PCAP")
    ap.add_argument("--model", default="/models/d3")
    ap.add_argument("--calib")
    ap.add_argument("--out")
    ap.add_argument("--run-id", default="unknown")
    ap.add_argument("--sample", type=int, default=SAMPLE)
    ap.add_argument("--cmd", default=KITSUNE_CMD)
    args = ap.parse_args()

    def expand(pats):
        out = []
        for pat in pats:
            out.extend(sorted(glob.glob(pat)))
        return out

    if args.train is not None:
        train(expand(args.train), args.model, args.sample, args.cmd)
        return 0
    if args.calibrate is not None:
        calib = calibrate(expand(args.calibrate), args.model, args.sample, cmd=args.cmd)
        with open(args.out, "w") as f:
            json.dump(calib, f, indent=1)
        print(json.dumps(calib))
        return 0
    if not (args.pcap and args.calib and args.out):
        raise SystemExit("need --pcap/--calib/--out, or --train, or --calibrate")

    calib = json.load(open(args.calib))
    recs = run(args.pcap, calib, args.model, args.run_id, calib.get("sample", args.sample), args.cmd)
    write_jsonl(args.out, recs)
    alarms = sum(1 for r in recs if r["alarm"])
    print("%s: %d windows, %d alarms, threshold %.3f" % (DETECTOR_ID, len(recs), alarms, calib["threshold"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
