#!/usr/bin/env python3
"""Detector replay over run directories: thresholds from benign, metrics per run.

    python3 analysis/replay.py --benign runs/synth/benign.pcap \
        --run runs/synth/pulse_s07.json runs/synth/staggered_s07.json \
        --out runs/results.jsonl

The benign captures set the 1% FPR thresholds once per detector. Attack runs
are scored against those thresholds; TPR counts only windows overlapping the
attack interval, so the benign pre/post tail cannot dilute it.
"""

import argparse
import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

import scores  # noqa: E402


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


metrics = _load("metrics_mod", "detectors/common/metrics.py")


def evaluate(benign_pcaps, truth_paths, fpr=0.01):
    b1 = scores.d1_benign_scores(benign_pcaps)
    b2 = scores.d2_benign_scores(benign_pcaps)
    thr1 = metrics.threshold_at_fpr(b1, fpr)
    thr2 = metrics.threshold_at_fpr(b2, fpr)
    rows = []
    for tp in truth_paths:
        with open(tp) as f:
            truth = json.load(f)
        start, end = truth["attack_start"], truth["attack_end"]

        times, s1 = scores.d1_series(truth["pcap"])
        atk = [(t, s) for t, s in zip(times, s1) if start <= t < end]
        tpr1 = sum(1 for _, s in atk if s > thr1) / len(atk) if atk else None
        rows.append({
            "run_id": truth["case"], "kind": truth["kind"], "detector": "d1",
            "tpr": None if tpr1 is None else round(tpr1, 4),
            "delay_s": metrics.first_alarm_delay(times, s1, thr1, start),
            "longest_run": metrics.longest_alarm_run(s1, thr1),
            "threshold": round(thr1, 6), "n_windows": len(atk),
        })

        w = scores.d2_series(truth["pcap"])
        windows = [(te - 60.0, te, s, gf) for te, s, gf, _ in w]
        atk_w = [x for x in windows if x[1] > start and x[0] < end]
        tpr2 = sum(1 for x in atk_w if x[2] > thr2) / len(atk_w) if atk_w else None
        delay2 = next((round(te - start, 1) for t0, te, s, _ in atk_w if s > thr2), None)
        rows.append({
            "run_id": truth["case"], "kind": truth["kind"], "detector": "d2",
            "tpr": None if tpr2 is None else round(tpr2, 4),
            "delay_s": delay2,
            "longest_run": metrics.longest_alarm_run([x[2] for x in w], thr2),
            "group_flatness": round(sum(x[3] for x in atk_w) / len(atk_w), 4) if atk_w else None,
            "threshold": round(thr2, 6), "n_windows": len(atk_w),
        })
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--benign", nargs="+", required=True)
    ap.add_argument("--run", nargs="+", required=True, help="truth JSON paths")
    ap.add_argument("--fpr", type=float, default=0.01)
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    rows = evaluate(args.benign, args.run, args.fpr)
    text = "\n".join(json.dumps(r, sort_keys=True) for r in rows)
    print(text)
    if args.out:
        os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
        with open(args.out, "a") as f:
            f.write(text + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
