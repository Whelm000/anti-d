#!/usr/bin/env python3
"""M3/M8 on real runs: fix the 1% FPR thresholds on benign runs, score the
attack runs, and write one row per (run, detector) for report.py.

    python3 analysis/real_eval.py --runs runs --out runs/results_real.jsonl
    python3 analysis/report.py --results runs/results_real.jsonl --out runs/results_real.md

Inputs are the files post_run.py leaves in each run directory: manifest.json
(scenario, seed) and scores.json (D1 per-second scores, D2 per-window scores).
A run is benign when its scenario name starts with "benign_".
"""

import argparse
import glob
import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "detectors"))


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


metrics = _load("det_metrics", "detectors/common/metrics.py")
WARMUP = 30


def load_runs(runs_dir):
    out = []
    for man_path in sorted(glob.glob(os.path.join(runs_dir, "*", "manifest.json"))):
        rd = os.path.dirname(man_path)
        sc_path = os.path.join(rd, "scores.json")
        if not os.path.exists(sc_path):
            continue
        man = json.load(open(man_path))
        scn = man["scenario"]
        name = scn["name"]
        kind = "benign" if name.startswith("benign_") else "attack"
        try:
            sc = json.load(open(sc_path))
        except ValueError:
            continue
        out.append({"run_dir": rd, "run_id": os.path.basename(rd), "name": name, "kind": kind,
                    "seed": man["seed"], "mode": scn.get("control_mode"),
                    "family": scn.get("family") or scn["attack"]["mode"],
                    "background": "bg%02d" % round(100 * scn["background"]["target_utilization"]),
                    "scores": sc})
    return out


def benign_scores(runs):
    d1, d2 = [], []
    for r in runs:
        if r["kind"] != "benign":
            continue
        d1.extend(r["scores"]["d1_scores"][WARMUP:])
        d2.extend(w[1] for w in r["scores"]["d2_windows"])
    return d1, d2


def score_run(r, thr1, thr2):
    sc = r["scores"]
    start, end = sc["attack_start_rel"], sc["attack_end_rel"]
    rows = []
    times, s1 = sc["d1_times"], sc["d1_scores"]
    if r["kind"] == "benign":
        # Benign runs have no attack: the whole post-warmup timeline is the
        # "attack" window so TPR reads as the observed false-alarm rate.
        start, end = float(WARMUP), float(max(times)) + 1.0 if times else 0.0
    atk = [(t, s) for t, s in zip(times, s1) if start <= t < end]
    rows.append({
        "run_id": r["run_id"], "kind": r["kind"], "mode": r["mode"], "family": r["family"],
        "background": r["background"], "seed": r["seed"], "detector": "d1",
        "tpr": round(sum(1 for _, s in atk if s > thr1) / len(atk), 4) if atk else None,
        "delay_s": metrics.first_alarm_delay(times, s1, thr1, start) if r["kind"] == "attack" else None,
        "longest_run": metrics.longest_alarm_run(s1, thr1),
        "threshold": round(thr1, 6), "n_windows": len(atk),
    })
    w = sc["d2_windows"]
    atk_w = [x for x in w if x[0] > start and x[0] - 60.0 < end]
    if r["kind"] == "benign":
        atk_w = list(w)
    rows.append({
        "run_id": r["run_id"], "kind": r["kind"], "mode": r["mode"], "family": r["family"],
        "background": r["background"], "seed": r["seed"], "detector": "d2",
        "tpr": round(sum(1 for x in atk_w if x[1] > thr2) / len(atk_w), 4) if atk_w else None,
        "delay_s": next((round(x[0] - start, 1) for x in atk_w if x[1] > thr2), None) if r["kind"] == "attack" else None,
        "longest_run": metrics.longest_alarm_run([x[1] for x in w], thr2),
        "group_flatness": round(sum(x[2] for x in atk_w) / len(atk_w), 4) if atk_w else None,
        "threshold": round(thr2, 6), "n_windows": len(atk_w),
    })
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", default=os.path.join(ROOT, "runs"))
    ap.add_argument("--out", default=os.path.join(ROOT, "runs", "results_real.jsonl"))
    ap.add_argument("--fpr", type=float, default=0.01)
    ap.add_argument("--include-benign", action="store_true")
    args = ap.parse_args()

    runs = load_runs(args.runs)
    b1, b2 = benign_scores(runs)
    if not b1:
        raise SystemExit("no benign runs with scores.json under %s" % args.runs)
    thr1 = metrics.threshold_at_fpr(b1, args.fpr)
    thr2 = metrics.threshold_at_fpr(b2, args.fpr)
    calib = {"fpr": args.fpr, "n_benign_runs": sum(1 for r in runs if r["kind"] == "benign"),
             "d1": {"threshold": round(thr1, 6), "n_scores": len(b1),
                    "observed_fpr": round(sum(1 for s in b1 if s > thr1) / len(b1), 4)},
             "d2": {"threshold": round(thr2, 6), "n_scores": len(b2),
                    "observed_fpr": round(sum(1 for s in b2 if s > thr2) / len(b2), 4)}}
    rows = []
    for r in runs:
        if r["kind"] == "benign" and not args.include_benign:
            continue
        rows.extend(score_run(r, thr1, thr2))
    with open(args.out, "w") as f:
        for row in rows:
            f.write(json.dumps(row, sort_keys=True) + "\n")
    calib_path = os.path.join(os.path.dirname(args.out), "calibration_real.json")
    with open(calib_path, "w") as f:
        json.dump(calib, f, indent=1)
    print(json.dumps(calib))
    print("rows: %d -> %s" % (len(rows), args.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
