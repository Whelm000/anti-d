#!/usr/bin/env python3
"""Generate the M7 main matrix: scenarios, index, and the run order.

Dimensions (plan 6.4): 6 modes x 2 families x 3 backgrounds x 30 seeds = 1080
runs. Scenarios are written once per cell; the index carries one row per run
so the scheduler can shard, resume, and shuffle.

Run order: rows are grouped by seed and shuffled inside the seed, so a host
that drifts over an afternoon spreads the drift across modes instead of
loading it onto whichever mode runs last.

The strength column is a placeholder until M4 anchors B-mode strengths at
equal loss; every scenario carries "strength_placeholder": true so a mixed-up
results directory cannot silently pass as anchored.

    python3 analysis/matrix.py --scenarios scenarios/matrix --index runs/matrix/index.jsonl
"""

import argparse
import hashlib
import json
import os
import sys

MODES = ["b1", "b2", "b3", "t1", "t2", "t3"]

# /login CPU exhaustion vs connection-table exhaustion: two different
# resources, which is plan 6.2's second selection criterion.
FAMILIES = {
    "http-flood": {"mode": "http-flood", "total_rps": 40.0, "concurrency": 64,
                   "url_weights": {"/login": 1.0}},
    "slowloris": {"mode": "slowloris", "total_rps": 30.0, "concurrency": 400,
                  "url_weights": {"/login": 1.0}},
}

# Rates come from the M2 calibration on the real host (lab/scripts/calibrate_bg.py,
# data/bg/calibration_final.json): the session mix puts about 0.07% of the
# 100 Mbit victim uplink per request/minute into use, so 20/40/60% land at
# 286/572/857 requests per minute. All 20 bgclient containers are used at every
# level; only the per-client rate changes.
BACKGROUNDS = {
    "bg20": {"clients": 20, "rate_per_min": 286.0, "target_utilization": 0.20},
    "bg40": {"clients": 20, "rate_per_min": 572.0, "target_utilization": 0.40},
    "bg60": {"clients": 20, "rate_per_min": 857.0, "target_utilization": 0.60},
}

SEEDS = list(range(30))


def cell_name(mode, family, bg):
    return "%s_%s_%s" % (mode, family, bg)


def scenario_for(mode, family, bg):
    fam = FAMILIES[family]
    bgc = BACKGROUNDS[bg]
    return {
        "name": cell_name(mode, family, bg),
        "seed": 0,
        "control_mode": mode,
        "family": family,
        "strength_placeholder": True,
        "victim": {"ip": "10.20.100.10", "port": 8080},
        "background": {
            "clients": bgc["clients"],
            "rate_per_min": bgc["rate_per_min"],
            "mix": "login:0.55,health:0.35,asset:0.10",
            "target_utilization": bgc["target_utilization"],
        },
        "attack": {
            "mode": fam["mode"],
            "total_rps": fam["total_rps"],
            "duration_s": 360,
            "url_weights": fam["url_weights"],
            "concurrency": fam["concurrency"],
            "sources_per_attacker": 32,
        },
        "capture": {"pre_s": 60, "post_s": 60},
        "keep_pcap": True,
    }


def rows(scenarios_dir):
    scn_dir_rel = os.path.relpath(scenarios_dir, os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))))
    out = []
    for mode in MODES:
        for family in FAMILIES:
            for bg in BACKGROUNDS:
                path = os.path.join(scn_dir_rel, cell_name(mode, family, bg) + ".json")
                for seed in SEEDS:
                    out.append({
                        "run_id": "%s_s%02d" % (cell_name(mode, family, bg), seed),
                        "scenario": path,
                        "seed": seed,
                        "mode": mode,
                        "family": family,
                        "background": bg,
                    })
    # Group by seed, shuffle cells inside the seed with a stable key.
    def key(r):
        h = hashlib.sha256((r["run_id"] + "#order").encode()).hexdigest()
        return (r["seed"], int(h[:8], 16))
    out.sort(key=key)
    for i, r in enumerate(out):
        r["order"] = i
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenarios", default="scenarios/matrix")
    ap.add_argument("--index", default="runs/matrix/index.jsonl")
    ap.add_argument("--check", action="store_true", help="only verify the index")
    args = ap.parse_args()

    if not args.check:
        os.makedirs(args.scenarios, exist_ok=True)
        for mode in MODES:
            for family in FAMILIES:
                for bg in BACKGROUNDS:
                    scn = scenario_for(mode, family, bg)
                    path = os.path.join(args.scenarios, scn["name"] + ".json")
                    with open(path, "w") as f:
                        json.dump(scn, f, indent=1, sort_keys=True)
        os.makedirs(os.path.dirname(args.index), exist_ok=True)
        rs = rows(args.scenarios)
        with open(args.index, "w") as f:
            for r in rs:
                f.write(json.dumps(r, sort_keys=True) + "\n")
        print(json.dumps({"scenarios": len(MODES) * len(FAMILIES) * len(BACKGROUNDS),
                          "rows": len(rs), "index": args.index}))

    with open(args.index) as f:
        rs = [json.loads(line) for line in f]
    ids = [r["run_id"] for r in rs]
    assert len(set(ids)) == len(ids), "duplicate run ids"
    assert [r["order"] for r in rs] == list(range(len(rs))), "order not dense"
    per_mode = {m: sum(1 for r in rs if r["mode"] == m) for m in MODES}
    print(json.dumps({"rows": len(rs), "per_mode": per_mode,
                      "seeds": len(set(r["seed"] for r in rs))}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
