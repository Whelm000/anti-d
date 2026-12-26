#!/usr/bin/env python3
"""M2 acceptance: read the two identical T2 runs and check the three criteria
of plan 3.14 against the numbers the runs left on disk.

    python3 analysis/m2_accept.py runs/2026-12-20T08-22_t2_login_bg40_s17 runs/2026-12-20T08-22_t2_login_bg40_s17_k1 \
        --out runs/m2/acceptance.json

1. Uplink utilization in the pre window against the scenario's target (5%).
2. Victim-side P95 latency between the two runs (10%). The headline number is
   the prober's pooled P95 over the three request endpoints (health, login,
   asset) in the attack window; the stream probe holds its connection for a
   fixed 2 s before the first chunk, so it is reported but left out.
3. Output structure: both directories carry the same files.
"""

import argparse
import datetime
import json
import os
import sys


def pct(xs, p):
    xs = sorted(xs)
    if not xs:
        return None
    i = (len(xs) - 1) * p
    lo = int(i)
    hi = min(len(xs) - 1, lo + 1)
    return xs[lo] + (xs[hi] - xs[lo]) * (i - lo)


def rel_diff(a, b):
    return abs(a - b) / ((a + b) / 2.0) if a is not None and b is not None else None


def load_run(rd):
    man = json.load(open(os.path.join(rd, "manifest.json")))
    scn = man["scenario"]
    t0 = datetime.datetime.strptime(man["started_utc"].replace("Z", ""), "%Y-%m-%dT%H:%M:%S.%f").replace(
        tzinfo=datetime.timezone.utc).timestamp()
    pre, dur = float(scn["capture"]["pre_s"]), float(scn["attack"]["duration_s"])
    a, e = t0 + pre, t0 + pre + dur
    probes = []
    with open(os.path.join(rd, "probe.jsonl")) as f:
        for line in f:
            if '"ep"' in line:
                r = json.loads(line)
                if r.get("code") == 200 and "ms" in r:
                    probes.append(r)
    out = {"run_dir": rd, "lab": man.get("lab"), "windows": {}}
    for wname, (lo, hi) in {"pre": (0.0, a), "attack": (a, e), "post": (e, e + 120.0)}.items():
        sel = [r for r in probes if lo <= r["t"] < hi]
        per = {}
        for ep in sorted({r["ep"] for r in sel}):
            xs = [r["ms"] for r in sel if r["ep"] == ep]
            per[ep] = {"n": len(xs), "p50": round(pct(xs, 0.5), 1), "p95": round(pct(xs, 0.95), 1),
                       "p99": round(pct(xs, 0.99), 1)}
        pooled = [r["ms"] for r in sel if r["ep"] != "probe_stream"]
        out["windows"][wname] = {"per_endpoint": per, "pooled_p95": round(pct(pooled, 0.95), 1),
                                 "pooled_p99": round(pct(pooled, 0.99), 1), "pooled_n": len(pooled)}
    rm = json.load(open(os.path.join(rd, "run_metrics.json")))
    out["uplink_utilization"] = rm.get("uplink_utilization")
    out["capture_integrity"] = rm.get("capture_integrity")
    out["d1_max"] = rm.get("d1_max")
    out["d2_windows"] = rm.get("d2_windows")
    out["files"] = sorted(os.listdir(rd))
    out["target_utilization"] = scn["background"]["target_utilization"]
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("runs", nargs="+")
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    runs = [load_run(r) for r in args.runs]
    a, b = runs[0], runs[1]
    target = a["target_utilization"]
    util = [r["uplink_utilization"]["pre"] for r in runs]
    res = {
        "criterion_1_utilization": {
            "target": target, "pre": util,
            "rel_error": [round(u / target - 1.0, 4) for u in util],
            "passed": all(abs(u / target - 1.0) <= 0.05 for u in util),
        },
        "criterion_2_p95": {
            "pooled_attack_p95_ms": [r["windows"]["attack"]["pooled_p95"] for r in runs],
            "pooled_attack_rel_diff": round(rel_diff(*[r["windows"]["attack"]["pooled_p95"] for r in runs]), 4),
            "per_endpoint_attack_p95_ms": {
                ep: [r["windows"]["attack"]["per_endpoint"].get(ep, {}).get("p95") for r in runs]
                for ep in ("probe_health", "probe_login", "probe_asset", "probe_stream")},
            "per_endpoint_rel_diff": {
                ep: round(rel_diff(*[r["windows"]["attack"]["per_endpoint"].get(ep, {}).get("p95") for r in runs]), 4)
                for ep in ("probe_health", "probe_login", "probe_asset", "probe_stream")},
        },
        "criterion_3_structure": {
            "files": [r["files"] for r in runs],
            "same_files": a["files"] == b["files"],
        },
    }
    res["criterion_2_p95"]["passed"] = res["criterion_2_p95"]["pooled_attack_rel_diff"] <= 0.10
    res["runs"] = runs
    text = json.dumps(res, indent=1, ensure_ascii=False)
    if args.out:
        os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
        with open(args.out, "w") as f:
            f.write(text)
    print(json.dumps({k: v for k, v in res.items() if k != "runs"}, indent=1, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
