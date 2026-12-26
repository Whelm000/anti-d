#!/usr/bin/env python3
"""M4 equal-loss anchoring on the real lab: generate strength sweeps, read the
victim state out of the prober log, and fit the 50% success point.

    python3 analysis/anchor.py gen --family http-flood --bg bg40 \
        --strengths 46,50,54,58,62,66,70,76 --seeds 0 --prefix scout
    python3 analysis/anchor.py gen --family http-flood --bg bg40 \
        --strengths 58,60,62,64 --seeds 1,2,3 --prefix cal
    python3 analysis/anchor.py measure --runs runs --out runs/anchor/measure.json
    python3 analysis/anchor.py fit --measure runs/anchor/measure.json --out runs/anchor/anchors.json

Victim state (plan 6.3): the /login success rate the prober sees, one probe
per second during the attack window. A probe counts as a success when it got
an HTTP 200 inside its 5 s timeout. `success_attack` averages the probes over
the whole attack window; `success_first300` is the 5-minute mean the plan
names. Both are kept; the fit uses success_attack, which does not depend on
where in the window the degradation starts.

The fit is a logistic curve success = 1 / (1 + exp(k (r - r50))) with k >= 0
fitted by least squares over the per-run points (seeds pooled, each run one
point, weighted equally). k near zero means a flat curve: the victim does not
care how hard that family hits, which is plan 6.2's first screening criterion.
"""

import argparse
import glob
import json
import math
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

BACKGROUNDS = {
    "bg20": {"clients": 20, "rate_per_min": 286.0, "target_utilization": 0.20},
    "bg40": {"clients": 20, "rate_per_min": 572.0, "target_utilization": 0.40},
    "bg60": {"clients": 20, "rate_per_min": 857.0, "target_utilization": 0.60},
}
FAMILIES = {
    "http-flood": {"mode": "http-flood", "concurrency": 64, "url_weights": {"/login": 1.0}},
    "slowloris": {"mode": "slowloris", "concurrency": 400, "url_weights": {"/login": 1.0}},
    # Screening candidate that stresses the 100 Mbit uplink instead of the login pool:
    # 5 MB per /asset response puts one rps at 40 Mbit/s.
    "asset-flood": {"mode": "http-flood", "concurrency": 64, "url_weights": {"/asset": 1.0}},
}


def gen(args):
    strengths = [float(x) for x in args.strengths.split(",") if x.strip()]
    seeds = [int(x) for x in args.seeds.split(",") if x.strip()]
    sdir = os.path.join(ROOT, "scenarios", "anchor")
    os.makedirs(sdir, exist_ok=True)
    os.makedirs(os.path.join(ROOT, "runs", "anchor"), exist_ok=True)
    rows = []
    for fam in args.family.split(","):
        for bg in args.bg.split(","):
            for r in strengths:
                name = "anchor_%s_%s_r%s" % (fam, bg, ("%g" % r).replace(".", "p"))
                scn = {
                    "name": name, "seed": 0, "control_mode": "cal",
                    "family": fam, "anchor": {"family": fam, "background": bg, "strength_rps": r},
                    "victim": {"ip": "10.20.100.10", "port": 8080},
                    "background": dict(BACKGROUNDS[bg], mix="login:0.55,health:0.35,asset:0.10"),
                    "attack": {"mode": FAMILIES[fam]["mode"], "total_rps": r, "duration_s": 360,
                               "url_weights": FAMILIES[fam]["url_weights"],
                               "concurrency": FAMILIES[fam]["concurrency"],
                               "sources_per_attacker": 32},
                    "capture": {"pre_s": 60, "post_s": 60},
                    "keep_pcap": bool(args.keep_pcap),
                }
                path = os.path.join(sdir, name + ".json")
                with open(path, "w") as f:
                    json.dump(scn, f, indent=1, sort_keys=True)
                for s in seeds:
                    rows.append({"run_id": "%s_s%02d" % (name, s), "scenario": os.path.relpath(path, ROOT),
                                 "seed": s, "family": fam, "background": bg, "mode": "cal",
                                 "strength_rps": r, "order": len(rows)})
    idx = os.path.join(ROOT, "runs", "anchor", "%s_index.jsonl" % args.prefix)
    with open(idx, "w") as f:
        for row in rows:
            f.write(json.dumps(row, sort_keys=True) + "\n")
    print("%d rows -> %s" % (len(rows), idx))


def probe_records(path, t0, a, e):
    """Per-probe /login outcomes with timestamps relative to capture start."""
    out = []
    if not os.path.exists(path):
        return out
    with open(path) as f:
        for line in f:
            if '"probe_login"' not in line:
                continue
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if r.get("ep") != "probe_login":
                continue
            t = r["t"] - t0
            ok = 1 if (r.get("code") == 200 and "ms" in r) else 0
            out.append((t, ok, r.get("ms")))
    return out


def measure(args):
    import datetime
    rows = []
    for man_path in sorted(glob.glob(os.path.join(args.runs, "*", "manifest.json"))):
        rd = os.path.dirname(man_path)
        try:
            man = json.load(open(man_path))
        except ValueError:
            continue
        scn = man.get("scenario") or {}
        if not scn.get("name", "").startswith("anchor_"):
            continue
        t0 = datetime.datetime.strptime(man["started_utc"].replace("Z", ""), "%Y-%m-%dT%H:%M:%S.%f").replace(
            tzinfo=datetime.timezone.utc).timestamp()
        pre, dur = float(scn["capture"]["pre_s"]), float(scn["attack"]["duration_s"])
        a, e = pre, pre + dur
        recs = probe_records(os.path.join(rd, "probe.jsonl"), t0, a, e)
        atk = [x for x in recs if a <= x[0] < e]
        first = [x for x in atk if x[0] < a + 300.0]
        post = [x for x in recs if e <= x[0] < e + 60.0]

        def mean(xs):
            return round(sum(x[1] for x in xs) / len(xs), 4) if xs else None
        lats = sorted(x[2] for x in atk if x[2] is not None)
        row = {"run_dir": os.path.relpath(rd, ROOT), "scenario": scn["name"], "seed": man["seed"],
               "family": (scn.get("anchor") or {}).get("family", scn.get("family")),
               "background": (scn.get("anchor") or {}).get("background"),
               "strength_rps": scn["attack"]["total_rps"],
               "n_attack": len(atk), "success_attack": mean(atk),
               "success_first300": mean(first), "success_post": mean(post),
               "login_p95_ms": round(lats[int(0.95 * len(lats))], 1) if lats else None,
               "login_p50_ms": round(lats[int(0.5 * len(lats))], 1) if lats else None}
        rm = os.path.join(rd, "run_metrics.json")
        if os.path.exists(rm):
            m = json.load(open(rm))
            row["uplink_attack"] = (m.get("uplink_utilization") or {}).get("attack")
        rows.append(row)
    rows.sort(key=lambda r: (r["family"], r["background"], r["strength_rps"], r["seed"]))
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w") as f:
        json.dump(rows, f, indent=1)
    for r in rows:
        print("%-9s %s r=%-5g s=%d n=%3d succ=%.3f first300=%.3f post=%s p95=%s" % (
            r["family"], r["background"], r["strength_rps"], r["seed"], r["n_attack"],
            r["success_attack"] or -1, r["success_first300"] or -1, r["success_post"], r["login_p95_ms"]))
    print("rows: %d -> %s" % (len(rows), args.out))


def logistic(x, r50, k, floor=0.0):
    """Success curve: a logistic fall from 1.0 to a floor. At saturation the
    queue is capped by the generator's in-flight limit, so probes still get
    through now and then and the curve does not reach zero."""
    return floor + (1.0 - floor) / (1.0 + math.exp(k * (x - r50)))


def fit_group(points):
    """Grid + refine fit of the logistic with a floor; returns r50, k, floor, sse."""
    best = None
    xs = [p[0] for p in points]
    lo, hi = min(xs) - 20.0, max(xs) + 20.0

    def sse(r50, k, floor):
        return sum((logistic(x, r50, k, floor) - y) ** 2 for x, y in points)
    for i in range(0, 161):
        r50 = lo + (hi - lo) * i / 160.0
        for k in (0.0, 0.05, 0.1, 0.2, 0.3, 0.5, 0.7, 1.0, 1.5, 2.0, 3.0):
            for floor in (0.0, 0.05, 0.1, 0.15, 0.2, 0.25):
                e = sse(r50, k, floor)
                if best is None or e < best[3]:
                    best = (r50, k, floor, e)
    r50, k, floor, _ = best
    step = (hi - lo) / 160.0
    for _ in range(40):
        cand = [(r50 + step * dx, max(0.0, k + step * dk), min(0.4, max(0.0, floor + step * df)))
                for dx in (-1, -0.5, 0, 0.5, 1) for dk in (-1, -0.5, 0, 0.5, 1)
                for df in (-1, -0.5, 0, 0.5, 1)]
        r50, k, floor, e = min(((a, b, c, sse(a, b, c)) for a, b, c in cand), key=lambda t: t[3])
        step *= 0.6
    return round(r50, 2), round(k, 3), round(floor, 3), round(e, 5)


def fit(args):
    rows = json.load(open(args.measure))
    groups = {}
    for r in rows:
        if r["success_attack"] is None:
            continue
        groups.setdefault((r["family"], r["background"]), []).append((r["strength_rps"], r["success_attack"]))
    out = []
    for (fam, bg), pts in sorted(groups.items()):
        r50_inf, k, floor, sse = fit_group(pts)
        strengths = sorted({p[0] for p in pts})
        # The fit's r50 is the inflection point of a curve whose floor is the
        # residual probe success at saturation. The anchor is the strength
        # where the fitted curve crosses 0.5: solve
        # floor + (1-floor)/(1+exp(k(x-inf))) = 0.5 for x.
        r50 = r50_inf
        if k > 0 and floor < 0.5:
            r50 = r50_inf + math.log((1.0 - floor) / (0.5 - floor) - 1.0) / k
        out.append({"family": fam, "background": bg, "n_runs": len(pts), "strengths": strengths,
                    "r50_rps": round(r50, 2), "inflection_rps": r50_inf,
                    "slope_k_per_rps": k, "floor": floor, "sse": sse,
                    "saturated": k < 0.05, "points": [[p[0], p[1]] for p in pts]})
        print("%-11s %s n=%2d strengths=%s  r50(50%%)=%.2f rps  inflection=%.2f  k=%.3f  floor=%.2f  sse=%.4f" % (
            fam, bg, len(pts), strengths, r50, r50_inf, k, floor, sse))
    with open(args.out, "w") as f:
        json.dump(out, f, indent=1)
    print("-> %s" % args.out)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("gen")
    g.add_argument("--family", default="http-flood")
    g.add_argument("--bg", default="bg40")
    g.add_argument("--strengths", required=True)
    g.add_argument("--seeds", default="0")
    g.add_argument("--prefix", default="scout")
    g.add_argument("--keep-pcap", action="store_true")
    g.set_defaults(func=gen)
    m = sub.add_parser("measure")
    m.add_argument("--runs", default=os.path.join(ROOT, "runs"))
    m.add_argument("--out", default=os.path.join(ROOT, "runs", "anchor", "measure.json"))
    m.set_defaults(func=measure)
    f = sub.add_parser("fit")
    f.add_argument("--measure", default=os.path.join(ROOT, "runs", "anchor", "measure.json"))
    f.add_argument("--out", default=os.path.join(ROOT, "runs", "anchor", "anchors.json"))
    f.set_defaults(func=fit)
    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    sys.exit(main())
