#!/usr/bin/env python3
"""Results table and pairwise comparisons (M8 / plan 6.7).

    python3 analysis/report.py --results runs/results.jsonl --out runs/results.md \
        --pairs b1:b3,b3:t2,t1:t2,t2:t3

Main table: per grouping and detector, mean TPR at 1% FPR, mean first-alarm
delay, mean longest alarm run. For the synthetic traces the grouping is the
trace kind; for matrix runs it is mode x family.

Pairwise table: per family and detector, the mean paired difference between
two modes over their common seeds, a percentile bootstrap CI, a paired
permutation p-value, and BH-adjusted p-values across all comparisons.
"""

import argparse
import json
import os
import sys
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import stats  # noqa: E402


def load(path):
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def group_rows(rows):
    keys = ["mode", "family"] if any("mode" in r for r in rows) else ["kind"]
    groups = defaultdict(lambda: defaultdict(list))
    for r in rows:
        g = tuple(r.get(k) for k in keys)
        groups[g][r["detector"]].append(r)
    return keys, groups


def mean_or_none(xs):
    xs = [x for x in xs if x is not None]
    return None if not xs else round(sum(xs) / len(xs), 4)


def main_table(rows):
    keys, groups = group_rows(rows)
    out = ["| " + " | ".join(keys) + " | detector | TPR@1%FPR | delay s | longest run | n |",
           "|" + "---|" * (len(keys) + 5)]
    for g in sorted(groups, key=lambda x: tuple(str(v) for v in x)):
        for det in sorted(groups[g]):
            rs = groups[g][det]
            out.append("| " + " | ".join(str(v) for v in g) + " | %s | %s | %s | %s | %d |" % (
                det, mean_or_none(r.get("tpr") for r in rs),
                mean_or_none(r.get("delay_s") for r in rs),
                mean_or_none(r.get("longest_run") for r in rs), len(rs)))
    return "\n".join(out)


def pairwise(rows, pairs, q=0.05):
    """Paired comparisons over seeds; requires mode/seed fields."""
    if not rows or "mode" not in rows[0] or "seed" not in rows[0]:
        return "_No mode/seed columns in these results; pairwise table skipped._"
    by = defaultdict(dict)
    for r in rows:
        by[(r.get("family"), r["detector"], r["mode"])][r["seed"]] = r.get("tpr")
    families = sorted(set(k[0] for k in by))
    detectors = sorted(set(k[1] for k in by))
    records = []
    for fam in families:
        for det in detectors:
            for a, b in pairs:
                ra = by.get((fam, det, a), {})
                rb = by.get((fam, det, b), {})
                seeds = sorted(set(ra) & set(rb))
                xs = [ra[s] for s in seeds if ra[s] is not None and rb[s] is not None]
                ys = [rb[s] for s in seeds if ra[s] is not None and rb[s] is not None]
                if len(xs) < 3:
                    continue
                diffs = [y - x for x, y in zip(xs, ys)]
                p = stats.paired_permutation(xs, ys, n=2000, seed=11)
                lo, hi = stats.bootstrap_ci(diffs, n=2000, seed=13)
                records.append({"family": fam, "detector": det, "a": a, "b": b,
                                "delta": round(stats.mean(diffs), 4), "ci": [lo, hi],
                                "p": p, "n": len(xs)})
    rej, adj = stats.benjamini_hochberg([r["p"] for r in records], q=q)
    out = ["| family | detector | a | b | mean(b-a) | 95%% CI | p | p_BH | FDR<%.2f |" % q,
           "|---|---|---|---|---|---|---|---|---|"]
    for r, ok, pa in zip(records, rej, adj):
        out.append("| %s | %s | %s | %s | %s | [%s, %s] | %s | %s | %s |" % (
            r["family"], r["detector"], r["a"], r["b"], r["delta"],
            r["ci"][0], r["ci"][1], r["p"], pa, "yes" if ok else "no"))
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", required=True)
    ap.add_argument("--out", default="")
    ap.add_argument("--pairs", default="b1:b3,b3:t2,t1:t2,t2:t3")
    args = ap.parse_args()

    rows = load(args.results)
    pairs = [tuple(x.split(":")) for x in args.pairs.split(",") if ":" in x]
    text = "# Results\n\n## Main table\n\n%s\n\n## Pairwise\n\n%s\n" % (
        main_table(rows), pairwise(rows, pairs))
    print(text)
    if args.out:
        os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
        with open(args.out, "w") as f:
            f.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
