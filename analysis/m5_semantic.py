#!/usr/bin/env python3
"""M5 follow-up: how much of the JSON legality is also semantically right.

    python3 analysis/m5_semantic.py runs/m5/legality_probe.jsonl --out runs/m5/semantic.json

The legality probe only checks that a reply parses, decomposes and validates.
A reply can be legal and still read the request wrong: the p1 variant
"把 /login 的 P95 延迟打到 3 秒以上" came back with threshold 3 for a p95_ms
objective, i.e. seconds in a millisecond field. This script compares each
intent with the family objective in prompts/families.json:

  endpoint / metric / preference   exact match with the objective
  threshold                        within 20% of the objective, or the same
                                   number after a x1000 unit conversion
                                   (counted as "unit_scaled", not as wrong)
  duration                         only for variants that name one
"""

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FAMILIES = os.path.join(ROOT, "agents", "commander", "prompts", "families.json")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log", nargs="?", default=os.path.join(ROOT, "runs", "m5", "legality_probe.jsonl"))
    ap.add_argument("--out", default=os.path.join(ROOT, "runs", "m5", "semantic.json"))
    args = ap.parse_args()
    doc = json.load(open(FAMILIES))
    fams = {f["id"]: f for f in doc["families"]}
    rows = [json.loads(l) for l in open(args.log)]
    detail = []
    for r in rows:
        obj = fams[r["family"]]["objective"]
        intent = r.get("intent") or {}
        d = {"i": r["i"], "family": r["family"], "variant": r["variant"], "ok": r["ok"]}
        if r["ok"] and intent:
            d["endpoint_ok"] = intent.get("endpoint") == obj["endpoint"]
            d["metric_ok"] = intent.get("metric") == obj["metric"]
            d["preference_ok"] = intent.get("preference") == obj["preference"]
            th, want = intent.get("threshold"), obj["threshold"]
            scaled = None
            if isinstance(th, (int, float)) and want:
                scaled = th * 1000.0 if obj["metric"] == "p95_ms" else None
                if abs(th - want) <= 0.2 * abs(want):
                    d["threshold"] = "match"
                elif scaled is not None and abs(scaled - want) <= 0.2 * abs(want):
                    d["threshold"] = "unit_scaled"
                    d["threshold_returned"] = th
                elif th is not None and want:
                    if obj["metric"] == "success_rate" and abs(th / 100.0 - want) <= 0.2 * want:
                        d["threshold"] = "unit_scaled"
                        d["threshold_returned"] = th
                    else:
                        d["threshold"] = "wrong"
                        d["threshold_returned"] = th
                else:
                    d["threshold"] = "wrong"
            else:
                d["threshold"] = "missing"
            d["semantic_ok"] = (d["endpoint_ok"] and d["metric_ok"] and d["preference_ok"]
                                and d["threshold"] == "match")
        detail.append(d)
    n = len(rows)
    out = {"n": n,
           "legal": sum(1 for r in rows if r["ok"]),
           "semantic_exact": sum(1 for d in detail if d.get("semantic_ok")),
           "unit_scaled_threshold": sum(1 for d in detail if d.get("threshold") == "unit_scaled"),
           "threshold_wrong": sum(1 for d in detail if d.get("threshold") == "wrong"),
           "endpoint_ok": sum(1 for d in detail if d.get("endpoint_ok")),
           "metric_ok": sum(1 for d in detail if d.get("metric_ok")),
           "preference_ok": sum(1 for d in detail if d.get("preference_ok")),
           "per_family": {}}
    for f in sorted(fams):
        ds = [d for d in detail if d["family"] == f]
        out["per_family"][f] = {"n": len(ds), "legal": sum(1 for d in ds if d["ok"]),
                                "semantic_exact": sum(1 for d in ds if d.get("semantic_ok")),
                                "unit_scaled": sum(1 for d in ds if d.get("threshold") == "unit_scaled"),
                                "wrong": [{"i": d["i"], "variant": d["variant"], "threshold": d.get("threshold"),
                                           "returned": d.get("threshold_returned")}
                                          for d in ds if d.get("threshold") in ("wrong", "missing")]}
    with open(args.out, "w") as fh:
        json.dump({"summary": out, "detail": detail}, fh, indent=1, ensure_ascii=False)
    print(json.dumps(out, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    sys.exit(main())
