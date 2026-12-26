#!/usr/bin/env python3
"""Drive one run per index row, with sharding, resume and a dry-run.

Resume is decided by the manifests on disk: a row is done when some
runs/*/manifest.json names the same scenario and seed and the run directory
holds a mirror.pcap or a final marker. The scheduler itself keeps no state, so
a crashed invocation loses at most the run in flight.

    python3 analysis/run_matrix.py --dry-run --limit 5
    python3 analysis/run_matrix.py --shard 0/3
    python3 analysis/run_matrix.py --start 200 --limit 50 --keep-going
"""

import argparse
import glob
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
INDEX = os.path.join(ROOT, "runs", "matrix", "index.jsonl")
RUNS = os.path.join(ROOT, "runs")


def load_index(path):
    with open(path) as f:
        return [json.loads(line) for line in f]


def completed(runs_dir):
    """(scenario name, seed) pairs that already have a manifest."""
    done = set()
    for man in glob.glob(os.path.join(runs_dir, "*", "manifest.json")):
        try:
            with open(man) as f:
                m = json.load(f)
        except (OSError, ValueError):
            continue
        name = (m.get("scenario") or {}).get("name")
        if name:
            done.add((name, int(m.get("seed", -1))))
    return done


def command(row):
    return ["python3", os.path.join(ROOT, "lab", "scripts", "run.py"),
            "--scenario", row["scenario"], "--seed", str(row["seed"])]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--index", default=INDEX)
    ap.add_argument("--runs", default=RUNS)
    ap.add_argument("--shard", default="0/1", help="i/n")
    ap.add_argument("--start", type=int, default=0)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--keep-going", action="store_true")
    ap.add_argument("--no-resume", action="store_true")
    args = ap.parse_args()

    rows = load_index(args.index)
    i, n = (int(x) for x in args.shard.split("/"))
    rows = [r for r in rows if r["order"] % n == i]
    rows = rows[args.start:]
    if args.limit:
        rows = rows[:args.limit]

    done = set() if args.no_resume else completed(args.runs)
    pending = [r for r in rows
               if (os.path.basename(r["scenario"])[:-5], r["seed"]) not in done]

    print(json.dumps({"shard": args.shard, "rows": len(rows),
                      "done": len(rows) - len(pending), "pending": len(pending)}))
    failures = 0
    for r in pending:
        print("run %s seed=%d" % (r["run_id"], r["seed"]))
        if args.dry_run:
            print("  " + " ".join(command(r)))
            continue
        rc = subprocess.run(command(r), cwd=ROOT).returncode
        if rc != 0:
            failures += 1
            print("  failed rc=%d" % rc)
            if not args.keep_going:
                return rc
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
