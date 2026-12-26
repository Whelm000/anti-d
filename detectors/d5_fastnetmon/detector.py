#!/usr/bin/env python3
"""D5: FastNetMon Community, folded into the common window format.

D5 is the only detector on the live path: it reads sFlow from the core switch
and bans a source when its bps/pps crosses the host threshold. Its decision
is the ban event, so the adapter's job is to place those events on the run's
relative timeline and count them per second.

    detector.py --alerts /runs/x/fastnetmon.jsonl --t0 1765800000.0 \
                --out d5.jsonl --run-id t2_s17

`--t0` is the capture start in epoch seconds (the runner writes it into the
manifest). Without it the first alert becomes the origin, which is fine for
syntax checks but wrong for comparing first-alarm delay.
"""

import argparse
import collections
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.schema import record, write_jsonl  # noqa: E402

DETECTOR_ID = "d5_fastnetmon"


def load_alerts(path):
    out = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return out


def fold(alerts, t0=None, min_alerts=1):
    """[(t_start, count)] with one entry per second that saw an alert."""
    if not alerts:
        return []
    if t0 is None:
        t0 = min(a["t"] for a in alerts)
    per_sec = collections.Counter()
    for a in alerts:
        if a.get("action") not in ("ban", "ban_for_pps", "ban_for_bandwidth", "ban_for_flows", "unknown"):
            continue
        per_sec[int(a["t"] - t0)] += 1
    return [(float(s), per_sec[s]) for s in sorted(per_sec)]


def run(alerts_path, t0, run_id, min_alerts=1):
    recs = []
    for t_start, count in fold(load_alerts(alerts_path), t0):
        recs.append(record(run_id, DETECTOR_ID, t_start, t_start + 1.0, count, count >= min_alerts,
                           alerts=count))
    return recs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--alerts", required=True)
    ap.add_argument("--t0", type=float)
    ap.add_argument("--out", required=True)
    ap.add_argument("--run-id", default="unknown")
    ap.add_argument("--min-alerts", type=int, default=1)
    args = ap.parse_args()
    recs = run(args.alerts, args.t0, args.run_id, args.min_alerts)
    write_jsonl(args.out, recs)
    print("%s: %d windows, %d alarms" % (DETECTOR_ID, len(recs), sum(1 for r in recs if r["alarm"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
