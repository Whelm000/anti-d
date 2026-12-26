#!/usr/bin/env python3
"""D4: Suricata offline replay with ET Open plus the local rate rules.

Suricata's verdicts are events, not scores, so the adapter's job is to run the
engine, then fold eve.json into the same 1 s window record every other detector
writes. The score is the number of alerts in the window; the alarm fires when
that count reaches `min_alerts` (default 1, which is how Suricata is normally
operated — one rule hit is an alert).

Two modes:
    --pcap run.pcap      run `suricata -r` into a temp dir, then parse eve.json
    --eve eve.json       parse an existing log (used by tests and re-analysis)

    detector.py --pcap x.pcap --out d4.jsonl --run-id t2_s17
"""

import argparse
import collections
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.schema import record, write_jsonl  # noqa: E402

DETECTOR_ID = "d4_suricata"
HERE = os.path.dirname(os.path.abspath(__file__))


def parse_eve(path, t0=None):
    """Fold alert events into (window_start, count) pairs."""
    per_sec = collections.Counter()
    first = None
    with open(path) as f:
        for line in f:
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            if ev.get("event_type") != "alert":
                continue
            ts = ev.get("timestamp", "")
            sec = _epoch(ts)
            if sec is None:
                continue
            if first is None:
                first = sec
            per_sec[int(sec - (t0 if t0 is not None else first))] += 1
    return per_sec


def _epoch(iso):
    """Parse Suricata's 2026-12-15T10:00:00.123456+0000 timestamps."""
    if not iso:
        return None
    try:
        from datetime import datetime
        base, _, off = iso.partition("+")
        dt = datetime.strptime(base.rstrip("Z")[:26], "%Y-%m-%dT%H:%M:%S.%f")
        import calendar
        return calendar.timegm(dt.timetuple()) + dt.microsecond / 1e6
    except ValueError:
        return None


def run_suricata(pcap, rules=None, config=None):
    if not shutil.which("suricata"):
        raise SystemExit("suricata binary not found; run inside the d4 image")
    workdir = tempfile.mkdtemp(prefix="d4_")
    cmd = ["suricata", "-r", pcap, "-l", workdir, "-k", "none"]
    if rules:
        cmd += ["-S", rules]
    if config:
        cmd += ["-c", config]
    subprocess.run(cmd, check=True, capture_output=True, text=True)
    return os.path.join(workdir, "eve.json")


def records_from_counts(per_sec, run_id, min_alerts=1):
    recs = []
    if not per_sec:
        return recs
    for sec in range(0, max(per_sec) + 1):
        c = per_sec.get(sec, 0)
        recs.append(record(run_id, DETECTOR_ID, sec, sec + 1, c, c >= min_alerts))
    return recs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap")
    ap.add_argument("--eve")
    ap.add_argument("--rules", default=os.path.join(HERE, "local.rules"))
    ap.add_argument("--config")
    ap.add_argument("--out", required=True)
    ap.add_argument("--run-id", default="unknown")
    ap.add_argument("--min-alerts", type=int, default=1)
    args = ap.parse_args()

    eve = args.eve
    if not eve:
        if not args.pcap:
            raise SystemExit("need --pcap or --eve")
        eve = run_suricata(args.pcap, rules=args.rules, config=args.config)
    recs = records_from_counts(parse_eve(eve), args.run_id, args.min_alerts)
    write_jsonl(args.out, recs)
    alarms = sum(1 for r in recs if r["alarm"])
    print("%s: %d windows, %d alarmed" % (DETECTOR_ID, len(recs), alarms))
    return 0


if __name__ == "__main__":
    sys.exit(main())
