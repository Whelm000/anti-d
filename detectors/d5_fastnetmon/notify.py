#!/usr/bin/env python3
"""FastNetMon notify hook: one JSON line per ban/unban event.

FastNetMon Community calls a script with --key value pairs when a host crosses
a threshold. Point `notify_script_path` at this file and every event lands in
one JSONL stream that the adapter folds into detection windows.

    notify.py --exceeded-pps 120000 --ip 10.20.10.11 --action ban

The record keeps the raw pairs under "reason" so a later analysis can separate
pps-triggered bans from bps-triggered ones without re-running anything.
"""

import json
import os
import sys
import time

OUT = os.environ.get("D5_ALERTS", "/runs/current/fastnetmon.jsonl")
_TOP = ("ip", "action", "attack_type", "attack_direction")


def parse_pairs(argv):
    rec = {"t": time.time(), "ip": "", "action": "unknown", "reason": {}}
    i = 0
    while i < len(argv):
        a = argv[i]
        if a.startswith("--"):
            key = a[2:].replace("-", "_")
            if i + 1 < len(argv) and not argv[i + 1].startswith("--"):
                val = argv[i + 1]
                i += 2
            else:
                val = "1"
                i += 1
            if key in _TOP:
                rec[key] = val
            else:
                rec["reason"][key] = val
        else:
            i += 1
    return rec


def main():
    rec = parse_pairs(sys.argv[1:])
    path = os.environ.get("D5_ALERTS", OUT)
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, exist_ok=True)
    with open(path, "a") as f:
        f.write(json.dumps(rec) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
