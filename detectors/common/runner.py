#!/usr/bin/env python3
"""Drive every detector over one pcap and merge the verdicts.

Each detector runs as its own process so a slow one (Kitsune) cannot starve the
others and so a crash is contained. The runner only orchestrates: it finds the
calibration file, calls the detector CLI, and concatenates the JSONL outputs.

    runner.py --pcap runs/x/mirror.pcap --run-id t2_s17 --out runs/x/detections
"""

import argparse
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DETECTORS_DIR = os.path.dirname(HERE)
ROOT = os.path.dirname(DETECTORS_DIR)
CALIB_DIR = os.path.join(ROOT, "data", "calibration")

# detector directory -> command template; {args} is filled by the runner
DETECTORS = {
    "d1": ("d1_entropy", [sys.executable, "detector.py"]),
    "d2": ("d2_spectral", [sys.executable, "detector.py"]),
    "d3": ("d3_kitsune", [sys.executable, "detector.py", "--model",
                          os.environ.get("KITSUNE_MODEL", "/models/d3")]),
}


def available(only=None):
    out = []
    for key, (folder, cmd) in DETECTORS.items():
        if only and key not in only:
            continue
        det_dir = os.path.join(DETECTORS_DIR, folder)
        calib = os.path.join(CALIB_DIR, folder + ".json")
        if os.path.exists(os.path.join(det_dir, "detector.py")):
            out.append((key, folder, det_dir, cmd, calib))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap", required=True)
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--out", required=True, help="directory for per-detector JSONL")
    ap.add_argument("--only", default="", help="comma list, e.g. d1,d2")
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    only = [x.strip() for x in args.only.split(",") if x.strip()]
    merged = os.path.join(args.out, "detections.jsonl")
    total = 0
    with open(merged, "w") as mf:
        for key, folder, det_dir, cmd, calib in available(only):
            out = os.path.join(args.out, "%s.jsonl" % folder)
            if not os.path.exists(calib):
                print("%s: skipped, no calibration at %s" % (key, calib))
                continue
            rc = subprocess.run(cmd + ["--pcap", args.pcap, "--calib", calib,
                                       "--out", out, "--run-id", args.run_id], cwd=det_dir)
            if rc.returncode != 0:
                print("%s: exited %d" % (key, rc.returncode))
                continue
            with open(out) as f:
                lines = f.readlines()
            mf.writelines(lines)
            total += len(lines)
            print("%s: %d records" % (key, len(lines)))
    print(json.dumps({"run_id": args.run_id, "records": total, "merged": merged}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
