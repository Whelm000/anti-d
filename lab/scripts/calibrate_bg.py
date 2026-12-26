#!/usr/bin/env python3
"""Background calibration (M2): find the session rate that puts the victim's
100 Mbit uplink at 20%, 40% and 60% utilization.

    python3 lab/scripts/calibrate_bg.py --rates 150,300,600,900 --duration 30

For every candidate rate the 20 bgclient containers run the scenario mix for
`duration` seconds; utilization is the bytes the victim sent out of eth1
(tc qdisc counter, the 100 Mbit uplink) divided by the link capacity times the
window. The result is written to data/bg/calibration.json. Run under
`sg docker -c ...` because it drives docker exec.
"""

import argparse
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run  # noqa: E402

CAPACITY_BPS = 100e6
MIX = "login:0.55,health:0.35,asset:0.10"


def start_bg(rate_per_min, duration_s, seed):
    n = run.PARAMS["bgclients"]["count"]
    for i in range(n):
        node = "%s-%02d" % (run.PARAMS["bgclients"]["prefix"], i + 1)
        run.sh("docker exec -d %s%s env BG_DURATION_S=%d BG_RATE_PER_MIN=%.2f BG_MIX=%s BG_SEED=%d "
               "python3 -u /srv/bgclient.py" % (run.PREFIX, node, duration_s, rate_per_min / n, MIX, seed),
               check=False)


STOP_PY = ("import os,signal;"
           "me=os.getpid();"
           "[os.kill(int(p),signal.SIGTERM) for p in os.listdir('/proc') if p.isdigit() and int(p)!=me "
           "and 'bgclient.py' in open('/proc/%s/cmdline'%p,'rb').read().decode('latin-1','ignore')]")


def stop_bg():
    nodes = ["%s-%02d" % (run.PARAMS["bgclients"]["prefix"], i + 1)
             for i in range(run.PARAMS["bgclients"]["count"])] + ["prober"]
    for node in nodes:
        run.sh("docker exec %s%s python3 -c %s" % (run.PREFIX, node, json.dumps(STOP_PY)), check=False)


def tc_sent(node="victim", dev="eth1"):
    out = run.sh("docker exec %s%s tc -s qdisc show dev %s" % (run.PREFIX, node, dev), check=False)
    for line in out.splitlines():
        if "Sent" in line:
            return int(line.split()[1])
    return None


def victim_bytes_out():
    out = run.sh("docker exec %s%s python3 -c \"import urllib.request;print(urllib.request.urlopen("
                 "'http://127.0.0.1:8080/metrics').read().decode())\"" % (run.PREFIX, "victim"), check=False)
    for line in out.splitlines():
        if line.startswith("victim_bytes_out_total"):
            return int(line.split()[-1])
    return None


def measure(rate, duration, seed, warmup=5.0):
    stop_bg()
    time.sleep(1.0)
    start_bg(rate, int(warmup + duration + 15), seed)
    time.sleep(warmup)
    t0 = time.time()
    b0, v0 = tc_sent(), victim_bytes_out()
    time.sleep(duration)
    b1, v1 = tc_sent(), victim_bytes_out()
    dt = time.time() - t0
    stop_bg()
    util = (b1 - b0) * 8.0 / (CAPACITY_BPS * dt)
    util_metric = (v1 - v0) * 8.0 / (CAPACITY_BPS * dt)
    return {"rate_per_min": rate, "seconds": round(dt, 2), "uplink_bytes": b1 - b0,
            "utilization": round(util, 4), "utilization_metric": round(util_metric, 4),
            "mbps": round((b1 - b0) * 8.0 / dt / 1e6, 2)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rates", default="150,300,600,900")
    ap.add_argument("--duration", type=float, default=30.0)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--targets", default="0.2,0.4,0.6")
    ap.add_argument("--out", default=os.path.join(run.ROOT, "data", "bg", "calibration.json"))
    args = ap.parse_args()

    rows = []
    for r in [float(x) for x in args.rates.split(",")]:
        row = measure(r, args.duration, args.seed)
        rows.append(row)
        print(json.dumps(row))
    # Utilization is linear in the request rate as long as the uplink is not
    # congested: pick the rate that hits each target from the measured slope.
    slope = sum(x["utilization"] for x in rows) / sum(x["rate_per_min"] for x in rows) if rows else 0
    picks = {}
    for t in [float(x) for x in args.targets.split(",")]:
        picks[str(t)] = {"rate_per_min": round(t / slope, 1) if slope > 0 else None,
                         "predicted_utilization": round(slope * (t / slope), 4) if slope > 0 else None}
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w") as f:
        json.dump({"capacity_bps": CAPACITY_BPS, "mix": MIX, "clients": run.PARAMS["bgclients"]["count"],
                   "measured": rows, "picks": picks}, f, indent=1)
    print("picks: %s" % json.dumps(picks))
    print("written: %s" % args.out)


if __name__ == "__main__":
    main()
