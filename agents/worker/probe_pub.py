#!/usr/bin/env python3
"""Prober publisher: turns the prober's JSONL log into blackboard state.

The closed-loop workers read `campaign.<id>.state.prober` every second, the
same message the in-process simulator publishes. On the real lab the prober
container writes probe.jsonl; this process tails it and publishes one state
message per second:

    victim_p95_ms   P95 of the /login probe latencies in the last 30 s
                    (null while fewer than three probes exist)
    recent_p95_ms   the same statistic over the last 8 s only (about 3-4
                    probes, null while there is no successful probe in it).
                    The 30 s window holds about 16 probes and the 0.95 index
                    then lands on the largest one, so one slow probe keeps
                    victim_p95_ms high for 30 s after the victim queue has
                    drained. The workers' 1 s correction reads this fresh
                    reading instead (plan A-15).
    n_recent        successful /login probes behind recent_p95_ms
    err_rate        1 - (/login probes with HTTP 200) / (all /login probes)
                    over the same window

It is a host-side process because the prober container only speaks HTTP to the
victim; nothing here touches the wire.

    python3 agents/worker/probe_pub.py --probe runs/<run>/probe.jsonl \
        --nats 127.0.0.1:4222 --campaign c1 --duration 360
"""

import argparse
import asyncio
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from common import schema  # noqa: E402
from common.bus import LocalBus, NatsBus  # noqa: E402

WINDOW_S = 30.0
RECENT_S = 8.0


class Tail:
    def __init__(self, path):
        self.path = path
        self.pos = 0
        self.recs = []

    def poll(self):
        if not os.path.exists(self.path):
            return
        with open(self.path) as f:
            f.seek(self.pos)
            for line in f:
                if not line.endswith("\n"):
                    break
                self.pos += len(line)
                if '"probe_login"' not in line:
                    continue
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                if r.get("ep") == "probe_login":
                    ok = 1 if (r.get("code") == 200 and "ms" in r) else 0
                    self.recs.append((r["t"], ok, r.get("ms")))

    def state(self, now):
        recent = [r for r in self.recs if now - WINDOW_S <= r[0] <= now]
        lats = sorted(r[2] for r in recent if r[1] and r[2] is not None)
        p95 = None
        if len(lats) >= 3:
            p95 = round(lats[min(len(lats) - 1, int(0.95 * len(lats)))], 1)
        # Fresh reading for the 1 s correction: the same statistic over the
        # last RECENT_S seconds only (about 3 probes at one probe per ~1.9 s).
        fresh = [r for r in recent if r[1] and r[2] is not None and now - RECENT_S <= r[0] <= now]
        fresh_lats = sorted(r[2] for r in fresh)
        recent_p95 = None
        if fresh_lats:
            recent_p95 = round(fresh_lats[min(len(fresh_lats) - 1, int(0.95 * len(fresh_lats)))], 1)
        err = round(1.0 - sum(r[1] for r in recent) / len(recent), 4) if recent else 0.0
        return {"p95": p95, "recent_p95": recent_p95, "n_recent": len(fresh_lats),
                "err_rate": err, "n_window": len(recent),
                "n_total": len(self.recs), "ok_total": sum(r[1] for r in self.recs)}


async def run(args):
    bus = LocalBus()
    if args.nats:
        host, _, port = args.nats.partition(":")
        bus = NatsBus(host or "127.0.0.1", int(port or 4222))
    await bus.start()
    tail = Tail(args.probe)
    t0 = time.monotonic()
    k = 0
    while time.monotonic() - t0 < args.duration:
        tail.poll()
        s = tail.state(time.time())
        msg = schema.state(from_agent="prober", t=round(time.monotonic() - t0, 3), version=0,
                           role="prober", allocated_rps=0.0, desired_rps=0.0,
                           sent=s["n_total"], completed=s["ok_total"], in_flight=0,
                           err_rate=s["err_rate"], own_latency_ms=s["p95"] or 0.0,
                           victim_p95_ms=s["p95"])
        msg["n_window"] = s["n_window"]
        msg["recent_p95_ms"] = s["recent_p95"]
        msg["n_recent"] = s["n_recent"]
        await bus.publish("campaign.%s.state.prober" % args.campaign, msg)
        k += 1
        if args.log and k % 5 == 0:
            with open(args.log, "a") as f:
                f.write(json.dumps({"t": msg["t"], **s}) + "\n")
        await asyncio.sleep(max(0.05, 1.0 - ((time.monotonic() - t0) % 1.0)))
    await bus.close()
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--probe", required=True)
    ap.add_argument("--nats", default="127.0.0.1:4222")
    ap.add_argument("--campaign", default="c1")
    ap.add_argument("--duration", type=float, default=360.0)
    ap.add_argument("--log", default="")
    args = ap.parse_args()
    return asyncio.run(run(args))


if __name__ == "__main__":
    sys.exit(main())
