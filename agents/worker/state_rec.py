#!/usr/bin/env python3
"""Record every campaign state message to a JSONL file.

The workers publish one state message per second (sent, completed, in_flight,
allocated_rps, desired_rps, role, ...) on campaign.<id>.state.<agent>, and the
prober publishes on campaign.<id>.state.prober. Until the fourth campaign
nothing wrote those messages to disk, so the real group rate could only be
reconstructed from the plans, not measured. This host-side recorder subscribes
to the same wildcard the commander uses and appends each message with its
arrival time:

    {"rx": 1766..., "subject": "campaign.c1.state.attacker-01", "state": {...}}

    python3 agents/worker/state_rec.py --nats 127.0.0.1:4222 --campaign c1 \
        --duration 915 --out runs/<run>/states.jsonl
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

from common.bus import LocalBus, NatsBus  # noqa: E402


async def run(args):
    bus = LocalBus()
    if args.nats:
        host, _, port = args.nats.partition(":")
        bus = NatsBus(host or "127.0.0.1", int(port or 4222))
    await bus.start()
    fh = open(args.out, "a", buffering=1) if args.out else None
    n = [0]

    async def on_state(subject, payload):
        n[0] += 1
        if fh:
            fh.write(json.dumps({"rx": round(time.time(), 3), "subject": subject,
                                 "state": payload}) + "\n")

    await bus.subscribe("campaign.%s.state.>" % args.campaign, on_state)
    t0 = time.monotonic()
    while time.monotonic() - t0 < args.duration:
        await asyncio.sleep(0.5)
    await bus.close()
    if fh:
        fh.close()
    return n[0]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--nats", default="127.0.0.1:4222")
    ap.add_argument("--campaign", required=True)
    ap.add_argument("--duration", type=float, default=360.0)
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    n = asyncio.run(run(args))
    print(json.dumps({"recorded": n}))


if __name__ == "__main__":
    main()
