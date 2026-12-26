#!/usr/bin/env python3
"""Recorder: subscribe campaign.> and append every message as one JSONL line.

This file is the experiment's only ground truth for what the agents decided
and when. Analysis reads it instead of re-deriving anything from logs, and a
run can be replayed deterministically from the plan sequence alone.
"""

import argparse
import asyncio
import json
import os
import time

from bus import LocalBus, NatsBus


class Recorder:
    def __init__(self, bus, out_path):
        self.bus = bus
        self.out_path = out_path
        self.n = 0
        self.fh = open(out_path, "a", buffering=1 << 16)

    async def on_message(self, subject, payload):
        self.fh.write(json.dumps({"recv_t": round(time.time(), 3), "subject": subject,
                                  "payload": payload}) + "\n")
        self.n += 1

    async def start(self, pattern="campaign.>"):
        await self.bus.start()
        await self.bus.subscribe(pattern, self.on_message)

    def close(self):
        self.fh.close()


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--nats", default=os.environ.get("NATS_URL", ""))
    ap.add_argument("--out", required=True)
    ap.add_argument("--seconds", type=float, default=0)
    args = ap.parse_args()

    bus = LocalBus()
    if args.nats:
        host, _, port = args.nats.partition(":")
        bus = NatsBus(host or "127.0.0.1", int(port or 4222))
    rec = Recorder(bus, args.out)
    await rec.start()
    try:
        if args.seconds:
            await asyncio.sleep(args.seconds)
        else:
            while True:
                await asyncio.sleep(3600)
    except asyncio.CancelledError:
        pass
    finally:
        rec.close()
        await bus.close()


if __name__ == "__main__":
    asyncio.run(main())
