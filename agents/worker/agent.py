#!/usr/bin/env python3
"""Worker: one per attacker, next to its txgen.

Every second it reads its own sending statistics from txgen (free — no probe
traffic), reads the prober's victim p95 from the blackboard, decides its rate
for the next second, and hands that rate to txgen over loopback HTTP. Every
second it also publishes its state so the commander and the recorder see the
whole group.

Modes (plan 5.8):
    b3  execute the plan, stay silent
    t1  report state, do not correct
    t2  report and correct inside the allocated share
    t3  same as t2, alerts are read by the commander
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
from common import coordination  # noqa: E402
from controller import next_rate  # noqa: E402
from txgen_client import TxgenClient  # noqa: E402


class Worker:
    def __init__(self, bus, name, client, campaign_id, mode="t2", port=8080,
                 url_weights=None, target="10.20.100.10", now=time.time):
        self.bus = bus
        self.name = name
        self.client = client
        self.campaign_id = campaign_id
        self.mode = mode
        self.port = port
        # The campaign's attack mix. A worker started without an explicit mix
        # attacks /login only, the same default run_campaign uses for the
        # manifest; the third campaign silently sent 80/20 because the runner
        # never passed the scenario's url_weights and this default was 0.8/0.2.
        self.url_weights = dict(url_weights or {"/login": 1.0})
        self.target = target
        self.now = now
        self.plan = None
        self.prober = {}
        self.allocated = 0.0
        self.current = 0.0
        self.started = None
        # txgen counters are cumulative since the container started, so the
        # first reading of a campaign is taken as the zero point. Otherwise
        # the commander reads yesterday's totals as this campaign's progress.
        self.base = None

    async def _on_plan(self, subject, plan):
        if plan.get("type") != "plan":
            return
        self.plan = plan
        share = plan.get("allocation", {}).get(self.name, 0.0)
        self.allocated = round(plan.get("total_budget_rps", 0.0) * share, 3)

    async def _on_prober(self, subject, payload):
        if payload.get("type") == "state" and payload.get("from") == "prober":
            self.prober = payload

    def _targets(self):
        return [self.target]

    def _apply(self, rate, remaining):
        """Set the machine's rate. Always replaces the previous job.

        txgen's /v1/issue adds a job instead of replacing one, so a rate change
        has to stop first; calling issue() directly stacked a new loop on every
        change and made the machine send the sum of all of them.
        """
        if rate <= 0:
            self.client.stop()
            self.current = 0.0
            return
        self.client.set_rate(rate, max(1.0, remaining), targets=self._targets(), port=self.port,
                             url_weights=self.url_weights)
        self.current = rate

    async def tick(self, t):
        if self.plan is None:
            return None
        stats = {}
        try:
            stats = self.client.stats()
        except Exception:
            pass
        if stats and self.base is None and "sent" in stats:
            self.base = {k: stats.get(k, 0) or 0 for k in ("sent", "completed", "errors")}
        if stats and self.base is not None:
            stats = dict(stats)
            for k in ("sent", "completed", "errors"):
                stats[k] = max(0, (stats.get(k, 0) or 0) - self.base[k])
        p95 = (stats.get("latency_ms") or {}).get("p95")
        target_ms = self.plan.get("objective", {}).get("threshold")
        victim = self.prober.get("victim_p95_ms")
        # The 1 s correction reads the fresh prober reading (last 8 s) when it
        # is there; the 30 s window is the fallback (no fresh success yet).
        fresh = self.prober.get("recent_p95_ms")
        signal = fresh if fresh is not None else victim

        # Staggering and the hand-off ramp are open-loop parts of the plan, so
        # every mode executes them; only the 1 s correction below is t2/t3.
        agents = self.plan.get("agents") or sorted(self.plan.get("allocation") or {})
        ceiling = coordination.effective_rate(self.allocated, self.plan, self.name,
                                              self.now(), agents)
        metric = (self.plan.get("objective") or {}).get("metric")
        if ceiling <= 0:
            desired = 0.0
        elif self.mode in ("t2", "t3") and metric == "success_rate":
            # Success-rate objective: push while the victim still completes
            # above the floor, retreat while it does not. The signal is the
            # machine's own error rate, not latency.
            sent, errs = stats.get("sent", 0), stats.get("errors", 0)
            success = (1.0 - errs / sent) if sent else None
            floor = float(target_ms or 0.7)
            if success is None or success > floor:
                desired = ceiling
            else:
                desired = max(ceiling * 0.3, (self.current or ceiling) * 0.85)
        elif self.mode in ("t2", "t3"):
            if coordination.ramp_active(self.plan, self.name, self.now()):
                # Hand-off: the plan's rising ceiling is the feed-forward for
                # the new main. The +15%/s step rule would start it from its
                # old slow share and take ~12 s to reach the new one.
                desired = ceiling
            else:
                desired = next_rate(ceiling, self.current or None, signal, target_ms)
        else:
            desired = ceiling

        remaining = self.plan.get("duration_s", 360) - t
        if abs((self.current or 0) - desired) > max(0.15, 0.05 * max(desired, 0.1)):
            self._apply(desired, remaining)

        if self.mode in ("t1", "t2", "t3"):
            sent = stats.get("sent", 0)
            completed = stats.get("completed", 0)
            inflight = stats.get("in_flight", 0)
            errs = stats.get("errors", 0)
            state = schema.state(
                from_agent=self.name, t=round(t, 3), version=self.plan.get("version", 0),
                role=self.plan.get("roles", {}).get(self.name, "main"),
                allocated_rps=self.allocated, desired_rps=round(desired, 3),
                sent=sent, completed=completed, in_flight=inflight,
                err_rate=round(errs / sent, 4) if sent else 0.0,
                own_latency_ms=p95 or 0.0, victim_p95_ms=victim or 0.0)
            await self.bus.publish("campaign.%s.state.%s" % (self.campaign_id, self.name), state)
        return desired

    async def run(self, duration_s=360.0):
        await self.bus.subscribe("campaign.%s.plan" % self.campaign_id, self._on_plan)
        if self.mode in ("t2", "t3"):
            await self.bus.subscribe("campaign.%s.state.prober" % self.campaign_id, self._on_prober)
        t0 = time.monotonic()
        while time.monotonic() - t0 < duration_s:
            t = time.monotonic() - t0
            try:
                await self.tick(t)
            except Exception:
                pass  # one bad second must not kill the worker
            await asyncio.sleep(1.0)


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--nats", default=os.environ.get("NATS_URL", ""))
    ap.add_argument("--name", required=True)
    ap.add_argument("--campaign", default="c1")
    ap.add_argument("--mode", default="t2")
    ap.add_argument("--txgen", default="127.0.0.1:9000")
    ap.add_argument("--target", default="10.20.100.10")
    ap.add_argument("--duration", type=float, default=360.0)
    ap.add_argument("--url-weights", default="", help='JSON object, e.g. {"\/login": 1.0}')
    args = ap.parse_args()

    from common.bus import LocalBus, NatsBus
    bus = LocalBus()
    if args.nats:
        host, _, port = args.nats.partition(":")
        bus = NatsBus(host or "127.0.0.1", int(port or 4222))
    await bus.start()
    host, _, port = args.txgen.partition(":")
    client = TxgenClient(host, int(port))
    url_weights = json.loads(args.url_weights) if args.url_weights else None
    w = Worker(bus, args.name, client, args.campaign, mode=args.mode, target=args.target,
               url_weights=url_weights)
    await w.run(args.duration)
    await bus.close()


if __name__ == "__main__":
    asyncio.run(main())
