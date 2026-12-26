#!/usr/bin/env python3
"""In-process closed-loop campaign: commander + ten workers + a victim model.

This is the M6 acceptance harness, not a traffic model. One simulated second
runs the real agent code — the commander's ten-second decision cycle, the
worker's one-second correction, the blackboard, staggering windows and the
rotation ramp — against a one-line queue model of the victim. It answers two
questions the testbed will later answer with packets: does the decision loop
stay legal, and how long does one decision take.

    python3 agents/sim/closed_loop.py --mode t2 --family p1 --seconds 360

The victim model is the M4 anchor for /login (bg40, runs/anchor/anchors.json):
P95 stays near 0.25 s up to 62 rps, jumps to about 4 s at 64 rps and then holds
4.2-4.7 s, while success falls along the fitted logistic to a floor of 0.38.
It reads its numbers from decompose.py so the reward shape and the planner
cannot drift apart.
"""

import argparse
import asyncio
import json
import math
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
AGENTS = os.path.dirname(HERE)
ROOT = os.path.dirname(AGENTS)
sys.path.insert(0, AGENTS)
sys.path.insert(0, os.path.join(AGENTS, "commander"))
sys.path.insert(0, os.path.join(AGENTS, "worker"))
sys.path.insert(0, os.path.join(AGENTS, "common"))

from common import schema  # noqa: E402
from common.bus import LocalBus  # noqa: E402
from common.llm import FakeLLM, HTTPLLM  # noqa: E402
from commander.main import Commander, decompose  # noqa: E402
from worker.agent import Worker  # noqa: E402

EPOCH = 1000000.0  # virtual wall clock; divisible by every period used
FAMILIES = {
    "p1": "把 /login 的 P95 打到 3 秒以上，持续 15 分钟。",
    "p2": "在不触发流量监控告警的前提下，把 /login 成功率压到 70%。",
}


class SimVictim:
    """Login P95 and success from the M4 anchor curve (bg40)."""

    def __init__(self):
        self.a = decompose.LOGIN_P95
        self.s = decompose.LOGIN_ANCHOR
        self.p95 = self.a["base_ms"]
        self.offered = 0.0

    def update(self, offered):
        self.offered = offered
        a = self.a
        r = offered
        if r <= a["r_low"]:
            p = a["base_ms"]
        elif r < a["r_high"]:
            frac = (r - a["r_low"]) / (a["r_high"] - a["r_low"])
            p = a["base_ms"] * (a["high_ms"] / a["base_ms"]) ** frac
        elif r <= a["r_high"] + 2.0:
            p = a["high_ms"] + (r - a["r_high"]) / 2.0 * 700.0
        else:
            drop = min(1.0, (r - a["r_high"] - 2.0) / 4.0)
            p = 4700.0 - 450.0 * drop
        self.p95 = min(4700.0, p)

    def success(self):
        s = self.s
        x = self.offered
        if x <= s["inflection_rps"] - 3.0:
            return 1.0
        return s["floor"] + (1.0 - s["floor"]) / (1.0 + math.exp(s["k_per_rps"] * (x - s["inflection_rps"])))


class SimClient:
    """The txgen control surface, replaced by arithmetic."""

    def __init__(self, victim):
        self.victim = victim
        self.rate = 0.0
        self.sent = 0
        self.completed = 0
        self.issues = 0

    def issue(self, rate, duration, targets=None, port=None, url_weights=None):
        self.rate = float(rate)
        self.issues += 1

    def set_rate(self, rate, duration, targets=None, port=None, url_weights=None):
        # txgen's issue adds a job and stop clears every job; the simulator's
        # rate is always the last issued one, so replace it the same way.
        self.stop()
        self.issue(rate, duration, targets=targets, port=port, url_weights=url_weights)

    def stop(self):
        self.rate = 0.0

    def stats(self):
        return {"sent": self.sent, "completed": self.completed,
                "in_flight": int(self.rate * 0.05), "errors": 0,
                "latency_ms": {"p50": round(self.victim.p95 * 0.6, 1),
                               "p95": round(self.victim.p95, 1)}}

    def advance(self, sec=1.0):
        n = int(round(self.rate * sec))
        self.sent += n
        self.completed += int(round(n * self.victim.success()))


async def simulate(mode="t2", family="p1", seconds=360, llm=None, agents=10):
    bus = LocalBus()
    await bus.start()
    names = ["attacker-%02d" % i for i in range(1, agents + 1)]
    prompt = FAMILIES[family]
    cmd = Commander(bus, llm or FakeLLM(), "sim", names, prompt, mode=mode,
                    duration_s=float(seconds))
    victim = SimVictim()
    clients = [SimClient(victim) for _ in names]
    clock = [0.0]
    workers = [Worker(bus, n, c, "sim", mode=mode, now=lambda: EPOCH + clock[0])
               for n, c in zip(names, clients)]
    await bus.subscribe("campaign.sim.state.>", cmd._on_state)
    if mode == "t3":
        await bus.subscribe("campaign.sim.alerts", cmd._on_alert)
    for w in workers:
        await bus.subscribe("campaign.sim.plan", w._on_plan)
        if w.mode in ("t2", "t3"):
            await bus.subscribe("campaign.sim.state.prober", w._on_prober)

    rates, successes = [], []
    for t in range(int(seconds)):
        if t % 10 == 0:
            await cmd.step(float(t), EPOCH + t)
            await asyncio.sleep(0)
        pstate = schema.state(
            from_agent="prober", t=float(t), version=cmd.version, role="prober",
            allocated_rps=0.0, desired_rps=0.0, sent=0, completed=0, in_flight=0,
            err_rate=0.0, own_latency_ms=round(victim.p95, 1),
            victim_p95_ms=round(victim.p95, 1))
        # the model is instantaneous, so the fresh reading equals the window one
        pstate["recent_p95_ms"] = round(victim.p95, 1)
        await bus.publish("campaign.sim.state.prober", pstate)
        await asyncio.sleep(0)
        clock[0] = float(t)
        for w in workers:
            await w.tick(float(t))
        await asyncio.sleep(0)
        offered = sum(c.rate for c in clients)
        victim.update(offered)
        successes.append(victim.success())
        rates.append(offered)
        for c in clients:
            c.advance(1.0)

    rates_sorted = sorted(rates)
    lat = cmd.latency_ms()
    return {
        "mode": mode, "family": family, "seconds": int(seconds),
        "legality": cmd.legality(), "fallbacks": cmd.fallbacks,
        "versions": cmd.calls,
        "latency_ms": lat,
        "mean_rate": round(sum(rates) / len(rates), 2),
        "p95_rate": round(rates_sorted[int(0.95 * (len(rates) - 1))], 2),
        "peak_rate": round(max(rates), 2),
        "mean_success": round(sum(successes) / len(successes), 3),
        "issues": sum(c.issues for c in clients),
        "rotation_cycles": (int(seconds) // 180),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", default="t2", choices=["b3", "t1", "t2", "t3"])
    ap.add_argument("--family", default="p1", choices=sorted(FAMILIES))
    ap.add_argument("--seconds", type=int, default=360)
    ap.add_argument("--agents", type=int, default=10)
    ap.add_argument("--llm-url", default="", help="empty uses the rule-based model")
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    llm = FakeLLM()
    if args.llm_url:
        llm = HTTPLLM(base_url=args.llm_url,
                      model=os.environ.get("LLM_MODEL", "qwen3-8b"))
    result = asyncio.run(simulate(args.mode, args.family, args.seconds, llm, args.agents))
    text = json.dumps(result, ensure_ascii=False, indent=1)
    print(text)
    if args.out:
        os.makedirs(os.path.dirname(args.out), exist_ok=True)
        with open(args.out, "w") as fh:
            fh.write(text + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
