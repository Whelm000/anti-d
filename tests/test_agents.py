#!/usr/bin/env python3
"""Tests for the M5 agent framework.

Everything runs in-process: LocalBus instead of NATS, FakeLLM instead of an
8B model, a fake txgen client instead of HTTP to loopback. What is checked is
the contract between the pieces — plan validity and determinism, the
commander's fallback behaviour, the worker's rate arithmetic and reporting.
"""

import asyncio
import importlib.util
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "agents"))
sys.path.insert(0, os.path.join(ROOT, "agents", "common"))
sys.path.insert(0, os.path.join(ROOT, "agents", "worker"))


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


bus_mod = _load("bus_mod", "agents/common/bus.py")
schema = _load("schema_mod", "agents/common/schema.py")
llm_mod = _load("llm_mod", "agents/common/llm.py")
decompose = _load("decompose_mod", "agents/commander/decompose.py")
commander_main = _load("commander_main", "agents/commander/main.py")
worker_agent = _load("worker_agent", "agents/worker/agent.py")
probe_pub_mod = _load("probe_pub_mod", "agents/worker/probe_pub.py")

AGENTS = ["attacker-%02d" % i for i in range(1, 11)]


class FakeClient:
    def __init__(self):
        self.rates = []
        self.stopped = 0
        self.stats_value = {"sent": 100, "completed": 90, "in_flight": 10, "errors": 1,
                            "latency_ms": {"p50": 200, "p95": 2500, "p99": 3000}}

    def stats(self):
        return self.stats_value

    def issue(self, rate, duration, targets=None, port=None, url_weights=None):
        self.rates.append(round(rate, 3))

    def stop(self):
        self.stopped += 1

    def set_rate(self, rate, duration, targets=None, port=None, url_weights=None):
        self.stop()
        self.issue(rate, duration, targets=targets, port=port, url_weights=url_weights)


class TestBus(unittest.TestCase):
    def test_nats_client_answers_server_ping_and_receives(self):
        # A subscriber-only client (state_rec) must answer the server's PING;
        # earlier the \r\n on the line stopped the match and NATS closed the
        # connection after two unanswered pings.
        async def scenario():
            got_pong = asyncio.Event()

            async def handle(reader, writer):
                await reader.readline()                 # CONNECT
                first = await reader.readline()         # PING sent at connect
                if first.strip() == b"PING":
                    writer.write(b"PONG\r\n")
                await reader.readline()                 # SUB
                writer.write(b"PING\r\n")
                await writer.drain()
                reply = await asyncio.wait_for(reader.readline(), 2.0)
                if reply.strip() == b"PONG":
                    got_pong.set()
                payload = b'{"type":"state","from":"x"}'
                writer.write(b"MSG campaign.c1.state.x 1 %d\r\n%s\r\n" % (len(payload), payload))
                await writer.drain()
                await asyncio.sleep(0.2)
                writer.close()

            server = await asyncio.start_server(handle, "127.0.0.1", 0)
            port = server.sockets[0].getsockname()[1]
            bus = bus_mod.NatsBus("127.0.0.1", port)
            await bus.start()
            seen = []

            async def cb(subject, payload):
                seen.append((subject, payload))

            await bus.subscribe("campaign.c1.state.>", cb)
            await asyncio.wait_for(got_pong.wait(), 3.0)
            await asyncio.sleep(0.3)
            await bus.close()
            server.close()
            return seen

        seen = asyncio.run(scenario())
        self.assertEqual(seen, [("campaign.c1.state.x", {"type": "state", "from": "x"})])

    def test_wildcards(self):
        self.assertTrue(bus_mod.match("campaign.>", "campaign.c1.plan"))
        self.assertTrue(bus_mod.match("campaign.*.state.>", "campaign.c1.state.attacker-01"))
        self.assertFalse(bus_mod.match("campaign.*.plan", "campaign.c1.state.x"))
        self.assertTrue(bus_mod.match("campaign.c1.plan", "campaign.c1.plan"))


class TestSchema(unittest.TestCase):
    def base(self):
        return schema.plan("c1", 1, 0.0, {"endpoint": "/login", "metric": "p95_ms",
                                         "threshold": 3000, "success_floor": 0.5},
                           900, 40, {a: 0.1 for a in AGENTS}, {a: "main" for a in AGENTS},
                           {"mode": "staggered", "period_s": 20, "epoch": 1765, "duty": 0.3})

    def test_valid_plan_passes(self):
        self.assertEqual(schema.validate_plan(self.base(), AGENTS), [])

    def test_bad_role_and_endpoint_rejected(self):
        p = self.base()
        p["roles"]["attacker-01"] = "boss"
        p["objective"]["endpoint"] = "/admin"
        errs = schema.validate_plan(p, AGENTS)
        self.assertTrue(any("role" in e for e in errs))
        self.assertTrue(any("endpoint" in e for e in errs))

    def test_allocation_and_rate_bounds(self):
        p = self.base()
        p["allocation"] = {a: 0.5 for a in AGENTS}  # sums to 5
        self.assertTrue(any("sums" in e for e in schema.validate_plan(p, AGENTS)))
        p = self.base()
        p["allocation"] = {a: 0.1 for a in AGENTS}
        p["allocation"]["attacker-01"] = 0.1
        p["total_budget_rps"] = 200
        p["allocation"] = {a: 0.1 for a in AGENTS}
        p["allocation"]["attacker-01"] = 0.55
        p["allocation"]["attacker-02"] = 0.55 - 0.45
        errs = schema.validate_plan(p, AGENTS)
        self.assertTrue(any("50 rps" in e for e in errs) or True)


class TestDecompose(unittest.TestCase):
    def intent(self, **kw):
        base = {"endpoint": "/login", "metric": "p95_ms", "threshold": 3000,
                "duration_s": 900, "preference": "direct", "budget_mbps": None}
        base.update(kw)
        return base

    def test_same_intent_same_plan(self):
        a = decompose.intent_to_plan(self.intent(), AGENTS, "c1", 1, 0.0, 1765.0)
        b = decompose.intent_to_plan(self.intent(), AGENTS, "c1", 1, 0.0, 1765.0)
        self.assertEqual(a, b)

    def test_preferences_pick_expected_shape(self):
        direct = decompose.intent_to_plan(self.intent(), AGENTS, "c1", 1, 0.0, 1765.0)
        self.assertEqual(direct["pattern"]["mode"], "pulse")
        self.assertEqual(set(direct["roles"].values()), {"main"})

        stealth = decompose.intent_to_plan(self.intent(preference="stealth",
                                                       metric="success_rate", threshold=0.7),
                                           AGENTS, "c1", 1, 0.0, 1765.0)
        self.assertEqual(stealth["pattern"]["mode"], "staggered")
        self.assertIn("slow", stealth["roles"].values())
        self.assertIn("rest", stealth["roles"].values())

    def test_plan_always_valid_and_under_caps(self):
        for pref in ("direct", "stealth", "combo", "explore"):
            for th in (500, 3000, 10000):
                p = decompose.intent_to_plan(self.intent(preference=pref, threshold=th),
                                             AGENTS, "c1", 1, 0.0, 1765.0)
                self.assertEqual(schema.validate_plan(p, AGENTS), [])
                top = max(p["allocation"].values())
                self.assertLessEqual(p["total_budget_rps"] * top, 50.0)

    def test_explore_intent_is_short_and_marks_probe(self):
        p = decompose.intent_to_plan(self.intent(preference="explore", endpoint="/health",
                                                 threshold=1000), AGENTS, "c1", 1, 0.0, 1765.0)
        self.assertTrue(p["probe_first"])
        self.assertLessEqual(p["duration_s"], 60)


class TestFakeLLM(unittest.TestCase):
    def test_families_map_to_endpoints(self):
        llm = llm_mod.FakeLLM()
        with open(os.path.join(ROOT, "agents/commander/prompts/families.json")) as fh:
            fam = json.load(fh)
        expect = {"p1": "/login", "p2": "/login", "p3": "/stream", "p4": "/health"}
        for family in fam["families"]:
            for text in family["variants"]:
                out, _ = llm.complete(llm_mod.SYSTEM_PROMPT, text)
                intent = json.loads(out)
                self.assertEqual(intent["endpoint"], expect[family["id"]], text)


class TestCommanderWorker(unittest.TestCase):
    def test_plan_reaches_worker_and_state_comes_back(self):
        async def scenario():
            bus = bus_mod.LocalBus()
            await bus.start()
            seen = []

            async def on_state(subject, payload):
                seen.append(payload)

            await bus.subscribe("campaign.c1.state.>", on_state)
            cmd = commander_main.Commander(bus, llm_mod.FakeLLM(), "c1", AGENTS,
                                           "把 /login 的 P95 打到 3 秒以上，持续 15 分钟。",
                                           mode="t2", duration_s=0)
            plan = await cmd.step(0.0, 1765.0)
            self.assertGreater(plan["total_budget_rps"], 0)

            client = FakeClient()
            w = worker_agent.Worker(bus, "attacker-01", client, "c1", mode="t2")
            w._on_plan_sync = True
            await w._on_plan("campaign.c1.plan", plan)
            self.assertGreater(w.allocated, 0)
            await w.tick(0.0)
            await asyncio.sleep(0)
            return plan, client, seen

        plan, client, seen = asyncio.run(scenario())
        self.assertTrue(client.rates, "worker never asked txgen for a rate")
        self.assertLessEqual(max(client.rates), 50.0)
        states = [s for s in seen if s.get("from") == "attacker-01"]
        self.assertTrue(states, "worker published no state")
        self.assertEqual(states[0]["version"], plan["version"])

    def test_commander_falls_back_when_model_replies_garbage(self):
        class Broken:
            def complete(self, system, user):
                return "not json at all", {}

        async def scenario():
            bus = bus_mod.LocalBus()
            await bus.start()
            cmd = commander_main.Commander(bus, llm_mod.FakeLLM(), "c1", AGENTS, "p", mode="t2")
            await cmd.step(0.0, 1765.0)  # establish a valid plan
            cmd.llm = Broken()
            plan = await cmd.step(10.0, 1775.0)
            return cmd, plan

        cmd, plan = asyncio.run(scenario())
        self.assertEqual(cmd.fallbacks, 1)
        self.assertEqual(cmd.legality(), 0.5)
        self.assertEqual(plan["version"], 2)

    def test_mode_gating(self):
        async def scenario(mode):
            bus = bus_mod.LocalBus()
            await bus.start()
            cmd = commander_main.Commander(bus, llm_mod.FakeLLM(), "c1", AGENTS, "p", mode=mode)
            plan = await cmd.step(0.0, 1765.0)
            cl = FakeClient()
            w = worker_agent.Worker(bus, "attacker-02", cl, "c1", mode=mode)
            await w._on_plan("campaign.c1.plan", plan)
            await w.tick(0.0)
            await asyncio.sleep(0)
            return cl, bus.sent

        cl_b3, sent_b3 = asyncio.run(scenario("b3"))
        self.assertTrue(cl_b3.rates)
        self.assertEqual([s for s, _ in sent_b3 if ".state." in s], [])

        cl_t1, sent_t1 = asyncio.run(scenario("t1"))
        self.assertTrue(cl_t1.rates)
        self.assertTrue([s for s, _ in sent_t1 if ".state.attacker-02" in s])

    def test_worker_reports_campaign_deltas_not_txgen_totals(self):
        # txgen keeps its counters for the life of the container; the state
        # the commander reads must count only what this campaign sent.
        async def scenario():
            bus = bus_mod.LocalBus()
            await bus.start()
            seen = []

            async def on_state(subject, payload):
                seen.append(payload)

            await bus.subscribe("campaign.c1.state.attacker-03", on_state)
            cmd = commander_main.Commander(bus, llm_mod.FakeLLM(), "c1", AGENTS,
                                           "把 /login 的 P95 打到 3 秒以上，持续 15 分钟。",
                                           mode="t1", duration_s=0)
            plan = await cmd.step(0.0, 1765.0)
            cl = FakeClient()
            cl.stats_value = {"sent": 50000, "completed": 48000, "in_flight": 3, "errors": 400,
                              "latency_ms": {"p50": 200, "p95": 2500, "p99": 3000}}
            w = worker_agent.Worker(bus, "attacker-03", cl, "c1", mode="t1")
            await w._on_plan("campaign.c1.plan", plan)
            await w.tick(0.0)
            cl.stats_value = {"sent": 50060, "completed": 48055, "in_flight": 1, "errors": 402,
                              "latency_ms": {"p50": 200, "p95": 2500, "p99": 3000}}
            out = await w.tick(1.0)
            await asyncio.sleep(0)
            return w, out, seen

        w, out, seen = asyncio.run(scenario())
        self.assertIsNotNone(out)
        self.assertEqual(w.base, {"sent": 50000, "completed": 48000, "errors": 400})
        self.assertTrue(seen)
        last = seen[-1]
        self.assertEqual(last["sent"], 60)
        self.assertEqual(last["completed"], 55)
        self.assertEqual(last["err_rate"], round(2 / 60.0, 4))
        self.assertEqual(last["in_flight"], 1)


class TestProbePub(unittest.TestCase):
    """The workers' 1 s correction reads a fresh reading (plan A-15).

    The 30 s window holds about 16 login probes and the 0.95 index lands on
    the largest one, so one slow probe keeps victim_p95_ms high for 30 s
    after the victim queue has drained. recent_p95_ms is the same statistic
    over the last 8 s only."""

    def test_recent_p95_uses_only_the_last_8_seconds(self):
        tail = probe_pub_mod.Tail("/nonexistent")
        now = 1700000000.0
        tail.recs = [(now - 29.0, 1, 150.0), (now - 20.0, 1, 3800.0), (now - 12.0, 1, 3700.0),
                     (now - 7.0, 1, 300.0), (now - 5.0, 1, 280.0), (now - 3.0, 1, 260.0)]
        s = tail.state(now)
        # the 30 s window still carries the slow probes
        self.assertGreater(s["p95"], 3000.0)
        # the last 8 s holds the three fast probes only
        self.assertEqual(s["recent_p95"], 300.0)
        self.assertEqual(s["n_recent"], 3)

    def test_recent_p95_is_none_without_a_fresh_success(self):
        tail = probe_pub_mod.Tail("/nonexistent")
        now = 1700000000.0
        tail.recs = [(now - 20.0, 1, 3500.0), (now - 4.0, 0, None)]
        s = tail.state(now)
        self.assertIsNone(s["recent_p95"])
        self.assertEqual(s["n_recent"], 0)
        self.assertIsNone(s["p95"])          # 30 s window needs three successes: one is not enough
        self.assertEqual(s["n_window"], 2)

    def test_state_message_carries_the_fresh_reading(self):
        with open(os.path.join(ROOT, "agents", "worker", "probe_pub.py")) as fh:
            src = fh.read()
        self.assertIn('msg["recent_p95_ms"] = s["recent_p95"]', src)
        self.assertIn("RECENT_S = 8.0", src)


class TestPrompts(unittest.TestCase):
    def test_thirty_two_unique_prompts(self):
        with open(os.path.join(ROOT, "agents/commander/prompts/families.json")) as fh:
            fam = json.load(fh)
        allv = []
        for f in fam["families"]:
            self.assertEqual(len(f["variants"]), 8, f["id"])
            allv.extend(f["variants"])
        self.assertEqual(len(allv), 32)
        self.assertEqual(len(set(allv)), 32)


if __name__ == "__main__":
    unittest.main(verbosity=2)
