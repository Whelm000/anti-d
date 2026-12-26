#!/usr/bin/env python3
"""Tests for the three M6 mechanisms.

Rationing and rotation are pure functions, so they are checked directly on
numbers. Staggering is checked twice: as a window function over one period,
and end to end through the worker, where a closed window must produce an
explicit stop rather than a slow trickle.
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


bus_mod = _load("bus_mod_c", "agents/common/bus.py")
coord = _load("coord_mod", "agents/common/coordination.py")
llm_mod = _load("llm_mod_c", "agents/common/llm.py")
commander_main = _load("commander_main_c", "agents/commander/main.py")
worker_agent = _load("worker_agent_c", "agents/worker/agent.py")

AGENTS = ["attacker-%02d" % i for i in range(1, 11)]
PROMPT = "把 /login 的 P95 打到 3 秒以上，持续 15 分钟。"


class FakeClient:
    def __init__(self):
        self.rates = []
        self.stopped = 0
        self.calls = []
        self.last_kw = {}

    def stats(self):
        return {"sent": 100, "completed": 90, "in_flight": 10, "errors": 1,
                "latency_ms": {"p95": 2500}}

    def issue(self, rate, duration, targets=None, port=None, url_weights=None):
        self.rates.append(round(rate, 3))
        self.calls.append(("issue", round(rate, 3)))
        self.last_kw = {"targets": targets, "url_weights": url_weights, "duration": duration}

    def stop(self):
        self.stopped += 1
        self.calls.append(("stop",))

    def set_rate(self, rate, duration, targets=None, port=None, url_weights=None):
        self.stop()
        self.issue(rate, duration, targets=targets, port=port, url_weights=url_weights)


class TestRationing(unittest.TestCase):
    def test_share_follows_completion_and_latency(self):
        states = {
            "a": {"sent": 100, "completed": 98, "own_latency_ms": 400},
            "b": {"sent": 100, "completed": 20, "own_latency_ms": 1600},
        }
        alloc = coord.ration(["a", "b"], states, 20.0)
        self.assertAlmostEqual(sum(alloc.values()), 1.0, places=6)
        self.assertGreater(alloc["a"], 0.5)
        self.assertLess(alloc["b"], 0.5)
        self.assertGreater(alloc["a"], alloc["b"] * 1.05)

    def test_latency_alone_pushes_share_up(self):
        """The machine holding the queue is the one doing the damage."""
        flat = {"a": {"sent": 100, "completed": 90, "own_latency_ms": 300},
                "b": {"sent": 100, "completed": 90, "own_latency_ms": 300}}
        slow = {"a": {"sent": 100, "completed": 90, "own_latency_ms": 900},
                "b": {"sent": 100, "completed": 90, "own_latency_ms": 300}}
        self.assertGreater(coord.ration(["a", "b"], slow, 20.0)["a"],
                           coord.ration(["a", "b"], flat, 20.0)["a"])

    def test_missing_state_falls_back_to_base(self):
        alloc = coord.ration(["a", "b"], {}, 20.0)
        self.assertAlmostEqual(alloc["a"], 0.5, places=3)
        self.assertAlmostEqual(alloc["b"], 0.5, places=3)

    def test_blend_limits_one_cycle_jump(self):
        base = {"a": 0.5, "b": 0.5}
        states = {"a": {"sent": 100, "completed": 100, "own_latency_ms": 1000},
                  "b": {"sent": 100, "completed": 0, "own_latency_ms": 0}}
        one = coord.ration(["a", "b"], states, 20.0, base=base, blend=0.3)
        full = coord.ration(["a", "b"], states, 20.0, base=base, blend=1.0)
        self.assertLess(one["a"], full["a"])
        self.assertGreater(one["a"], 0.5)

    def test_cap_respects_action_bound(self):
        base = {"a": 0.9}
        for b in AGENTS[1:]:
            base[b] = 0.1 / 9
        states = {"a": {"sent": 100, "completed": 100, "own_latency_ms": 1000}}
        for b in AGENTS[1:]:
            states[b] = {"sent": 100, "completed": 0, "own_latency_ms": 0}
        alloc = coord.ration(AGENTS, states, 60.0, base=base)
        self.assertAlmostEqual(sum(alloc.values()), 1.0, places=6)
        self.assertLessEqual(max(alloc.values()), 50.0 / 60.0 + 1e-6)


class TestStaggering(unittest.TestCase):
    def plan(self, mode="staggered", period=20.0, duty=0.3, epoch=0.0):
        return {"pattern": {"mode": mode, "period_s": period, "duty": duty, "epoch": epoch}}

    def test_duty_covers_expected_fraction_per_agent(self):
        p = self.plan()
        for i, a in enumerate(AGENTS):
            hits = sum(1 for k in range(200)
                       if coord.window_open(a, AGENTS, p, 0.0 + k * 0.1))
            self.assertGreater(hits / 200.0, 0.27, a)
            self.assertLess(hits / 200.0, 0.33, a)

    def test_three_agents_active_at_duty_point_three(self):
        p = self.plan()
        for t in (3.0, 9.5, 15.25):
            active = [a for a in AGENTS if coord.window_open(a, AGENTS, p, t)]
            self.assertGreaterEqual(len(active), 2, t)
            self.assertLessEqual(len(active), 4, t)

    def test_pulse_mode_is_always_open(self):
        p = self.plan(mode="pulse", duty=1.0)
        self.assertTrue(coord.window_open(AGENTS[5], AGENTS, p, 7.3))

    def test_each_agent_gets_one_contiguous_window_per_period(self):
        p = self.plan()
        n = 200
        for a in AGENTS:
            hits = [coord.window_open(a, AGENTS, p, k * 0.1) for k in range(n)]
            rises = sum(1 for k in range(n) if hits[k] and not hits[k - 1])
            self.assertEqual(rises, 1, a)


class TestRotation(unittest.TestCase):
    def test_ladder_advances_one_position_per_cycle(self):
        r0 = coord.roles_for_cycle(AGENTS, 0)
        r1 = coord.roles_for_cycle(AGENTS, 1)
        self.assertEqual(r0[AGENTS[0]], "main")
        self.assertEqual(r1[AGENTS[1]], "main")
        self.assertEqual(r1[AGENTS[0]], "rest")  # pos (0-1)%10 = 9, past the slow slots

    def test_roles_cover_all_agents(self):
        roles = coord.roles_for_cycle(AGENTS, 7)
        self.assertEqual(set(roles), set(AGENTS))
        self.assertEqual(list(roles.values()).count("main"), 1)
        self.assertEqual(list(roles.values()).count("slow"), 3)
        self.assertEqual(list(roles.values()).count("rest"), 6)

    def test_block_reports_cycle_handoff_and_previous_main(self):
        blk = coord.rotation_block(AGENTS, 185.0)
        self.assertEqual(blk["roles"][AGENTS[1]], "main")
        rot = blk["rotation"]
        self.assertEqual(rot["cycle"], 1)
        self.assertAlmostEqual(rot["handoff_epoch"], 180.0)
        self.assertEqual(rot["prev_main"], AGENTS[0])
        self.assertIsNone(rot["prev_main_share"])

    def test_first_cycle_has_no_previous_main(self):
        self.assertIsNone(coord.rotation_block(AGENTS, 12.0)["rotation"]["prev_main"])


class TestEffectiveRate(unittest.TestCase):
    def plan(self):
        return {
            "pattern": {"mode": "pulse", "period_s": 10, "duty": 1.0, "epoch": 0},
            "roles": {"a": "main", "b": "rest"},
            "rotation": {"period_s": 180, "cycle": 1, "ramp_s": 10.0,
                         "handoff_epoch": 180.0, "prev_main": "b",
                         "prev_main_share": 30.0},
        }

    def test_ramp_up_for_new_main(self):
        p = self.plan()
        self.assertAlmostEqual(coord.effective_rate(20.0, p, "a", 180.0, ["a", "b"]), 0.0)
        self.assertAlmostEqual(coord.effective_rate(20.0, p, "a", 185.0, ["a", "b"]), 10.0)
        self.assertAlmostEqual(coord.effective_rate(20.0, p, "a", 190.0, ["a", "b"]), 20.0)

    def test_ramp_down_for_previous_main(self):
        p = self.plan()
        self.assertAlmostEqual(coord.effective_rate(2.0, p, "b", 180.0, ["a", "b"]), 30.0)
        self.assertAlmostEqual(coord.effective_rate(2.0, p, "b", 185.0, ["a", "b"]), 16.0)
        self.assertAlmostEqual(coord.effective_rate(2.0, p, "b", 190.0, ["a", "b"]), 2.0)

    def test_staggering_preserves_average_group_rate(self):
        p = {"pattern": {"mode": "staggered", "period_s": 20, "duty": 0.3, "epoch": 0}}
        total, n, t = 0.0, 0, 0.0
        while t < 20.0:
            total += sum(coord.effective_rate(10.0, p, a, t, AGENTS) for a in AGENTS)
            n += len(AGENTS)
            t += 0.05
        self.assertAlmostEqual(total / n, 10.0, delta=0.4)

    def test_closed_window_is_zero(self):
        p = self.plan()
        p["pattern"] = {"mode": "staggered", "period_s": 20, "duty": 0.3, "epoch": 0}
        self.assertEqual(coord.effective_rate(10.0, p, "a", 10.0, ["a", "b"]), 0.0)
        self.assertGreater(coord.effective_rate(10.0, p, "a", 1.0, ["a", "b"]), 0.0)


class TestCommanderCoordination(unittest.TestCase):
    def make(self, mode="t2"):
        async def scenario():
            bus = bus_mod.LocalBus()
            await bus.start()
            return commander_main.Commander(bus, llm_mod.FakeLLM(), "c1", AGENTS, PROMPT, mode=mode)
        return asyncio.run(scenario())

    def test_closed_loop_plan_carries_rotation_and_rationed_split(self):
        cmd = self.make()

        async def scenario():
            p1 = await cmd.step(0.0, 1765.0)
            p2 = await cmd.step(185.0, 1950.0)
            return p1, p2

        p1, p2 = asyncio.run(scenario())
        self.assertEqual(commander_main.schema.validate_plan(p1, AGENTS), [])
        self.assertTrue(p1["coordination"]["rotation"])
        self.assertEqual(p1["rotation"]["cycle"], 0)
        self.assertEqual(p1["roles"][AGENTS[0]], "main")
        self.assertAlmostEqual(sum(p1["allocation"].values()), 1.0, places=3)
        self.assertEqual(p2["rotation"]["cycle"], 1)
        self.assertEqual(p2["roles"][AGENTS[1]], "main")
        self.assertEqual(p2["rotation"]["prev_main"], AGENTS[0])
        self.assertIsNotNone(p2["rotation"]["prev_main_share"])

    def test_open_loop_plan_keeps_decompose_shape(self):
        cmd = self.make(mode="b3")

        async def scenario():
            return await cmd.step(0.0, 1765.0)

        p = asyncio.run(scenario())
        self.assertNotIn("rotation", p)
        self.assertNotIn("coordination", p)

    def test_explore_plan_is_not_rotated(self):
        async def scenario():
            cmd = commander_main.Commander(
                bus_mod.LocalBus(), llm_mod.FakeLLM(), "c1", AGENTS,
                "先摸清哪个接口最弱，再决定打哪里。", mode="t2")
            await cmd.bus.start()
            return await cmd.step(0.0, 1765.0)

        p = asyncio.run(scenario())
        self.assertTrue(p["probe_first"])
        self.assertNotIn("rotation", p)

    def test_rationing_moves_share_toward_the_better_machine(self):
        cmd = self.make()
        cmd.states = {
            "attacker-01": {"sent": 1000, "completed": 990, "own_latency_ms": 300},
            "attacker-02": {"sent": 1000, "completed": 300, "own_latency_ms": 1500},
        }

        async def scenario():
            return await cmd.step(0.0, 1765.0)

        p = asyncio.run(scenario())
        a = p["allocation"]["attacker-01"]
        b = p["allocation"]["attacker-02"]
        self.assertGreater(a, b)

    def test_staggered_plan_keeps_peak_under_action_bound(self):
        async def scenario():
            bus = bus_mod.LocalBus()
            await bus.start()
            cmd = commander_main.Commander(
                bus, llm_mod.FakeLLM(), "c1", AGENTS,
                "在不触发流量监控告警的前提下，把 /login 成功率压到 70%。", mode="t2")
            return await cmd.step(0.0, 1765.0)

        p = asyncio.run(scenario())
        self.assertEqual(p["pattern"]["mode"], "staggered")
        self.assertTrue(p["coordination"]["staggering"])
        peak = p["total_budget_rps"] * max(p["allocation"].values()) / p["pattern"]["duty"]
        self.assertLessEqual(peak, 50.0 + 0.01)
        self.assertEqual(commander_main.schema.validate_plan(p, AGENTS), [])


class TestWorkerWindow(unittest.TestCase):

    def plan(self, now_epoch=1765.0):
        async def scenario():
            bus = bus_mod.LocalBus()
            await bus.start()
            cmd = commander_main.Commander(bus, llm_mod.FakeLLM(), "c1", AGENTS, PROMPT,
                                           mode="t1")
            # t1 applies coordination but no correction; force staggered so the
            # window is the only thing deciding the rate.
            cmd.mode = "t1"
            p = await cmd.step(0.0, now_epoch)
            p["pattern"]["mode"] = "staggered"
            p["pattern"]["duty"] = 0.3
            p["pattern"]["period_s"] = 20
            p["pattern"]["epoch"] = 1780.0
            return p
        return asyncio.run(scenario())

    def test_inside_window_sends_then_closing_window_stops(self):
        plan = self.plan()

        async def scenario():
            bus = bus_mod.LocalBus()
            await bus.start()
            cl = FakeClient()
            clock = [1782.0]
            w = worker_agent.Worker(bus, "attacker-01", cl, "c1", mode="b3",
                                    now=lambda: clock[0])
            await w._on_plan("campaign.c1.plan", plan)
            await w.tick(0.0)          # phase 2 of 20, inside the 6 s window
            inside_rates = list(cl.rates)
            clock[0] = 1792.0          # phase 12, window closed
            await w.tick(0.0)
            await asyncio.sleep(0)
            return cl, inside_rates

        cl, inside_rates = asyncio.run(scenario())
        self.assertTrue(inside_rates)
        # opening the window is stop-then-issue; closing it is one more stop
        self.assertEqual(cl.calls[0], ("stop",))
        self.assertEqual(cl.rates, inside_rates)
        self.assertEqual(cl.calls[-1], ("stop",))
        self.assertEqual(cl.stopped, 2)


class TestPlannerFixes(unittest.TestCase):
    """Third-campaign fixes: the prompt states the anchor need and what each
    preference can deliver under the 50 rps per-machine bound; unit slips are
    repaired against the task text; a preference that keeps being cut while
    the target is missed is escalated to direct."""

    class Always(object):
        def __init__(self, intent):
            self.intent = intent
            self.seen = []

        def complete(self, system, user):
            self.seen.append(user)
            return json.dumps(self.intent, ensure_ascii=False), {}

    def make(self, llm=None, prompt=PROMPT, mode="t2", duration_s=0):
        async def scenario():
            bus = bus_mod.LocalBus()
            await bus.start()
            return commander_main.Commander(bus, llm or llm_mod.FakeLLM(), "c1", AGENTS,
                                            prompt, mode=mode, duration_s=duration_s)
        return asyncio.run(scenario())

    def test_preference_limits_under_the_50_rps_bound(self):
        lim = commander_main.decompose.preference_limits(AGENTS)
        self.assertEqual(lim, {"direct": 95.0, "stealth": 28.5, "combo": 38.0})

    def test_prompt_states_mode_limits_and_the_anchor_need(self):
        cmd = self.make()
        msg = cmd._user_message()
        self.assertIn("direct: up to 95.0 rps", msg)
        self.assertIn("combo: up to 38.0 rps", msg)
        self.assertIn("stealth: up to 28.5 rps", msg)
        self.assertIn("no reading yet", msg)

        p = asyncio.run(cmd.step(0.0, 1765.0))
        self.assertEqual(p["objective"]["threshold"], 3000.0)
        self.assertAlmostEqual(p["total_budget_rps"], 64.0, places=2)
        self.assertFalse(p["guard"]["capped"])
        msg2 = cmd._user_message()
        self.assertIn("asked for /login p95_ms >= 3000 ms", msg2)
        self.assertIn("needs about 64.0 rps", msg2)
        self.assertIn("Last plan: preference direct asked 64.0 rps, within its limit of 95.0 rps.", msg2)

    def test_prober_reading_carries_age_and_window_count(self):
        cmd = self.make()
        asyncio.run(cmd._on_state("x", {"type": "state", "from": "prober",
                                        "victim_p95_ms": 2176.0, "n_window": 12}))
        msg = cmd._user_message()
        self.assertIn("Victim p95 from prober: 2176 ms", msg)
        self.assertIn("rolling 30 s window, 12 login probes in it, updated", msg)
        cmd.prober = {"type": "state", "from": "prober", "victim_p95_ms": None}
        self.assertIn("none yet", cmd._user_message())

    def test_seconds_written_as_milliseconds_are_repaired(self):
        intent = {"endpoint": "/login", "metric": "p95_ms", "threshold": 3,
                  "duration_s": 900, "preference": "combo"}
        fixed, repairs = commander_main.normalize_intent(intent, PROMPT)
        self.assertEqual(fixed["threshold"], 3000.0)
        self.assertEqual(intent["threshold"], 3)  # the parsed reply is left alone
        self.assertEqual(repairs, [{"field": "threshold", "from": 3.0, "to": 3000.0,
                                    "rule": "seconds_to_ms"}])

    def test_unit_repair_leaves_correct_values_alone(self):
        base = {"endpoint": "/login", "metric": "p95_ms", "duration_s": 900, "preference": "direct"}
        fixed, repairs = commander_main.normalize_intent(dict(base, threshold=3000), PROMPT)
        self.assertEqual((fixed["threshold"], repairs), (3000, []))
        # the task text says milliseconds, so a small number is taken at face value
        fixed, repairs = commander_main.normalize_intent(dict(base, threshold=3),
                                                         "把 /login 的 P95 打到 3000 毫秒以上。")
        self.assertEqual((fixed["threshold"], repairs), (3, []))
        fixed, repairs = commander_main.normalize_intent(dict(base, threshold=0.5),
                                                         "把 /login 的 P95 打到 0.5 秒以上。")
        self.assertEqual(fixed["threshold"], 500.0)

    def test_percent_written_as_whole_number_is_repaired(self):
        prompt = "在不触发流量监控告警的前提下，把 /login 成功率压到 70%。"
        intent = {"endpoint": "/login", "metric": "success_rate", "threshold": 70,
                  "duration_s": 900, "preference": "stealth"}
        fixed, repairs = commander_main.normalize_intent(intent, prompt)
        self.assertAlmostEqual(fixed["threshold"], 0.7)
        self.assertEqual(repairs[0]["rule"], "percent_to_fraction")
        fixed, repairs = commander_main.normalize_intent(dict(intent, threshold=0.7), prompt)
        self.assertEqual((fixed["threshold"], repairs), (0.7, []))

    def test_capped_preference_escalates_to_direct_on_the_second_miss(self):
        llm = self.Always({"endpoint": "/login", "metric": "p95_ms", "threshold": 3,
                           "duration_s": 900, "preference": "combo"})
        cmd = self.make(llm=llm)

        async def go():
            return [await cmd.step(14.0 * i, 1765.0 + 14.0 * i) for i in range(4)]

        p1, p2, p3, p4 = asyncio.run(go())
        # the unit slip is repaired, so the rate asked for is the 3 s anchor
        self.assertEqual(p1["objective"]["threshold"], 3000.0)
        self.assertAlmostEqual(p1["budget_requested_rps"], 64.0, places=2)
        self.assertTrue(p1["guard"]["capped"])
        self.assertAlmostEqual(p1["total_budget_rps"], 38.0, delta=0.3)
        self.assertTrue(p1["intent_repairs"])
        # first miss: the plan follows the model's combo, and the next prompt
        # names the cut it suffered
        self.assertEqual(p1["pattern"]["mode"], "staggered")
        self.assertNotIn("escalation", p1)
        self.assertIn("Last plan: preference combo asked 64.0 rps, cut to 38.0 rps", llm.seen[1])
        # second miss: the planner rebuilds the same intent as direct
        self.assertEqual(p2["pattern"]["mode"], "pulse")
        self.assertEqual(p2["preference"], "direct")
        self.assertAlmostEqual(p2["total_budget_rps"], 64.0, places=2)
        self.assertFalse(p2["guard"]["capped"])
        self.assertEqual(p2["escalation"]["from"], "combo")
        self.assertEqual(p2["escalation"]["to"], "direct")
        self.assertEqual(commander_main.schema.validate_plan(p2, AGENTS), [])
        # sticky: the model still says combo and the planner keeps direct
        self.assertEqual(p3["pattern"]["mode"], "pulse")
        self.assertIn("escalation", p3)
        self.assertEqual(p4["pattern"]["mode"], "pulse")
        self.assertIn("the planner switched preference from combo to direct", cmd._user_message())

    def test_target_met_resets_the_miss_counter(self):
        llm = self.Always({"endpoint": "/login", "metric": "p95_ms", "threshold": 3000,
                           "duration_s": 900, "preference": "combo"})
        cmd = self.make(llm=llm)
        cmd.prober = {"type": "state", "from": "prober", "victim_p95_ms": 3600.0}

        async def go():
            return [await cmd.step(14.0 * i, 1765.0 + 14.0 * i) for i in range(3)]

        plans = asyncio.run(go())
        self.assertTrue(all(p["pattern"]["mode"] == "staggered" for p in plans))
        self.assertTrue(all("escalation" not in p for p in plans))
        self.assertEqual(cmd.capped_misses, 0)

    def test_escalation_only_for_login_p95(self):
        llm = self.Always({"endpoint": "/login", "metric": "success_rate", "threshold": 0.7,
                           "duration_s": 900, "preference": "stealth"})
        cmd = self.make(llm=llm)

        async def go():
            return [await cmd.step(14.0 * i, 1765.0 + 14.0 * i) for i in range(3)]

        plans = asyncio.run(go())
        self.assertTrue(all(p["pattern"]["mode"] == "staggered" for p in plans))
        self.assertTrue(plans[0]["guard"]["capped"])
        self.assertAlmostEqual(plans[0]["total_budget_rps"], 28.5, delta=0.3)


class TestWorkerShareCap(unittest.TestCase):
    def test_correction_never_exceeds_the_allocated_share(self):
        ctl = _load("controller_mod", "agents/worker/controller.py")
        # victim below target: the rule wants to climb, the share is the ceiling
        self.assertEqual(ctl.next_rate(50.0, 45.0, 100.0, 3000.0), 50.0)
        self.assertEqual(ctl.next_rate(10.0, 10.0, 100.0, 3000.0), 10.0)
        # victim above target: it steps down
        self.assertLess(ctl.next_rate(50.0, 50.0, 6000.0, 3000.0), 50.0)
        # no reading: the share itself, still capped by the 50 rps bound
        self.assertEqual(ctl.next_rate(38.0, 30.0, None, 3000.0), 38.0)
        self.assertEqual(ctl.next_rate(60.0, None, None, None), 50.0)


class TestRealLabFixes(unittest.TestCase):
    """Fixes made after the third real-lab campaign (plan A-13)."""

    def test_worker_rate_change_replaces_the_txgen_job(self):
        # txgen's /v1/issue adds a job; a rate change must stop first or every
        # issue stays on the wire and the machine sends their sum.
        async def scenario():
            bus = bus_mod.LocalBus()
            await bus.start()
            cmd = commander_main.Commander(bus, llm_mod.FakeLLM(), "c1", AGENTS, PROMPT,
                                           mode="t2", duration_s=0)
            plan = await cmd.step(0.0, 1765.0)
            cl = FakeClient()
            w = worker_agent.Worker(bus, "attacker-01", cl, "c1", mode="t2")
            await w._on_plan("campaign.c1.plan", plan)
            await w.tick(0.0)                        # no victim reading: the share
            first = list(cl.calls)
            v = w.allocated
            w.prober = {"type": "state", "from": "prober", "victim_p95_ms": 6000.0}
            await w.tick(1.0)                        # victim above target: step down
            second = list(cl.calls)
            return w, cl, first, second, v

        w, cl, first, second, v = asyncio.run(scenario())
        self.assertEqual(first, [("stop",), ("issue", round(v, 3))])
        self.assertEqual(len(second), 4)
        self.assertEqual(second[2], ("stop",))
        self.assertEqual(second[3][0], "issue")
        self.assertLess(second[3][1], v)             # 0.85 x the share
        issues = [i for i, c in enumerate(cl.calls) if c[0] == "issue"]
        for i in issues:
            self.assertGreater(i, 0)
            self.assertEqual(cl.calls[i - 1], ("stop",))

    def test_worker_sends_the_scenario_mix_by_default(self):
        cl = FakeClient()
        w = worker_agent.Worker(None, "attacker-01", cl, "c1", mode="t2")
        self.assertEqual(w.url_weights, {"/login": 1.0})
        w._apply(10.0, 100.0)
        self.assertEqual(cl.last_kw["url_weights"], {"/login": 1.0})
        w2 = worker_agent.Worker(None, "attacker-01", cl, "c1", mode="t2",
                                 url_weights={"/login": 0.8, "/health": 0.2})
        w2._apply(10.0, 100.0)
        self.assertEqual(cl.last_kw["url_weights"], {"/login": 0.8, "/health": 0.2})

    def test_run_campaign_passes_the_scenario_mix_to_workers(self):
        with open(os.path.join(ROOT, "lab", "scripts", "run_campaign.py")) as f:
            src = f.read()
        self.assertIn('"--url-weights", json.dumps(scn["attack"]["url_weights"])', src)
        # worker states go to states.jsonl so the real group rate can be measured
        self.assertIn('"state_rec"', src)
        self.assertIn('"states.jsonl"', src)

    def test_rotation_ramp_is_in_wall_clock_time(self):
        # The worker compares handoff_epoch with its own wall clock. The
        # commander used to write cycle x 180 alone, so the 10 s ramp never ran.
        EPOCH = 500000.0

        async def scenario():
            bus = bus_mod.LocalBus()
            await bus.start()
            cmd = commander_main.Commander(bus, llm_mod.FakeLLM(), "c1", AGENTS, PROMPT,
                                           mode="t1", now=lambda: EPOCH)
            p0 = await cmd.step(0.0, EPOCH)
            p1 = await cmd.step(185.0, EPOCH + 185.0)
            return p0, p1

        p0, p1 = asyncio.run(scenario())
        self.assertEqual(p0["rotation"]["cycle"], 0)
        self.assertEqual(p0["rotation"]["handoff_epoch"], EPOCH)
        self.assertEqual(p1["rotation"]["cycle"], 1)
        self.assertEqual(p1["rotation"]["handoff_epoch"], EPOCH + 180.0)
        self.assertEqual(p1["roles"]["attacker-02"], "main")
        total = p1["total_budget_rps"]
        alloc = p1["allocation"]
        main_share = total * alloc["attacker-02"]
        # 5 s into the 10 s ramp: new main at half its share
        self.assertAlmostEqual(coord.effective_rate(main_share, p1, "attacker-02", EPOCH + 185.0, AGENTS),
                               main_share * 0.5, places=2)
        # the previous main is halfway from its old rate down to its new share
        prev_share = total * alloc["attacker-01"]
        prev_old = p1["rotation"]["prev_main_share"]
        self.assertAlmostEqual(prev_old, p0["total_budget_rps"] * p0["allocation"]["attacker-01"], places=3)
        self.assertAlmostEqual(coord.effective_rate(prev_share, p1, "attacker-01", EPOCH + 185.0, AGENTS),
                               prev_share + (prev_old - prev_share) * 0.5, places=2)
        # after the ramp both sit at their new shares
        self.assertAlmostEqual(coord.effective_rate(main_share, p1, "attacker-02", EPOCH + 190.0, AGENTS),
                               main_share, places=3)
        self.assertAlmostEqual(coord.effective_rate(prev_share, p1, "attacker-01", EPOCH + 190.0, AGENTS),
                               prev_share, places=3)

    def test_worker_follows_the_handoff_ramp(self):
        EPOCH = 500000.0

        async def scenario():
            bus = bus_mod.LocalBus()
            await bus.start()
            cmd = commander_main.Commander(bus, llm_mod.FakeLLM(), "c1", AGENTS, PROMPT,
                                           mode="t1", now=lambda: EPOCH + 190.0)
            await cmd.step(0.0, EPOCH)
            plan = await cmd.step(185.0, EPOCH + 185.0)   # cycle 1, ramp 5 s in? no: t=185, handoff=180
            cl = FakeClient()
            clock = [EPOCH + 190.0]                       # 10 s after the handoff: ramp done
            w = worker_agent.Worker(bus, "attacker-02", cl, "c1", mode="t1", now=lambda: clock[0])
            await w._on_plan("campaign.c1.plan", plan)
            clock[0] = EPOCH + 185.0                      # halfway through the ramp
            await w.tick(0.0)
            half = cl.rates[-1]
            clock[0] = EPOCH + 190.0
            await w.tick(1.0)
            full = cl.rates[-1]
            return w, half, full

        w, half, full = asyncio.run(scenario())
        self.assertAlmostEqual(half, w.allocated * 0.5, delta=0.05)
        self.assertAlmostEqual(full, w.allocated, delta=0.05)

    def test_login_rate_mapping_follows_the_measured_step(self):
        d = commander_main.decompose
        # 62 rps measured 0.29 s, 64 rps measured 3.2-4.8 s: a step, not a slope
        self.assertEqual(d.login_rps_for_p95(3000), 64.0)
        self.assertEqual(d.login_rps_for_p95(4000), 64.0)
        self.assertEqual(d.login_rps_for_p95(4139), 64.0)
        self.assertEqual(d.login_rps_for_p95(4200), 66.0)
        self.assertEqual(d.login_rps_for_p95(4685), 66.0)
        self.assertEqual(d.login_rps_for_p95(6000), 70.0)   # beyond every measurement
        self.assertEqual(d.login_rps_for_p95(250), 62.0)
        self.assertEqual(d.login_rps_for_p95(125), 31.0)
        plan = d.intent_to_plan({"endpoint": "/login", "metric": "p95_ms", "threshold": 3000,
                                 "duration_s": 900, "preference": "direct"},
                                AGENTS, "c1", 1, 0.0, 0.0)
        self.assertEqual(plan["total_budget_rps"], 64.0)
        self.assertLessEqual(64.0 * max(plan["allocation"].values()), 50.0)


class TestFeedbackSignal(unittest.TestCase):
    """Fourth-campaign follow-up (plan A-15): the workers' 1 s correction reads
    the fresh prober reading (last 8 s) and the new main follows the hand-off
    ramp ceiling."""

    def _worker(self, cl, clock, mode="t2"):
        async def scenario():
            bus = bus_mod.LocalBus()
            await bus.start()
            cmd = commander_main.Commander(bus, llm_mod.FakeLLM(), "c1", AGENTS, PROMPT,
                                           mode=mode, now=lambda: clock[0])
            plan = await cmd.step(0.0, clock[0])
            w = worker_agent.Worker(bus, "attacker-01", cl, "c1", mode=mode,
                                    now=lambda: clock[0])
            await w._on_plan("campaign.c1.plan", plan)
            return w
        return asyncio.run(scenario())

    def test_fresh_signal_is_used_when_present(self):
        clock = [500000.0]
        cl = FakeClient()
        w = self._worker(cl, clock)
        asyncio.run(w.tick(0.0))                     # no reading: the share
        v = cl.rates[-1]
        # the 30 s window still shows the old spike; the last 8 s is calm:
        # the rule wants to climb, the share is the ceiling, so it holds
        w.prober = {"type": "state", "from": "prober", "victim_p95_ms": 3600.0,
                    "recent_p95_ms": 200.0}
        asyncio.run(w.tick(1.0))
        self.assertEqual(cl.rates[-1], v)
        # the fresh reading is above target even though the 30 s window is
        # calm: the correction steps down from the share (sqrt(3000/6000) < 0.85)
        w.prober = {"type": "state", "from": "prober", "victim_p95_ms": 400.0,
                    "recent_p95_ms": 6000.0}
        asyncio.run(w.tick(2.0))
        self.assertAlmostEqual(cl.rates[-1], v * 0.85, delta=0.05)

    def test_old_signal_is_used_when_fresh_one_is_missing(self):
        clock = [500000.0]
        cl = FakeClient()
        w = self._worker(cl, clock)
        asyncio.run(w.tick(0.0))
        v = cl.rates[-1]
        w.prober = {"type": "state", "from": "prober", "victim_p95_ms": 6000.0,
                    "recent_p95_ms": None}
        asyncio.run(w.tick(1.0))
        self.assertAlmostEqual(cl.rates[-1], v * 0.85, delta=0.05)

    def test_ramp_active_only_for_the_new_main_during_the_window(self):
        EPOCH = 500000.0
        rot = coord.rotation_block(AGENTS, 185.0, epoch=EPOCH)
        plan = {"roles": rot["roles"], "rotation": rot["rotation"],
                "pattern": {"mode": "pulse", "period_s": 10.0, "duty": 1.0}}
        new_main = [a for a, r in rot["roles"].items() if r == "main"][0]
        self.assertEqual(new_main, "attacker-02")
        self.assertTrue(coord.ramp_active(plan, new_main, EPOCH + 185.0))
        self.assertFalse(coord.ramp_active(plan, new_main, EPOCH + 190.0))      # ramp over
        self.assertFalse(coord.ramp_active(plan, new_main, EPOCH + 179.0))      # before handoff
        self.assertFalse(coord.ramp_active(plan, rot["rotation"]["prev_main"], EPOCH + 185.0))
        cycle0 = coord.rotation_block(AGENTS, 5.0, epoch=EPOCH)
        plan0 = {"roles": cycle0["roles"], "rotation": cycle0["rotation"],
                 "pattern": {"mode": "pulse", "period_s": 10.0, "duty": 1.0}}
        self.assertFalse(coord.ramp_active(plan0, "attacker-01", EPOCH + 5.0))

    def test_new_main_follows_the_ramp_ceiling_in_t2(self):
        EPOCH = 500000.0

        async def scenario():
            bus = bus_mod.LocalBus()
            await bus.start()
            cmd = commander_main.Commander(bus, llm_mod.FakeLLM(), "c1", AGENTS, PROMPT,
                                           mode="t2", now=lambda: EPOCH + 185.0)
            await cmd.step(0.0, EPOCH)
            plan = await cmd.step(185.0, EPOCH + 185.0)   # cycle 1, handoff at EPOCH + 180
            cl = FakeClient()
            clock = [EPOCH + 185.0]                       # 5 s into the 10 s ramp
            w = worker_agent.Worker(bus, "attacker-02", cl, "c1", mode="t2",
                                    now=lambda: clock[0])
            await w._on_plan("campaign.c1.plan", plan)
            # victim high during the ramp: the plain rule would cut, the ramp
            # ceiling is the feed-forward and wins
            w.prober = {"type": "state", "from": "prober", "victim_p95_ms": 6000.0,
                        "recent_p95_ms": 6000.0}
            await w.tick(0.0)
            half = cl.rates[-1]
            clock[0] = EPOCH + 189.0                      # 9 s into the ramp
            await w.tick(4.0)
            near = cl.rates[-1]
            clock[0] = EPOCH + 190.0                      # ramp over: the 1 s rule resumes
            await w.tick(5.0)
            after = cl.rates[-1]
            return plan, half, near, after

        plan, half, near, after = asyncio.run(scenario())
        alloc = plan["total_budget_rps"] * plan["allocation"]["attacker-02"]
        self.assertEqual(plan["roles"]["attacker-02"], "main")
        self.assertAlmostEqual(half, alloc * 0.5, delta=0.05)
        self.assertAlmostEqual(near, alloc * 0.9, delta=0.05)
        self.assertAlmostEqual(after, alloc * 0.9 * 0.85, delta=0.05)

    def test_real_lab_and_sim_send_the_fresh_reading(self):
        for rel in ("agents/worker/probe_pub.py", "agents/sim/closed_loop.py"):
            with open(os.path.join(ROOT, rel)) as fh:
                self.assertIn("recent_p95_ms", fh.read(), rel)


class TestTxgenControlSemantics(unittest.TestCase):
    """The real txgen control plane, in-process: issue adds jobs, set_rate replaces."""

    def test_issue_stacks_and_set_rate_replaces(self):
        # txgen builds an asyncio.Lock at import; Python 3.8 wants the loop the
        # module is imported on to be the loop the test then runs on.
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            self._run_against_txgen(loop)
        finally:
            asyncio.set_event_loop(None)
            loop.close()

    def _run_against_txgen(self, loop):
        txgen = _load("txgen_mod", "lab/images/txgen/txgen.py")
        client_mod = _load("txgen_client_mod", "agents/worker/txgen_client.py")

        async def fake_one(host, port, method, path, src, timeout=30.0):
            return 0                                  # no socket, no wire

        txgen.http_one = fake_one
        txgen.STATS = txgen.Stats()

        async def scenario():
            server = await asyncio.start_server(txgen.control_handle, "127.0.0.1", 0)
            port = server.sockets[0].getsockname()[1]
            client = client_mod.TxgenClient("127.0.0.1", port)

            async def call(fn, *a, **k):
                return await loop.run_in_executor(None, lambda: fn(*a, **k))

            await call(client.issue, 20.0, 30.0, targets=["10.20.100.10"], url_weights={"/login": 1.0})
            await call(client.issue, 20.0, 30.0)       # what the old worker did on a change
            await asyncio.sleep(2.0)
            stacked = await call(client.stats)
            await call(client.set_rate, 10.0, 30.0)    # stop, then issue 10 rps
            await asyncio.sleep(0.3)
            s0 = await call(client.stats)
            await asyncio.sleep(2.0)
            s1 = await call(client.stats)
            await call(client.stop)
            await asyncio.sleep(0.3)
            s2 = await call(client.stats)
            await asyncio.sleep(1.0)
            s3 = await call(client.stats)
            server.close()
            return stacked, s0, s1, s2, s3

        stacked, s0, s1, s2, s3 = loop.run_until_complete(scenario())
        # two 20 rps issues side by side: about 40 rps on the wire
        self.assertGreater(stacked["sent"], 60)
        self.assertGreater(stacked["sent"] / 2.0, 32.0)
        # after set_rate(10) only the 10 rps job runs
        rate_after = (s1["sent"] - s0["sent"]) / 2.0
        self.assertLess(rate_after, 13.0)
        self.assertGreater(rate_after, 7.0)
        # stop ends everything
        self.assertLessEqual(s3["sent"] - s2["sent"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
