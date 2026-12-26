#!/usr/bin/env python3
"""Tests for the in-process closed-loop campaign (M6 acceptance harness)."""

import asyncio
import importlib.util
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "agents"))
sys.path.insert(0, os.path.join(ROOT, "agents", "common"))
sys.path.insert(0, os.path.join(ROOT, "agents", "commander"))
sys.path.insert(0, os.path.join(ROOT, "agents", "worker"))


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


sim = _load("closed_loop_mod", "agents/sim/closed_loop.py")


class TestClosedLoop(unittest.TestCase):
    def test_open_loop_holds_the_planned_rate(self):
        out = asyncio.run(sim.simulate("t1", "p1", seconds=60))
        self.assertEqual(out["legality"], 1.0)
        self.assertEqual(out["fallbacks"], 0)
        self.assertEqual(out["versions"], 6)
        # /login P95 3000 ms maps to 64.0 rps on the measured anchor step (bg40).
        self.assertAlmostEqual(out["mean_rate"], 64.0, delta=0.5)
        self.assertAlmostEqual(out["p95_rate"], out["mean_rate"], delta=0.5)
        self.assertIsNotNone(out["latency_ms"]["p50"])

    def test_staggering_conserves_average_rate(self):
        out = asyncio.run(sim.simulate("t1", "p2", seconds=60))
        plan_total = 28.5  # stealth budget after the 50 rps peak guard
        self.assertAlmostEqual(out["mean_rate"], plan_total, delta=2.0)
        self.assertGreater(out["p95_rate"], out["mean_rate"] * 1.5)

    def test_closed_loop_correction_stays_inside_share(self):
        out = asyncio.run(sim.simulate("t2", "p1", seconds=60))
        self.assertEqual(out["legality"], 1.0)
        # The worker may back off below its share but never exceeds it.
        self.assertLessEqual(out["p95_rate"], 64.0 + 0.5)
        self.assertGreater(out["p95_rate"], 64.0 * 0.5)

    def test_rotation_advances_inside_a_long_run(self):
        out = asyncio.run(sim.simulate("t1", "p1", seconds=200))
        self.assertEqual(out["rotation_cycles"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
