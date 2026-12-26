#!/usr/bin/env python3
"""Tests for the M8 statistics and replay pipeline."""

import importlib.util
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "analysis"))


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


stats = _load("stats_mod", "analysis/stats.py")
synth = _load("synth_mod", "analysis/synth.py")
replay = _load("replay_mod", "analysis/replay.py")
report = _load("report_mod", "analysis/report.py")


class TestStats(unittest.TestCase):
    def test_bootstrap_ci_contains_mean(self):
        xs = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
        lo, hi = stats.bootstrap_ci(xs, n=500, seed=1)
        self.assertLess(lo, stats.mean(xs))
        self.assertGreater(hi, stats.mean(xs))
        self.assertLess(lo, hi)

    def test_cliffs_delta_sign(self):
        self.assertGreater(stats.cliffs_delta([5, 6, 7], [1, 2, 3]), 0.9)
        self.assertLess(stats.cliffs_delta([1, 2, 3], [5, 6, 7]), -0.9)
        self.assertEqual(stats.cliffs_delta([2, 2], [2, 2]), 0.0)

    def test_paired_permutation_separates_and_accepts_null(self):
        a = [10, 11, 10, 12, 11, 10]
        b = [4, 3, 5, 4, 4, 3]
        # 6 pairs give a floor of 1/64 for the exact test; 0.05 is the ceiling.
        self.assertLess(stats.paired_permutation(a, b, n=1000, seed=3), 0.05)
        self.assertEqual(stats.paired_permutation(a, a, n=1000, seed=3), 1.0)

    def test_bh_rejects_planted_signal(self):
        pvals = [0.0001, 0.0002, 0.4, 0.6, 0.8]
        rej, adj = stats.benjamini_hochberg(pvals, q=0.05)
        self.assertEqual(rej[:2], [True, True])
        self.assertEqual(rej[2:], [False, False, False])
        self.assertTrue(all(adj[i] <= adj[i + 1] or pvals[i] >= pvals[i + 1]
                            for i in range(len(pvals) - 1)))


class TestReport(unittest.TestCase):
    def rows(self):
        out = []
        for seed in range(8):
            for mode, bump in (("b1", 0.0), ("b3", 0.35), ("t2", 0.5)):
                out.append({"mode": mode, "family": "http-flood", "seed": seed,
                            "detector": "d1", "tpr": min(1.0, 0.4 + bump),
                            "delay_s": 5.0, "longest_run": 3})
        return out

    def test_main_table_and_pairwise(self):
        rows = self.rows()
        table = report.main_table(rows)
        self.assertIn("http-flood", table)
        self.assertIn("b3", table)
        pw = report.pairwise(rows, [("b1", "b3"), ("b3", "t2")])
        self.assertIn("p_BH", pw)
        lines = [l for l in pw.splitlines() if l.startswith("| http-flood")]
        self.assertEqual(len(lines), 2)
        self.assertTrue(all("yes" in l for l in lines))

    def test_pairwise_skips_without_seed(self):
        self.assertIn("skipped", report.pairwise([{"kind": "pulse"}], [("a", "b")]))


class TestReplayPipeline(unittest.TestCase):
    def test_synthetic_traces_flow_through_d1_d2_and_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            cases = []
            for i, kind in enumerate(["benign", "pulse", "staggered"]):
                import random
                rng = random.Random(100 + i)
                cases.append(synth.make_case(tmp, kind, kind, rng, 60, 180, 240))
            by_kind = {c["kind"]: c for c in cases}
            rows = replay.evaluate([by_kind["benign"]["pcap"]],
                                   [by_kind["pulse"]["pcap"].replace(".pcap", ".json"),
                                    by_kind["staggered"]["pcap"].replace(".pcap", ".json")])
            d1 = {r["kind"]: r for r in rows if r["detector"] == "d1"}
            d2 = {r["kind"]: r for r in rows if r["detector"] == "d2"}
            for kind in ("pulse", "staggered"):
                self.assertEqual(d1[kind]["tpr"], 1.0, kind)
                self.assertIsNotNone(d1[kind]["delay_s"], kind)
            # A machine that bursts periodically is spectral evidence; a
            # constant-rate flood is not. The pipeline must show that split.
            self.assertGreater(d2["staggered"]["tpr"], d2["pulse"]["tpr"])
            table = report.main_table(rows)
            self.assertIn("staggered", table)
            path = os.path.join(tmp, "results.md")
            with open(path, "w") as f:
                f.write(table)
            self.assertGreater(os.path.getsize(path), 100)


if __name__ == "__main__":
    unittest.main(verbosity=2)
