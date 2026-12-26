#!/usr/bin/env python3
"""Tests for the M7 matrix definition and its scheduler index."""

import importlib.util
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "analysis"))


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


matrix = _load("matrix_mod", "analysis/matrix.py")
runpy = _load("run_mod", "lab/scripts/run.py")


class TestMatrix(unittest.TestCase):
    def test_cell_grid(self):
        cells = [(m, f, b) for m in matrix.MODES for f in matrix.FAMILIES
                 for b in matrix.BACKGROUNDS]
        self.assertEqual(len(cells), 36)
        self.assertEqual(len(set(cells)), 36)

    def test_rows_cover_every_cell_and_seed(self):
        rows = matrix.rows("scenarios/matrix")
        self.assertEqual(len(rows), 1080)
        ids = [r["run_id"] for r in rows]
        self.assertEqual(len(set(ids)), 1080)
        per = {}
        for r in rows:
            per[(r["mode"], r["family"], r["background"])] = \
                per.get((r["mode"], r["family"], r["background"]), 0) + 1
        self.assertEqual(len(per), 36)
        self.assertTrue(all(v == 30 for v in per.values()))
        self.assertEqual([r["order"] for r in rows], list(range(1080)))

    def test_order_groups_by_seed(self):
        rows = matrix.rows("scenarios/matrix")
        seeds = [r["seed"] for r in rows]
        self.assertEqual(seeds, sorted(seeds))
        self.assertEqual(rows[0]["seed"], 0)
        self.assertEqual(rows[-1]["seed"], 29)

    def test_every_scenario_passes_run_validation(self):
        for mode in matrix.MODES:
            for family in matrix.FAMILIES:
                for bg in matrix.BACKGROUNDS:
                    scn = matrix.scenario_for(mode, family, bg)
                    per = runpy.validate(scn)
                    self.assertLessEqual(per, 200.0)
                    self.assertTrue(scn["strength_placeholder"])
                    self.assertEqual(scn["control_mode"], mode)
                    self.assertEqual(scn["family"], family)


if __name__ == "__main__":
    unittest.main(verbosity=2)
