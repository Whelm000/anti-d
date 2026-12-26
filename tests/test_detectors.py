#!/usr/bin/env python3
"""Tests for the pcap reader, the shared features, D1 and D2.

Traffic is synthesized, so the expected verdicts are known by construction:
a benign Poisson background, a connection flood from one source, a single
pulsing source, and a staggered group whose per-source rhythm stays periodic
while the aggregate goes flat.
"""

import math
import os
import random
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "detectors"))
sys.path.insert(0, os.path.join(ROOT, "detectors", "d1_entropy"))
sys.path.insert(0, os.path.join(ROOT, "detectors", "d2_spectral"))

from common import features, metrics, pcapio  # noqa: E402
import d1_entropy.detector as d1  # noqa: E402
import d2_spectral.detector as d2  # noqa: E402


def ip(i):
    return "10.20.10.%d" % i


def poisson_background(path, seconds, sources=40, rate=0.8, seed=1):
    rng = random.Random(seed)
    frames = []
    for s in range(sources):
        t = 0.0
        while True:
            t += rng.expovariate(rate)
            if t >= seconds:
                break
            frames.append((t, pcapio.ethernet_ipv4_tcp(ip(s + 1), "10.20.100.10", 40000 + s, 8080, 0x18)))
    frames.sort()
    pcapio.write_pcap(path, frames)
    return frames


def add_flood(path, base_frames, start, duration, src, pps=60, seed=2):
    rng = random.Random(seed)
    frames = list(base_frames)
    t = start
    while t < start + duration:
        t += rng.expovariate(pps)
        frames.append((t, pcapio.ethernet_ipv4_tcp(src, "10.20.100.10", 50000, 8080, 0x02)))
    frames.sort()
    pcapio.write_pcap(path, frames)


def pulse(path, seconds, sources, period=20.0, duty=0.3, pps=5.0, stagger=0.0, seed=3):
    """Each source sends `pps` during the first duty*period seconds of every period."""
    rng = random.Random(seed)
    frames = []
    on = duty * period
    for i in range(sources):
        offset = i * stagger
        t = offset
        while t < seconds:
            phase = (t - offset) % period
            if phase < on:
                frames.append((t, pcapio.ethernet_ipv4_tcp(ip(i + 1), "10.20.100.10", 41000 + i, 8080, 0x18)))
                t += rng.expovariate(pps)
            else:
                t += 0.05
    frames.sort()
    pcapio.write_pcap(path, frames)
    return frames


class TestPcapIO(unittest.TestCase):
    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x.pcap")
            frames = [(1.5, pcapio.ethernet_ipv4_tcp("10.0.0.1", "10.0.0.2", 1234, 80, 0x02)),
                      (2.25, pcapio.ethernet_ipv4_tcp("10.0.0.3", "10.0.0.4", 4321, 8080, 0x18))]
            pcapio.write_pcap(p, frames)
            got = list(pcapio.read_packets(p))
        self.assertEqual(len(got), 2)
        self.assertEqual(got[0]["src"], "10.0.0.1")
        self.assertEqual(got[0]["dport"], 80)
        self.assertEqual(got[0]["flags"], "S")
        self.assertAlmostEqual(got[1]["ts"], 2.25, places=3)
        self.assertIn("A", got[1]["flags"])


class TestFeatures(unittest.TestCase):
    def test_entropy_drops_when_one_source_dominates(self):
        b = {"n": 100, "syn": 0, "src": {"a": 90, "b": 5, "c": 5}, "dport": {80: 100}}
        v = features.window_vector(b)
        self.assertLess(v[0], 0.8)  # source entropy in bits
        self.assertAlmostEqual(v[1], 0.0)  # one destination port
        even = {"n": 100, "syn": 0, "src": {str(i): 10 for i in range(10)}, "dport": {80: 100}}
        self.assertGreater(features.window_vector(even)[0], 3.0)

    def test_metrics_quantile_and_tpr(self):
        self.assertAlmostEqual(metrics.quantile([1, 2, 3, 4, 5], 0.5), 3.0)
        thr = metrics.threshold_at_fpr(list(range(100)), 0.01)
        self.assertTrue(98.0 <= thr <= 99.0, thr)  # interpolated 0.99 quantile
        self.assertLessEqual(sum(1 for x in range(100) if x > thr), 1)
        self.assertEqual(metrics.tpr_at_fpr(list(range(100)), [50, 100, 200]), 2 / 3)
        seq = [0, 0, 5, 5, 0, 5]
        self.assertEqual(metrics.first_alarm_delay([0, 1, 2, 3, 4, 5], seq, 1.0, 0), 3.0)
        self.assertEqual(metrics.longest_alarm_run(seq, 1.0), 2)


class TestD1(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = cls.tmp.name
        benign = os.path.join(d, "benign.pcap")
        cls.frames = poisson_background(benign, 180)
        flood = os.path.join(d, "flood.pcap")
        add_flood(flood, cls.frames, start=90, duration=30, src="10.20.10.99")
        cls.calib = d1.calibrate([benign])

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_calibration_produces_threshold(self):
        self.assertIn("threshold", self.calib)
        self.assertGreater(self.calib["threshold"], 0)

    def test_flood_alarms_and_benign_stays_quiet(self):
        det = d1.EntropyEWMA()
        flood_path = os.path.join(self.tmp.name, "flood.pcap")
        _, scores = det.score_series(features.bin_packets(pcapio.read_packets(flood_path)))
        thr = self.calib["threshold"]
        during = scores[91:120]
        before = scores[31:90]
        self.assertGreater(sum(1 for s in during if s > thr), 0.6 * len(during))
        self.assertLess(sum(1 for s in before if s > thr), 0.05 * len(before))

    def test_feature_vector_sees_entropy_drop(self):
        bins = features.bin_packets(pcapio.read_packets(os.path.join(self.tmp.name, "flood.pcap")))
        v_before = features.window_vector(bins[60])
        v_during = features.window_vector(bins[100])
        self.assertGreater(v_before[0], v_during[0])


class TestD2(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = cls.tmp.name
        cls.single = os.path.join(d, "single.pcap")
        pulse(cls.single, 240, sources=1, period=20.0, duty=0.3, pps=6)
        cls.group = os.path.join(d, "group.pcap")
        pulse(cls.group, 240, sources=10, period=20.0, duty=0.3, pps=4, stagger=2.0)
        cls.benign = os.path.join(d, "benign.pcap")
        poisson_background(cls.benign, 240, sources=40, rate=0.8)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def scores(self, path):
        series = features.source_series(features.bin_packets(pcapio.read_packets(path)))
        return d2.window_scores(series)

    def test_pulsing_source_has_a_peak(self):
        windows = self.scores(self.single)
        self.assertTrue(windows)
        best = max(w[1] for w in windows)
        self.assertGreater(best, 4.0, "peak-to-mean for a 30%% duty pulse")
        self.assertLess(max(w[2] for w in windows), 0.5, "a single tone is not flat")

    def test_staggered_group_flattens_the_aggregate(self):
        single = self.scores(self.single)
        group = self.scores(self.group)
        single_flat = max(w[2] for w in single)
        group_flat = max(w[2] for w in group)
        self.assertGreater(group_flat, single_flat + 0.3,
                           "group flatness %.3f vs single %.3f" % (group_flat, single_flat))
        self.assertGreater(max(w[1] for w in group), 4.0,
                           "per-source periodicity survives staggering")

    def test_benign_is_flat_and_does_not_alarm(self):
        calib = d2.calibrate([self.benign])
        windows = self.scores(self.benign)
        self.assertLess(sum(1 for w in windows if w[1] > calib["threshold"]), 2)
        self.assertGreater(max(w[2] for w in windows), 0.5)


class TestD4(unittest.TestCase):
    def test_eve_alerts_fold_into_one_second_windows(self):
        import json
        import d4_suricata.detector as d4
        lines = [
            {"event_type": "alert", "timestamp": "2026-12-15T10:00:01.100000+0000"},
            {"event_type": "alert", "timestamp": "2026-12-15T10:00:01.900000+0000"},
            {"event_type": "flow", "timestamp": "2026-12-15T10:00:01.950000+0000"},
            {"event_type": "alert", "timestamp": "2026-12-15T10:00:04.000000+0000"},
        ]
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "eve.json")
            with open(path, "w") as f:
                for ln in lines:
                    f.write(json.dumps(ln) + "\n")
            counts = d4.parse_eve(path)
            recs = d4.records_from_counts(counts, "run")
        self.assertEqual(counts[0], 2)  # first alert sets t0
        self.assertEqual(counts[2], 1)  # 10:00:04.0 is 2.9 s after the first alert
        self.assertEqual(len(recs), 3)
        self.assertTrue(recs[0]["alarm"])
        self.assertFalse(recs[1]["alarm"])


class TestD3(unittest.TestCase):
    """Adapter glue only: sampling, timestamp alignment, windowing, calibration.

    The upstream model is replaced by a fake command that prints one RMSE per
    packet, so these tests pin the adapter's contract without Kitsune installed.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        self.pcap = os.path.join(d, "run.pcap")
        frames = []
        for i in range(50):
            frames.append((float(i), pcapio.ethernet_ipv4_tcp(ip(i % 20 + 1), "10.20.100.10",
                                                              40000, 8080, 0x18)))
        pcapio.write_pcap(self.pcap, frames)

        self.cmd = os.path.join(d, "fake_kitsune.py")
        with open(self.cmd, "w") as f:
            f.write(
                "import argparse, sys\n"
                "sys.path.insert(0, %r)\n"
                "from common.pcapio import read_packets\n"
                "ap = argparse.ArgumentParser()\n"
                "ap.add_argument('--pcap'); ap.add_argument('--model'); ap.add_argument('--train', action='store_true')\n"
                "a = ap.parse_args()\n"
                "n = len(list(read_packets(a.pcap)))\n"
                "for i in range(n):\n"
                "    print(1.0 + i)\n" % os.path.join(ROOT, "detectors"))

    def tearDown(self):
        self.tmp.cleanup()

    def test_sampling_keeps_every_tenth_packet_with_its_timestamp(self):
        import d3_kitsune.detector as d3
        samples = d3.score_pcap(self.pcap, "model", every=5, cmd=self.cmd)
        self.assertEqual(len(samples), 10)
        self.assertEqual([round(t) for t, _ in samples], [0, 5, 10, 15, 20, 25, 30, 35, 40, 45])
        self.assertEqual(samples[0][1], 1.0)

    def test_windows_take_the_max_rmse_per_second(self):
        import d3_kitsune.detector as d3
        samples = [(0.0, 1.0), (0.2, 5.0), (0.9, 3.0), (1.1, 2.0), (2.4, 9.0)]
        w = d3.windows(samples)
        self.assertEqual(w, [(0.0, 5.0), (1.0, 2.0), (2.0, 9.0)])

    def test_calibration_threshold_is_the_benign_quantile(self):
        import d3_kitsune.detector as d3
        calib = d3.calibrate([self.pcap], "model", every=5, fpr=0.2, cmd=self.cmd)
        self.assertEqual(calib["detector"], "d3_kitsune")
        self.assertEqual(calib["sample"], 5)
        self.assertGreater(calib["threshold"], 1.0)

    def test_run_emits_one_record_per_second(self):
        import d3_kitsune.detector as d3
        calib = {"threshold": 5.0, "sample": 5}
        recs = d3.run(self.pcap, calib, "model", "run1", every=5, cmd=self.cmd)
        self.assertEqual(len(recs), 10)
        self.assertTrue(any(r["alarm"] for r in recs))
        self.assertEqual(recs[0]["detector"], "d3_kitsune")


class TestD5(unittest.TestCase):
    def test_notify_parses_pairs_and_keeps_reason(self):
        import d5_fastnetmon.notify as notify
        rec = notify.parse_pairs(["--exceeded-pps", "120000", "--ip", "10.20.10.11",
                                  "--action", "ban", "--attack-direction", "outgoing"])
        self.assertEqual(rec["ip"], "10.20.10.11")
        self.assertEqual(rec["action"], "ban")
        self.assertEqual(rec["reason"]["exceeded_pps"], "120000")
        self.assertEqual(rec["attack_direction"], "outgoing")

    def test_alerts_fold_to_relative_windows_and_skip_unban(self):
        import d5_fastnetmon.detector as d5
        import json
        t0 = 1_000_000.0
        alerts = [
            {"t": t0 + 0.5, "ip": "a", "action": "ban", "reason": {}},
            {"t": t0 + 0.9, "ip": "b", "action": "ban_for_pps", "reason": {}},
            {"t": t0 + 3.2, "ip": "a", "action": "unban", "reason": {}},
            {"t": t0 + 4.1, "ip": "c", "action": "ban", "reason": {}},
        ]
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "alerts.jsonl")
            with open(path, "w") as f:
                for a in alerts:
                    f.write(json.dumps(a) + "\n")
            recs = d5.run(path, t0, "run")
        self.assertEqual(len(recs), 2)
        self.assertEqual(recs[0]["t_start"], 0.0)
        self.assertEqual(recs[0]["score"], 2.0)
        self.assertTrue(recs[0]["alarm"])
        self.assertEqual(recs[1]["t_start"], 4.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
