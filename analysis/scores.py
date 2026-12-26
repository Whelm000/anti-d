#!/usr/bin/env python3
"""Score series from D1 and D2, computed in-process for the replay pipeline.

The detector CLIs write JSONL records; the analysis layer wants arrays it can
threshold and resample. Both paths call the same detector classes, so the
numbers a table shows are the numbers the detector CLI would write.
"""

import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DET = os.path.join(ROOT, "detectors")
sys.path.insert(0, DET)


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


d1 = _load("d1_detector_mod", "detectors/d1_entropy/detector.py")
d2 = _load("d2_detector_mod", "detectors/d2_spectral/detector.py")


def d1_series(pcap_path):
    """(times, scores) for every second; first WARMUP seconds score 0."""
    bins = d1.bin_packets(d1.read_packets(pcap_path))
    return d1.EntropyEWMA(warmup=d1.WARMUP).score_series(bins)


def d2_series(pcap_path):
    """[(t_end, score, group_flatness, active_sources)] per 60 s window."""
    series = d2.source_series(d2.bin_packets(d2.read_packets(pcap_path)))
    return d2.window_scores(series)


def d1_benign_scores(pcap_paths, warmup=None):
    warmup = d1.WARMUP if warmup is None else warmup
    out = []
    for p in pcap_paths:
        _, scores = d1_series(p)
        out.extend(scores[warmup:])
    return out


def d2_benign_scores(pcap_paths):
    out = []
    for p in pcap_paths:
        out.extend(w[1] for w in d2_series(p))
    return out
