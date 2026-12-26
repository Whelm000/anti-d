#!/usr/bin/env python3
"""One-second aggregation shared by D1 and D2.

Both detectors want the same raw material: how many packets arrived each second,
from how many distinct sources, to which ports, and how many of them opened a
connection. Binning once keeps the two detectors comparable on the same input.
"""

import math
from collections import Counter


def bin_packets(packets, t0=None):
    """Group packets into 1 s bins keyed by integer second offset.

    Returns {idx: {"n": int, "syn": int, "src": Counter, "dport": Counter}}.
    t0 defaults to the first packet's timestamp, so a replay keeps the same
    relative timeline as the capture.
    """
    bins = {}
    first = None
    for p in packets:
        if first is None:
            first = p["ts"]
        base = t0 if t0 is not None else first
        idx = int(p["ts"] - base)
        b = bins.get(idx)
        if b is None:
            b = {"n": 0, "syn": 0, "src": Counter(), "dport": Counter()}
            bins[idx] = b
        b["n"] += 1
        if p["proto"] == "tcp" and "S" in p["flags"] and "A" not in p["flags"]:
            b["syn"] += 1
        if p["proto"] in ("tcp", "udp"):
            b["src"][p["src"]] += 1
            b["dport"][p["dport"]] += 1
    return bins


def shannon(counts):
    total = sum(counts.values())
    if total <= 0:
        return 0.0
    h = 0.0
    for c in counts.values():
        p = c / total
        h -= p * math.log2(p)
    return h


def window_vector(b):
    """The four quantities D1 watches, in fixed order."""
    return [
        shannon(b["src"]),                      # source entropy, bits
        shannon(b["dport"]),                    # destination port entropy, bits
        b["syn"] / b["n"] if b["n"] else 0.0,   # SYN share
        float(b["syn"]),                        # new connection attempts
    ]


def source_series(bins, sources=None, upto=None):
    """Per-source 1 Hz arrival counts, aligned to a common second axis."""
    if upto is None:
        upto = (max(bins) + 1) if bins else 0
    if sources is None:
        sources = set()
        for b in bins.values():
            sources.update(b["src"].keys())
    series = {s: [0] * upto for s in sources}
    for idx, b in bins.items():
        if idx < 0 or idx >= upto:
            continue
        for s, c in b["src"].items():
            if s in series:
                series[s][idx] = c
    return series


def group_series(series):
    """Sum of all per-source series: the aggregate the operator actually sees."""
    n = len(next(iter(series.values()))) if series else 0
    out = [0] * n
    for s in series.values():
        for i, c in enumerate(s):
            out[i] += c
    return out
