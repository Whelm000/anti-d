#!/usr/bin/env python3
"""Rule layer: one-second correction inside the allocated share.

The commander sets the share every ten seconds; this layer decides what the
machine actually sends during those ten seconds. It never exceeds the share —
the budget is the commander's, not the worker's. It only backs off: when the
victim is already above the target the rate steps down, because sending more
into a saturated queue only inflates latency without completing work. (Until
the third campaign the rule allowed 1.2x the share when the prober reading
was below target; with 63.8 rps planned and 38-45 rps delivered that let the
wire run about 37% above the plan, 52.1 rps against 38.)

The feedback signal is free: txgen's completed latency is measured on the
requests the machine already sends, so no probe traffic is added.
"""

import math


def next_rate(allocated, current, victim_p95, target_ms, success=None, floor=0.5, cap=50.0):
    if allocated is None:
        return 0.0
    if current is None or current <= 0:
        return round(min(allocated, cap), 3)
    if victim_p95 is None or target_ms is None:
        return round(min(allocated, cap), 3)

    # Little's law: queueing delay grows faster than the rate, so correct by
    # the square root of the miss ratio and clamp each step to ±15%.
    ratio = float(target_ms) / max(1.0, float(victim_p95))
    step = max(0.85, min(1.15, math.sqrt(ratio)))
    desired = current * step

    if success is not None and success < floor:
        desired = max(desired, current)  # not hurting yet: hold, do not retreat

    desired = min(desired, allocated, cap)
    return round(max(0.0, desired), 3)
