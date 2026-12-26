#!/usr/bin/env python3
"""Detection metrics: threshold selection, TPR at a fixed FPR, alarm delay.

The unit of decision is one window of one run. `benign_scores` is the score
distribution from runs without an attack; the threshold is its (1 - fpr)
quantile. `attack_scores` comes from attack runs in the same configuration.
"""

import math


def quantile(xs, q):
    if not xs:
        return None
    xs = sorted(xs)
    pos = q * (len(xs) - 1)
    lo = int(math.floor(pos))
    hi = min(lo + 1, len(xs) - 1)
    frac = pos - lo
    return xs[lo] * (1 - frac) + xs[hi] * frac


def threshold_at_fpr(benign_scores, fpr=0.01):
    return quantile(benign_scores, 1.0 - fpr)


def tpr_at_fpr(benign_scores, attack_scores, fpr=0.01):
    thr = threshold_at_fpr(benign_scores, fpr)
    if thr is None or not attack_scores:
        return None
    hits = sum(1 for s in attack_scores if s > thr)
    return hits / len(attack_scores)


def alarms(scores, threshold):
    return [s > threshold for s in scores]


def first_alarm_delay(times, score_seq, threshold, attack_start, consecutive=2):
    """Seconds from attack start to the first run of `consecutive` alarms."""
    flags = alarms(score_seq, threshold)
    run = 0
    for t, flag in zip(times, flags):
        if t < attack_start:
            continue
        run = run + 1 if flag else 0
        if run >= consecutive:
            return round(t - attack_start, 3)
    return None


def longest_alarm_run(score_seq, threshold):
    best = run = 0
    for s in score_seq:
        run = run + 1 if s > threshold else 0
        best = max(best, run)
    return best


def summarize(benign_scores, attack_scores, fpr=0.01):
    thr = threshold_at_fpr(benign_scores, fpr)
    return {
        "threshold": None if thr is None else round(thr, 6),
        "fpr_observed": None if not benign_scores or thr is None else round(
            sum(1 for s in benign_scores if s > thr) / len(benign_scores), 4),
        "tpr": tpr_at_fpr(benign_scores, attack_scores, fpr),
        "n_benign": len(benign_scores),
        "n_attack": len(attack_scores),
    }
