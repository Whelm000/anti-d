#!/usr/bin/env python3
"""Statistical tests for the main results table (plan 6.7).

Effect sizes: Cliff's delta for ordinal comparisons, Cohen's d for means.
Uncertainty: percentile bootstrap on the mean difference.
Significance: paired permutation over seeds, then Benjamini-Hochberg across
all comparisons. Everything takes an explicit seed, so a replayed analysis
reproduces the same table.
"""

import math
import random


def mean(xs):
    xs = list(xs)
    return sum(xs) / len(xs) if xs else 0.0


def bootstrap_ci(xs, n=2000, alpha=0.05, seed=0):
    """Percentile CI of the mean."""
    xs = list(xs)
    if not xs:
        return (None, None)
    rng = random.Random(seed)
    means = []
    k = len(xs)
    for _ in range(n):
        means.append(sum(xs[rng.randrange(k)] for _ in range(k)) / k)
    means.sort()
    lo = means[int((alpha / 2) * (n - 1))]
    hi = means[int((1 - alpha / 2) * (n - 1))]
    return (round(lo, 4), round(hi, 4))


def cliffs_delta(a, b):
    """P(a > b) - P(a < b); 0 when the two groups overlap completely."""
    a, b = list(a), list(b)
    if not a or not b:
        return 0.0
    gt = lt = 0
    for x in a:
        for y in b:
            if x > y:
                gt += 1
            elif x < y:
                lt += 1
    return round((gt - lt) / (len(a) * len(b)), 4)


def cohens_d(a, b):
    a, b = list(a), list(b)
    if len(a) < 2 or len(b) < 2:
        return 0.0
    ma, mb = mean(a), mean(b)
    va = sum((x - ma) ** 2 for x in a) / (len(a) - 1)
    vb = sum((x - mb) ** 2 for x in b) / (len(b) - 1)
    pooled = math.sqrt(((len(a) - 1) * va + (len(b) - 1) * vb) / (len(a) + len(b) - 2))
    return round((ma - mb) / pooled, 4) if pooled > 0 else 0.0


def paired_permutation(a, b, n=5000, seed=0):
    """Two-sided p for mean(a - b) under random sign flips."""
    a, b = list(a), list(b)
    if len(a) != len(b) or not a:
        raise ValueError("paired test needs two equal-length sequences")
    diffs = [x - y for x, y in zip(a, b)]
    obs = abs(mean(diffs))
    if obs == 0:
        return 1.0
    rng = random.Random(seed)
    hits = 0
    k = len(diffs)
    for _ in range(n):
        s = 0.0
        for d in diffs:
            s += d if rng.random() < 0.5 else -d
        if abs(s / k) >= obs:
            hits += 1
    return round((hits + 1) / (n + 1), 4)


def benjamini_hochberg(pvals, q=0.05):
    """Return (rejected, adjusted) with adjusted p-values (step-up)."""
    m = len(pvals)
    if m == 0:
        return [], []
    order = sorted(range(m), key=lambda i: pvals[i])
    adj = [0.0] * m
    prev = 1.0
    for rank in range(m, 0, -1):
        i = order[rank - 1]
        val = min(prev, pvals[i] * m / rank)
        adj[i] = prev = val
    rejected = [adj[i] <= q for i in range(m)]
    return rejected, [round(v, 4) for v in adj]
