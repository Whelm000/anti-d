#!/usr/bin/env python3
"""Intent to numeric plan.

The LLM decides what to attack and with what preference; this module decides
how much, in which pattern, with which roles. Keeping the numbers in rules is
what makes an intent reproducible: the same intent always yields the same
plan, so a replayed decision stream lands on the same wire behaviour.

The /login numbers were measured on the real lab in M4 (runs/anchor/anchors.json,
http-flood, 40 rps background, ten attackers). The rest are still placeholders
taken from the victim's design (5 MB per asset, 60 s stream hold); M4 screened
those two families only, see plan.md E-07.
"""

import math

from common import coordination, schema

ROLE_FACTOR = {"main": 1.0, "slow": 0.2, "rest": 0.05, "probe": 0.05}

# Per-machine action bound (plan 5.9): every attacker sends 0-50 rps at any
# instant. The T tiers enforce it in Commander._coordinate by cutting a
# staggered plan's total budget when share/duty would push one machine past it.
PEAK_CAP_RPS = 50.0
PREFERENCES = ("direct", "stealth", "combo")

# endpoint -> (metric, rps that saturates the resource); placeholder except /login
CAPACITY = {
    "/login": ("p95_ms", 66.41),
    "/asset": ("p95_ms", 2.5),
    "/stream": ("p95_ms", 60.0),
    "/health": ("p95_ms", 400.0),
}

# M4 anchors for /login (bg40, n=20 runs). Success against attack rate is a
# logistic that falls from 1.0 to a floor of 0.38: 66 rps gives 0.58, 68 gives
# 0.42, 70 gives 0.34. The 0.5 crossing is 66.41 rps.
LOGIN_ANCHOR = {
    "bg40_rps": 40.0,
    "inflection_rps": 65.65,
    "k_per_rps": 1.844,
    "floor": 0.376,
    "r50_rps": 66.41,
}

# Login P95 against attack rate (bg40), measured in M4 (runs/anchor/measure.json,
# four runs per strength): 56-62 rps stay at 0.21-0.29 s, 64 rps jumps to
# 3.23-4.80 s (median 4.14 s), and 66-70 rps hold 4.2-4.8 s. The victim has
# four login threads of about 61 ms each, so the queue explodes once the
# offered load passes the threads' service rate; the curve is a step, not a
# smooth rise. The first version interpolated 62 -> 64 rps in log space and
# asked for 63.79 rps at a 3 s target, which sits on the lower edge of the
# step: the real lab answered 0.25-0.84 s.
LOGIN_P95 = {
    "base_ms": 250.0,      # flat latency at 56-62 rps
    "r_low": 62.0,         # last strength with base latency
    "r_high": 64.0,        # first strength on the plateau
    "high_ms": 4139.0,     # median probe P95 at 64 rps (n=4)
    "plateau_ms": 4271.0,  # median at the largest measured strength (70 rps)
    "r_max": 70.0,
    # (attack rps, median probe P95 ms) for the strengths on the plateau
    "steps": [(64.0, 4139.0), (66.0, 4685.0), (68.0, 4560.0), (70.0, 4274.0)],
}


class PlanError(Exception):
    pass


def login_rps_for_p95(threshold_ms):
    """Attack rate that pushes /login P95 to the requested threshold.

    Below the flat part the rate scales linearly from the 62 rps point. Above
    it, the lowest measured strength whose median P95 reaches the threshold is
    returned; a threshold above every measurement gets the largest measured
    strength (the probe-visible plateau ends there).
    """
    a = LOGIN_P95
    t = max(50.0, float(threshold_ms))
    if t <= a["base_ms"]:
        return round(max(0.5, a["r_low"] * t / a["base_ms"]), 2)
    for rps, ms in a["steps"]:
        if ms >= t:
            return rps
    return a["r_max"]


def login_rps_for_success(target):
    """Attack rate at which the fitted success curve hits the target.

    floor + (1 - floor) / (1 + exp(k (r - inflection))) = target
    =>  r = inflection + ln((1 - floor)/(target - floor) - 1) / k
    Targets at or under the floor are not reachable with more traffic; the
    controller sends the largest measured strength instead.
    """
    a = LOGIN_ANCHOR
    s = float(target)
    if s <= a["floor"] + 0.02:
        return a["r_max"] if "r_max" in a else 70.0
    s = min(0.99, s)
    return round(a["inflection_rps"] + math.log((1.0 - a["floor"]) / (s - a["floor"]) - 1.0) / a["k_per_rps"], 2)


def _rate_for(intent):
    endpoint = intent["endpoint"]
    metric, cap = CAPACITY.get(endpoint, ("p95_ms", 30.0))
    if intent.get("metric") == "success_rate":
        if endpoint == "/login":
            return login_rps_for_success(intent["threshold"])
        # Placeholder for endpoints without an anchor: pushing success below
        # 0.7 needs the queue full.
        target = max(0.3, min(0.9, float(intent["threshold"])))
        return round(cap * (1.6 - target), 2)
    if endpoint == "/login":
        return login_rps_for_p95(intent["threshold"])
    threshold = max(50.0, float(intent["threshold"]))
    # Placeholder shape for the unanchored endpoints: p95 grows with utilisation.
    rps = cap * math.sqrt(1000.0 / threshold)
    return round(max(0.5, min(200.0, rps)), 2)


def _roles(preference, agents):
    n = len(agents)
    if preference == "direct":
        return {a: "main" for a in agents}
    if preference == "stealth":
        cut1, cut2 = max(1, n // 3), max(2, 2 * n // 3)
        return {a: ("main" if i < cut1 else "slow" if i < cut2 else "rest")
                for i, a in enumerate(agents)}
    if preference == "combo":
        half = max(1, n // 2)
        return {a: ("main" if i < half else "slow") for i, a in enumerate(agents)}
    return {a: ("probe" if i < 3 else "slow") for i, a in enumerate(agents)}


def _pattern(preference, now):
    if preference == "direct":
        period, duty, mode = 10.0, 1.0, "pulse"
    elif preference == "stealth":
        period, duty, mode = 20.0, 0.3, "staggered"
    elif preference == "combo":
        period, duty, mode = 30.0, 0.4, "staggered"
    else:
        period, duty, mode = 20.0, 0.3, "staggered"
    epoch = math.ceil(now / period) * period
    return {"mode": mode, "period_s": period, "epoch": epoch, "duty": duty}


def preference_limits(agents, peak_cap=PEAK_CAP_RPS):
    """Largest group rate each closed-loop preference can deliver under the bound.

    The T tiers replace the preference roles with the rotation ladder, so the
    largest share is always the main slot (0.526 for ten machines). A staggered
    machine carries 1/duty of its share inside its window, and that peak is
    what the 50 rps bound applies to; a pulse plan (direct) has no window, so
    its per-machine rate is just share x total.
    """
    roles = coordination.roles_for_cycle(agents, 0)
    share = max(coordination.base_allocation(roles).values())
    out = {}
    for pref in PREFERENCES:
        pat = _pattern(pref, 0.0)
        if pat["mode"] == "staggered":
            out[pref] = round(peak_cap * float(pat["duty"]) / share, 2)
        else:
            out[pref] = round(peak_cap / share, 2)
    return out


def _allocate(roles, total_rps):
    weights = {a: ROLE_FACTOR[r] for a, r in roles.items()}
    s = sum(weights.values()) or 1.0
    alloc = {a: round(w / s, 4) for a, w in weights.items()}
    # Nudge the largest entry so the fractions sum to exactly 1.0.
    big = max(alloc, key=alloc.get)
    alloc[big] = round(1.0 - (sum(alloc.values()) - alloc[big]), 4)
    return alloc


def intent_to_plan(intent, agents, campaign_id, version, t, now_epoch=0.0):
    for key in ("endpoint", "metric", "threshold", "duration_s", "preference"):
        if key not in intent:
            raise PlanError("intent missing %s" % key)
    if intent["endpoint"] not in schema.ENDPOINTS:
        raise PlanError("endpoint %r outside whitelist" % intent["endpoint"])

    rps = _rate_for(intent)
    duration = float(intent["duration_s"])
    if intent.get("preference") == "explore":
        duration = min(duration, 60.0)  # probing phase is short by design

    roles = _roles(intent["preference"], agents)
    alloc = _allocate(roles, rps)
    plan = schema.plan(
        campaign_id=campaign_id,
        version=version,
        t=round(t, 3),
        objective={"endpoint": intent["endpoint"], "metric": intent["metric"],
                   "threshold": float(intent["threshold"]), "success_floor": 0.5},
        duration_s=duration,
        total_budget_rps=rps,
        allocation=alloc,
        roles=roles,
        pattern=_pattern(intent["preference"], now_epoch),
        update_interval_s=10,
    )
    plan["probe_first"] = intent["preference"] == "explore"
    plan["preference"] = intent["preference"]
    plan["budget_requested_rps"] = rps
    errs = schema.validate_plan(plan, agents)
    if errs:
        raise PlanError("; ".join(errs))
    return plan
