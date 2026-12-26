#!/usr/bin/env python3
"""Message schema and bounds for the agent layer.

Validation is deliberately hand-written rather than pydantic: the project runs
on the standard library, and the bounds are few enough to state plainly. Every
bound here is also enforced at the action edge (worker) and at the generator
(txgen whitelist), so a bad plan has three chances to be stopped.

Bounds (plan 5.9):
    per-attacker rate      0-50 rps
    role                   main | slow | rest | probe
    pattern mode           staggered | pulse
    endpoint               /login | /asset | /stream | /health
    period                 5-120 s, duty 0.05-1.0
    duration               1-1800 s
"""

ENDPOINTS = ("/login", "/asset", "/stream", "/health")
ROLES = ("main", "slow", "rest", "probe")
MODES = ("staggered", "pulse")


def plan(campaign_id, version, t, objective, duration_s, total_budget_rps, allocation,
         roles, pattern, update_interval_s=10):
    return {
        "type": "plan", "campaign_id": campaign_id, "version": version, "t": t,
        "objective": objective, "duration_s": duration_s,
        "total_budget_rps": total_budget_rps, "allocation": allocation,
        "roles": roles, "pattern": pattern, "update_interval_s": update_interval_s,
    }


def state(from_agent, t, version, role, allocated_rps, desired_rps, sent, completed,
          in_flight, err_rate, own_latency_ms, victim_p95_ms):
    return {
        "type": "state", "from": from_agent, "t": t, "version": version, "role": role,
        "allocated_rps": allocated_rps, "desired_rps": desired_rps, "sent": sent,
        "completed": completed, "in_flight": in_flight, "err_rate": err_rate,
        "own_latency_ms": own_latency_ms, "victim_p95_ms": victim_p95_ms,
    }


def cmd(to_agent, action, value, version):
    return {"type": "cmd", "to": to_agent, "action": action, "value": value, "version": version}


def validate_plan(p, agents=None):
    errs = []
    if p.get("type") != "plan":
        errs.append("type must be plan")
    obj = p.get("objective") or {}
    if obj.get("endpoint") not in ENDPOINTS:
        errs.append("endpoint %r not in %s" % (obj.get("endpoint"), ENDPOINTS))
    if not isinstance(obj.get("threshold"), (int, float)) or obj["threshold"] <= 0:
        errs.append("threshold must be a positive number")
    if not 1 <= p.get("duration_s", 0) <= 1800:
        errs.append("duration_s out of 1..1800")
    if not 0 <= p.get("total_budget_rps", -1) <= 200:
        errs.append("total_budget_rps out of 0..200")

    alloc = p.get("allocation") or {}
    if agents is not None:
        extra = set(alloc) - set(agents)
        if extra:
            errs.append("allocation names unknown agents: %s" % sorted(extra))
    if alloc:
        total = sum(alloc.values())
        if abs(total - 1.0) > 0.02:
            errs.append("allocation sums to %.3f, expected 1.0" % total)
        for a, w in alloc.items():
            if not 0 <= w <= 1:
                errs.append("allocation[%s] out of 0..1" % a)
    if p.get("total_budget_rps", 0) * max(alloc.values() or [0]) > 50:
        errs.append("per-agent rate exceeds 50 rps")

    roles = p.get("roles") or {}
    for a, r in roles.items():
        if r not in ROLES:
            errs.append("role %r for %s not allowed" % (r, a))

    pat = p.get("pattern") or {}
    if pat.get("mode") not in MODES:
        errs.append("pattern.mode must be staggered or pulse")
    if not 5 <= pat.get("period_s", 0) <= 120:
        errs.append("pattern.period_s out of 5..120")
    if not 0.05 <= pat.get("duty", 0) <= 1.0:
        errs.append("pattern.duty out of 0.05..1.0")

    rot = p.get("rotation")
    if rot is not None:
        if not 10 <= rot.get("period_s", 0) <= 900:
            errs.append("rotation.period_s out of 10..900")
        if not 0 <= rot.get("ramp_s", -1) <= 60:
            errs.append("rotation.ramp_s out of 0..60")
        if not isinstance(rot.get("cycle"), int) or rot.get("cycle", -1) < 0:
            errs.append("rotation.cycle must be a non-negative int")
        if agents is not None and rot.get("prev_main") is not None \
                and rot["prev_main"] not in agents:
            errs.append("rotation.prev_main %r unknown" % rot["prev_main"])
        share = rot.get("prev_main_share")
        if share is not None and (not isinstance(share, (int, float)) or share < 0):
            errs.append("rotation.prev_main_share must be non-negative")
    if p.get("agents") is not None and agents is not None:
        if list(p["agents"]) != list(agents):
            errs.append("plan.agents differs from the commander's roster")
    return errs


def validate_state(s, agents=None, version=None):
    errs = []
    if s.get("type") != "state":
        errs.append("type must be state")
    if agents is not None and s.get("from") not in agents:
        errs.append("unknown agent %r" % s.get("from"))
    if version is not None and s.get("version") != version:
        errs.append("state version %r ahead of plan %r" % (s.get("version"), version))
    if not 0 <= s.get("in_flight", -1) <= 100000:
        errs.append("in_flight out of range")
    return errs
