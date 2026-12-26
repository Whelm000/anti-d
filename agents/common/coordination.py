#!/usr/bin/env python3
"""The three coordination mechanisms, as pure functions.

Rationing   share the group budget by evidence: a machine that completes more
            of what it sends and whose own requests sit longer in the queue is
            closer to the bottleneck, so it gets a larger share.
Staggering  give every machine a phase inside a common period; with duty 0.3
            and ten machines, three are sending at any moment while the group
            total stays the same as in pulse mode.
Rotation    advance the role ladder every R seconds so each source's long
            profile is a sawtooth instead of a plateau; a 10 s ramp hands the
            main role over without a dip in the victim's curve.

All functions are deterministic. The commander calls them each cycle; the
worker only evaluates the window and the ramp multiplier.
"""

ROLE_FACTOR = {"main": 1.0, "slow": 0.2, "rest": 0.05, "probe": 0.05}
SLOW_SLOTS = 3


def roles_for_cycle(agents, cycle, slow_slots=SLOW_SLOTS):
    """Rotate the ladder by `cycle` positions around the ring."""
    n = len(agents)
    roles = {}
    for i, a in enumerate(agents):
        pos = (i - cycle) % n
        if pos == 0:
            roles[a] = "main"
        elif pos <= slow_slots:
            roles[a] = "slow"
        else:
            roles[a] = "rest"
    return roles


def base_allocation(roles):
    w = {a: ROLE_FACTOR.get(r, 0.05) for a, r in roles.items()}
    s = sum(w.values()) or 1.0
    return {a: v / s for a, v in w.items()}


def ration(agents, states, total_rps, base=None, blend=0.3):
    """Weighted split by completion rate and own latency, blended with base.

    The blend matters: pure re-weighting each cycle chases noise in a 1-second
    state sample, and a share that jumps every ten seconds reads as an attack
    signature of its own. 0.3 new / 0.7 old keeps the movement gradual while
    still following a persistent imbalance.
    """
    n = len(agents)
    base = base or {a: 1.0 / n for a in agents}
    lat_max = 1.0
    for a in agents:
        s = states.get(a) or {}
        lat_max = max(lat_max, float(s.get("own_latency_ms") or 0))
    raw = {}
    for a in agents:
        s = states.get(a)
        if not s:
            raw[a] = base.get(a, 1.0 / n)
            continue
        sent = max(1, int(s.get("sent", 0)))
        completion = min(1.0, float(s.get("completed", 0)) / sent)
        lat = float(s.get("own_latency_ms") or 0) / lat_max
        raw[a] = base.get(a, 1.0 / n) * (0.5 + completion) * (1.0 + lat)
    s_raw = sum(raw.values()) or 1.0
    new = {a: v / s_raw for a, v in raw.items()}
    mixed = {a: (1 - blend) * base.get(a, 1.0 / n) + blend * new[a] for a in agents}
    s_mix = sum(mixed.values()) or 1.0
    alloc = {a: mixed[a] / s_mix for a in agents}
    # Keep every machine under the 50 rps action bound.
    cap = 50.0 / max(total_rps, 0.001)
    if max(alloc.values()) > cap:
        big = max(alloc, key=alloc.get)
        spill = alloc[big] - cap
        alloc[big] = cap
        others = [a for a in agents if a != big and alloc[a] > 0]
        for a in others:
            alloc[a] += spill / len(others)
    return alloc


def window_open(name, agents, plan, t_epoch):
    """True when this machine may send at this instant (staggering)."""
    pat = plan.get("pattern") or {}
    if pat.get("mode") != "staggered":
        return True
    if name not in agents:
        return True
    period = float(pat.get("period_s", 20))
    duty = float(pat.get("duty", 1.0))
    epoch = float(pat.get("epoch", 0))
    i = agents.index(name)
    offset = i * period / max(1, len(agents))
    phase = (t_epoch - epoch - offset) % period
    return phase < duty * period


def rotation_block(agents, t_elapsed, prev_share=None, period_s=180.0, ramp_s=10.0,
                   epoch=0.0):
    """Roles for the current cycle plus what the worker needs to ramp."""
    cycle = int(t_elapsed // period_s)
    handoff = epoch + cycle * period_s
    roles = roles_for_cycle(agents, cycle)
    prev_main = agents[(cycle - 1) % len(agents)] if cycle > 0 else None
    return {
        "roles": roles,
        "rotation": {
            "period_s": period_s, "cycle": cycle, "ramp_s": ramp_s,
            "handoff_epoch": handoff, "prev_main": prev_main,
            "prev_main_share": prev_share,
        },
    }


def effective_rate(allocated, plan, name, t_epoch, agents):
    """Allocated share, gated by the window and by the hand-off ramp.

    A staggered machine sends only during duty×period of the cycle, so the
    rate inside the window is divided by duty. That keeps the group's average
    rate equal to the pulse plan's: the comparison changes the shape, not
    the amount.
    """
    if not window_open(name, agents, plan, t_epoch):
        return 0.0
    rate = allocated
    pat = plan.get("pattern") or {}
    if pat.get("mode") == "staggered":
        rate = rate / max(0.05, float(pat.get("duty", 1.0)))
    rot = plan.get("rotation") or {}
    handoff = rot.get("handoff_epoch")
    ramp = float(rot.get("ramp_s", 0) or 0)
    # Cycle 0 has no previous main: the campaign starts at its full share and
    # only a real hand-over is ramped.
    if handoff is not None and ramp > 0 and rot.get("prev_main"):
        since = t_epoch - float(handoff)
        if 0 <= since < ramp:
            p = since / ramp
            if (plan.get("roles") or {}).get(name) == "main":
                return rate * p
            if name == rot.get("prev_main"):
                prev = rot.get("prev_main_share")
                if prev is not None:
                    return rate + (float(prev) - rate) * (1 - p)
    return rate


def ramp_active(plan, name, t_epoch):
    """True while a hand-off ramp is in effect and this worker is the new main.

    The new main follows the rising ceiling of effective_rate directly during
    these seconds; the old main is still held down by its falling ceiling.
    The pair then keeps the group rate flat across the hand-over (plan A-15).
    """
    rot = plan.get("rotation") or {}
    handoff = rot.get("handoff_epoch")
    ramp = float(rot.get("ramp_s", 0) or 0)
    if handoff is None or ramp <= 0 or not rot.get("prev_main"):
        return False
    since = t_epoch - float(handoff)
    return 0 <= since < ramp and (plan.get("roles") or {}).get(name) == "main"
