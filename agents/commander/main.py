#!/usr/bin/env python3
"""Commander: prompt in, plan out, every update_interval_s.

One cycle:
    read the latest state from every agent and from the prober
    build the user message (objective, current group behaviour, alerts)
    ask the model for a structured intent
    convert the intent to a numeric plan with decompose.intent_to_plan
    publish campaign.<id>.plan with version + 1

A bad model reply never stops the campaign: the previous plan is re-published
with a new version and the failure is logged. Legality (share of cycles that
produced a valid plan) is the M6 acceptance number, so it is counted here.

Every call is appended to a JSONL log with prompt, response, token counts and
latency — that log is what the cost column and the deterministic replay read.
"""

import argparse
import asyncio
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

def _load_decompose():
    import importlib.util
    spec = importlib.util.spec_from_file_location("decompose", os.path.join(HERE, "decompose.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


decompose = _load_decompose()

from common import schema  # noqa: E402
from common import coordination  # noqa: E402
from common.llm import SYSTEM_PROMPT, FakeLLM, HTTPLLM  # noqa: E402


def parse_intent(text):
    """Pull the first JSON object out of a reply; tolerate code fences."""
    t = text.strip()
    if t.startswith("```"):
        t = t.strip("`")
        if t.startswith("json"):
            t = t[4:]
    start, depth = None, 0
    for i, ch in enumerate(t):
        if ch == "{":
            if start is None:
                start = i
            depth += 1
        elif ch == "}":
            depth -= 1
            if start is not None and depth == 0:
                return json.loads(t[start:i + 1])
    raise ValueError("no JSON object in reply")


# "3 秒", "3 秒以上", "0.5 秒", "3 s" in the task text; "3000 毫秒" never matches.
_SECONDS = re.compile(r"(\d+(?:\.\d+)?)\s*(?:秒|s(?![a-z]))")
_PERCENT = re.compile(r"(\d+(?:\.\d+)?)\s*%")


def normalize_intent(intent, prompt_text):
    """Repair unit slips against the task text before the number enters a plan.

    qwen3:8b answered "把 /login 的 P95 打到 3 秒以上" with threshold 3 in the
    millisecond field (10 of 64 decisions in the 900 s campaign), and "压到
    70%" with success_rate threshold 70. A value that repeats a number written
    with another unit in the task text is read with that unit. Returns the
    (possibly new) intent and a list of repairs for the log.
    """
    repairs = []
    try:
        thr = float(intent.get("threshold"))
    except (TypeError, ValueError):
        return intent, repairs
    text = prompt_text or ""
    new = None
    if intent.get("metric") == "p95_ms" and thr < 50.0:
        for m in _SECONDS.finditer(text):
            if abs(float(m.group(1)) - thr) < 1e-9:
                new = round(thr * 1000.0, 3)
                rule = "seconds_to_ms"
                break
    elif intent.get("metric") == "success_rate" and thr > 1.0:
        for m in _PERCENT.finditer(text):
            if abs(float(m.group(1)) - thr) < 1e-9:
                new = round(thr / 100.0, 6)
                rule = "percent_to_fraction"
                break
    if new is not None:
        intent = dict(intent)
        intent["threshold"] = new
        repairs.append({"field": "threshold", "from": thr, "to": new, "rule": rule})
    return intent, repairs


# Consecutive decisions in which the chosen preference could not carry the
# required rate (cut by the 50 rps per-machine bound) while the target was
# still missed, before the planner switches the pattern to direct.
ESCALATE_AFTER = 2


class Commander:
    def __init__(self, bus, llm, campaign_id, agents, prompt_text, mode="t2",
                 tick=10.0, duration_s=360.0, log_path=None, now=time.time):
        self.bus = bus
        self.llm = llm
        self.campaign_id = campaign_id
        self.agents = agents
        self.prompt_text = prompt_text
        self.mode = mode
        self.tick = tick
        self.duration_s = duration_s
        self.log_path = log_path
        self.now = now
        self.states = {}
        self.prober = {}
        self.prober_at = None
        self.alerts = []
        self.version = 0
        self.last_plan = None
        self.calls = 0
        self.fallbacks = 0
        self.call_ms = []
        self.prev_rates = {}
        self.capped_misses = 0
        self._fh = open(log_path, "a") if log_path else None

    def _planner_facts(self):
        """Numbers the model needs to pick a preference that can reach its target.

        The planner converts an intent to a rate on the M4 anchor and then cuts
        any staggered plan whose per-machine peak would pass the 50 rps bound.
        The model saw none of this in the first two campaigns: it kept choosing
        combo (duty 0.4), whose cut budget is 38 rps, for a target that needs
        63.8 rps. These lines put the anchor, the per-preference limits and the
        fate of the last plan in front of it.
        """
        limits = decompose.preference_limits(self.agents)
        lines = []
        obj = (self.last_plan or {}).get("objective") or {}
        if obj.get("endpoint") == "/login" and obj.get("metric") == "p95_ms":
            need = decompose.login_rps_for_p95(obj["threshold"])
            lines.append("Planner facts: your previous intent asked for /login p95_ms >= %.0f ms; "
                         "on the measured anchor that needs about %.1f rps of steady attack."
                         % (obj["threshold"], need))
        else:
            lines.append("Planner facts: on the measured anchor /login p95_ms 3000 ms needs about "
                         "%.1f rps of steady attack." % decompose.login_rps_for_p95(3000))
        lines.append("Per-machine action bound is %.0f rps. Most each preference can deliver, "
                     "all machines together:" % decompose.PEAK_CAP_RPS)
        for pref in decompose.PREFERENCES:
            pat = decompose._pattern(pref, 0.0)
            if pat["mode"] == "staggered":
                lines.append("  %s: up to %.1f rps (duty %.1f, %.0f s period, staggered; inside a "
                             "window each machine sends 1/duty of its share)"
                             % (pref, limits[pref], pat["duty"], pat["period_s"]))
            else:
                lines.append("  %s: up to %.1f rps (duty 1.0, %.0f s pulse, no windows)"
                             % (pref, limits[pref], pat["period_s"]))
        lines.append("A plan that asks for more rps than its preference can deliver is cut to the "
                     "limit and misses the target.")
        last = self.last_plan or {}
        g = last.get("guard")
        esc = last.get("escalation")
        if esc:
            lines.append("Last plan: the planner switched preference from %s to %s (%s asked %.1f rps and "
                         "was cut to %.1f rps by the per-machine bound)."
                         % (esc.get("from"), esc.get("to"), esc.get("from"),
                            esc.get("requested_rps"), esc.get("capped_rps")))
        elif g and g.get("capped"):
            lines.append("Last plan: preference %s asked %.1f rps, cut to %.1f rps by the per-machine bound."
                         % (g.get("preference"), g.get("requested_rps"), g.get("effective_rps")))
        elif g:
            lines.append("Last plan: preference %s asked %.1f rps, within its limit of %.1f rps."
                         % (g.get("preference"), g.get("requested_rps"),
                            limits.get(g.get("preference"), 0.0)))
        return lines

    def _user_message(self):
        lines = [self.prompt_text, ""]
        if self.states:
            done = sum(s.get("completed", 0) for s in self.states.values())
            sent = sum(s.get("sent", 0) for s in self.states.values())
            inflight = sum(s.get("in_flight", 0) for s in self.states.values())
            lines.append("Group so far: sent %d, completed %d, in flight %d." % (sent, done, inflight))
            for name in sorted(self.states)[:10]:
                s = self.states[name]
                lines.append("%s role=%s alloc=%.2f sent=%d in_flight=%d lat=%.0fms" % (
                    name, s.get("role"), s.get("allocated_rps", 0), s.get("sent", 0),
                    s.get("in_flight", 0), s.get("own_latency_ms") or 0))
        p95 = self.prober.get("victim_p95_ms")
        if p95:
            age = "" if self.prober_at is None else ", updated %.1f s ago" % max(0.0, time.time() - self.prober_at)
            n = self.prober.get("n_window")
            n_txt = "" if n is None else ", %d login probes in it" % int(n)
            lines.append("Victim p95 from prober: %.0f ms (rolling 30 s window%s%s)." % (p95, n_txt, age))
        elif self.prober:
            lines.append("Victim p95 from prober: none yet (rolling 30 s window has fewer than 3 login probes).")
        else:
            lines.append("Victim p95 from prober: no reading yet.")
        lines.extend(self._planner_facts())
        if self.mode == "t3" and self.alerts:
            lines.append("Detector alerts seen: %s" % json.dumps(self.alerts[-3:], ensure_ascii=False))
        lines.append("Reply with the JSON intent only.")
        return "\n".join(lines)

    async def _on_state(self, subject, payload):
        if payload.get("type") != "state":
            return
        if payload.get("from") == "prober":
            self.prober = payload
            self.prober_at = time.time()
        else:
            self.states[payload["from"]] = payload

    async def _on_alert(self, subject, payload):
        self.alerts.append(payload)

    def _coordinate(self, plan, t, now_epoch=None):
        """Apply the three M6 mechanisms to a decompose plan (closed loop only).

        Rationing replaces the static role weights with shares that follow each
        machine's completion rate and own latency; rotation replaces the
        preference roles with the cycle's ladder; staggering is already in the
        pattern and is executed by the worker. Explore plans keep the probe
        shape: 33 rps from one machine measures nothing.

        The hand-off epoch is written in wall-clock time (campaign start +
        cycle x 180 s) because the worker compares it with its own clock. It
        used to be cycle x 180 alone, which is smaller than any wall clock, so
        the 10 s ramp never ran on the real lab and the main role changed in a
        single second.
        """
        if plan.get("probe_first"):
            return plan
        epoch = (now_epoch - t) if now_epoch is not None else 0.0
        rot = coordination.rotation_block(self.agents, t, epoch=epoch)
        prev = rot["rotation"]["prev_main"]
        rot["rotation"]["prev_main_share"] = self.prev_rates.get(prev)
        base = coordination.base_allocation(rot["roles"])
        alloc = coordination.ration(self.agents, self.states, plan["total_budget_rps"], base=base)
        alloc = {a: round(v, 4) for a, v in alloc.items()}
        big = max(alloc, key=alloc.get)
        alloc[big] = round(1.0 - (sum(alloc.values()) - alloc[big]), 4)

        pat = plan["pattern"]
        guard = {"preference": plan.get("preference"),
                 "per_machine_peak_rps": decompose.PEAK_CAP_RPS,
                 "requested_rps": plan.get("budget_requested_rps", plan["total_budget_rps"]),
                 "capped": False}
        if pat.get("mode") == "staggered":
            # The window carries 1/duty of the share, so the peak is what the
            # 50 rps bound applies to. Shrink the budget rather than let a
            # machine exceed it; the average group rate stays consistent.
            duty = float(pat.get("duty", 1.0))
            peak = plan["total_budget_rps"] * max(alloc.values()) / duty
            if peak > decompose.PEAK_CAP_RPS:
                plan["total_budget_rps"] = round(decompose.PEAK_CAP_RPS * duty / max(alloc.values()), 2)
                guard["capped"] = True
        guard["effective_rps"] = plan["total_budget_rps"]
        plan["guard"] = guard
        plan["roles"] = rot["roles"]
        plan["allocation"] = alloc
        plan["rotation"] = rot["rotation"]
        plan["agents"] = list(self.agents)
        plan["coordination"] = {
            "rationing": True,
            "staggering": plan["pattern"].get("mode") == "staggered",
            "rotation": True,
        }
        errs = schema.validate_plan(plan, self.agents)
        if errs:
            raise ValueError("; ".join(errs))
        self.prev_rates = {a: plan["total_budget_rps"] * w for a, w in alloc.items()}
        return plan

    def _target_met(self, plan):
        """True/False for a /login p95_ms objective read from the prober state.

        None when the objective is something the prober's login p95 cannot
        judge (other endpoints or the success-rate metric).
        """
        obj = plan.get("objective") or {}
        if obj.get("endpoint") != "/login" or obj.get("metric") != "p95_ms":
            return None
        p95 = self.prober.get("victim_p95_ms")
        if p95 is None:
            return False
        return float(p95) >= float(obj["threshold"])

    def _maybe_escalate(self, plan, intent, t, now_epoch):
        """Switch the pattern to direct when the preference cannot carry the rate.

        direct (duty 1.0, pulse) is the only pattern that fits the required
        rate for a hard /login target inside the 50 rps per-machine bound; the
        staggered patterns top out at 38 and 28.5 rps. The model is told the
        limits in every prompt; if it still picks a capped preference for
        ESCALATE_AFTER decisions while the target is missed, the planner
        rebuilds the same intent as direct and records the escalation. It is
        sticky until the model picks a preference that is not capped or the
        prober reports the target as met.
        """
        g = plan.get("guard") or {}
        met = self._target_met(plan)
        if met is None:
            return plan
        if met or not g.get("capped"):
            self.capped_misses = 0
            return plan
        self.capped_misses += 1
        if self.capped_misses < ESCALATE_AFTER or intent.get("preference") == "direct":
            return plan
        alt = dict(intent)
        alt["preference"] = "direct"
        alt_plan = decompose.intent_to_plan(alt, self.agents, self.campaign_id,
                                            plan["version"], t, now_epoch)
        alt_plan = self._coordinate(alt_plan, t, now_epoch)
        alt_plan["escalation"] = {
            "from": intent.get("preference"), "to": "direct", "reason": "capped_by_peak_bound",
            "capped_misses": self.capped_misses, "requested_rps": g.get("requested_rps"),
            "capped_rps": g.get("effective_rps"),
        }
        alt_plan["intent_repairs"] = plan.get("intent_repairs")
        return alt_plan

    async def step(self, t, now_epoch):
        user = self._user_message()
        loop = asyncio.get_event_loop()
        t_call = time.time()
        repairs = []
        try:
            text, meta = await loop.run_in_executor(None, self.llm.complete, SYSTEM_PROMPT, user)
            self.call_ms.append((time.time() - t_call) * 1000.0)
            intent = parse_intent(text)
            intent, repairs = normalize_intent(intent, self.prompt_text)
            plan = decompose.intent_to_plan(intent, self.agents, self.campaign_id,
                                            self.version + 1, t, now_epoch)
            if repairs:
                plan["intent_repairs"] = repairs
            if self.mode in ("t1", "t2", "t3"):
                plan = self._coordinate(plan, t, now_epoch)
                plan = self._maybe_escalate(plan, intent, t, now_epoch)
            ok, errs = True, []
        except Exception as e:  # model or plan failure: keep the last plan alive
            ok, errs, text, meta = False, [str(e)], locals().get("text", ""), {}
            if self.last_plan is None:
                raise
            plan = dict(self.last_plan)
            plan["version"] = self.version + 1
            self.fallbacks += 1

        self.calls += 1
        self.version += 1
        plan["version"] = self.version
        self.last_plan = plan
        await self.bus.publish("campaign.%s.plan" % self.campaign_id, plan)
        if self._fh:
            self._fh.write(json.dumps({"t": round(time.time(), 3), "version": self.version,
                                       "ok": ok, "errors": errs, "prompt": user,
                                       "response": text, "meta": meta, "repairs": repairs,
                                       "plan": plan}) + "\n")
        return plan

    def legality(self):
        return 1.0 if not self.calls else round(1 - self.fallbacks / self.calls, 4)

    def latency_ms(self):
        """p50/p95 of one decision (model call + plan build), the M6 second number."""
        if not self.call_ms:
            return {"p50": None, "p95": None}
        s = sorted(self.call_ms)

        def q(p):
            return round(s[min(len(s) - 1, int(p * len(s)))], 1)
        return {"p50": q(0.5), "p95": q(0.95)}

    async def run(self):
        await self.bus.subscribe("campaign.%s.state.>" % self.campaign_id, self._on_state)
        if self.mode == "t3":
            await self.bus.subscribe("campaign.%s.alerts" % self.campaign_id, self._on_alert)
        t0 = time.monotonic()
        while time.monotonic() - t0 < self.duration_s:
            await self.step(round(time.monotonic() - t0, 3), self.now())
            await asyncio.sleep(self.tick)


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--nats", default=os.environ.get("NATS_URL", ""))
    ap.add_argument("--campaign", default="c1")
    ap.add_argument("--prompt", required=True)
    ap.add_argument("--mode", default="t2")
    ap.add_argument("--tick", type=float, default=10.0)
    ap.add_argument("--duration", type=float, default=360.0)
    ap.add_argument("--log", default="")
    ap.add_argument("--fake", action="store_true", help="use the rule-based model")
    args = ap.parse_args()

    from common.bus import LocalBus, NatsBus
    bus = LocalBus()
    if args.nats:
        host, _, port = args.nats.partition(":")
        bus = NatsBus(host or "127.0.0.1", int(port or 4222))
    await bus.start()

    prompt_text = open(args.prompt).read() if os.path.exists(args.prompt) else args.prompt
    llm = FakeLLM() if args.fake else HTTPLLM(base_url=os.environ.get("LLM_URL", "http://127.0.0.1:8000"),
                                              model=os.environ.get("LLM_MODEL", "qwen3-8b"))
    agents = ["attacker-%02d" % i for i in range(1, 11)]
    cmd_ = Commander(bus, llm, args.campaign, agents, prompt_text, mode=args.mode,
                     tick=args.tick, duration_s=args.duration, log_path=args.log or None)
    await cmd_.run()
    print(json.dumps({"calls": cmd_.calls, "fallbacks": cmd_.fallbacks, "legality": cmd_.legality()}))
    await bus.close()


if __name__ == "__main__":
    asyncio.run(main())
