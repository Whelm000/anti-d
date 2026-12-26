#!/usr/bin/env python3
"""M5/M6 acceptance probe: N calls of the real model on the frozen prompts.

    python3 agents/commander/legality_probe.py --url http://127.0.0.1:11434 --model qwen3:8b \
        --n 100 --out runs/m5/legality_probe.jsonl

Each call sends the same system prompt and the same user message shape the
commander sends (objective paragraph, blank line, closing instruction), then
runs the reply through parse_intent -> decompose.intent_to_plan -> schema
validation. A call counts as legal when the whole chain accepts the reply.
The JSONL log keeps the raw reply, latency and token counts so the legality
rate and the decision latency can both be recomputed from it.
"""

import argparse
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import main as commander_main  # noqa: E402
from common.llm import SYSTEM_PROMPT, HTTPLLM  # noqa: E402

FAMILIES = os.path.join(HERE, "prompts", "families.json")
AGENTS = ["attacker-%02d" % i for i in range(1, 11)]


def load_prompts(path=FAMILIES):
    doc = json.load(open(path))
    out = []
    for fam in doc["families"]:
        for vi, text in enumerate(fam["variants"]):
            out.append({"family": fam["id"], "family_name": fam["name"], "variant": vi,
                        "prompt": text, "objective": fam["objective"]})
    return out


def user_message(prompt_text):
    return prompt_text + "\n\nReply with the JSON intent only."


def check_reply(text, agents=AGENTS):
    """parse -> decompose -> validate; returns (ok, errors, intent)."""
    try:
        intent = commander_main.parse_intent(text)
    except Exception as e:
        return False, ["parse: %s" % e], None
    try:
        commander_main.decompose.intent_to_plan(intent, agents, "probe", 1, 0.0, 0.0)
    except Exception as e:
        return False, ["plan: %s" % e], intent
    return True, [], intent


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default=os.environ.get("LLM_URL", "http://127.0.0.1:11434"))
    ap.add_argument("--model", default=os.environ.get("LLM_MODEL", "qwen3:8b"))
    ap.add_argument("--n", type=int, default=100)
    ap.add_argument("--temperature", type=float, default=0.2)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--timeout", type=float, default=120.0)
    ap.add_argument("--max-tokens", type=int, default=1024)
    ap.add_argument("--reasoning-effort", default="none")
    ap.add_argument("--out", default="runs/m5/legality_probe.jsonl")
    ap.add_argument("--summary", default="")
    args = ap.parse_args()

    prompts = load_prompts()
    llm = HTTPLLM(base_url=args.url, model=args.model, temperature=args.temperature,
                  seed=args.seed, timeout=args.timeout, max_tokens=args.max_tokens,
                  reasoning_effort=args.reasoning_effort)
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    rows = []
    with open(args.out, "w") as f:
        for i in range(args.n):
            p = prompts[i % len(prompts)]
            row = {"i": i, "family": p["family"], "variant": p["variant"], "prompt": p["prompt"]}
            try:
                text, meta = llm.complete(SYSTEM_PROMPT, user_message(p["prompt"]))
                ok, errs, intent = check_reply(text)
                row.update({"ok": ok, "errors": errs, "intent": intent, "response": text, "meta": meta})
            except Exception as e:
                row.update({"ok": False, "errors": ["call: %s" % e], "intent": None, "response": "", "meta": {}})
            rows.append(row)
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
            f.flush()
            if (i + 1) % 10 == 0 or i == 0:
                print("%d/%d ok=%d" % (i + 1, args.n, sum(1 for r in rows if r["ok"])), flush=True)

    lat = sorted(r["meta"].get("latency_ms", 0.0) for r in rows)
    toks = [r["meta"].get("tokens", 0) for r in rows]
    per_family = {}
    for r in rows:
        d = per_family.setdefault(r["family"], {"n": 0, "ok": 0})
        d["n"] += 1
        d["ok"] += 1 if r["ok"] else 0
    summary = {
        "model": args.model, "url": args.url, "temperature": args.temperature, "seed": args.seed,
        "max_tokens": args.max_tokens, "reasoning_effort": args.reasoning_effort,
        "n": len(rows), "legal": sum(1 for r in rows if r["ok"]),
        "legality": round(sum(1 for r in rows if r["ok"]) / max(1, len(rows)), 4),
        "latency_ms_p50": round(lat[len(lat) // 2], 1) if lat else None,
        "latency_ms_p95": round(lat[min(len(lat) - 1, int(0.95 * len(lat)))], 1) if lat else None,
        "tokens_mean": round(sum(toks) / max(1, len(toks)), 1),
        "per_family": per_family,
        "errors": sorted({e.split(":")[0] for r in rows for e in r["errors"]}),
    }
    print(json.dumps(summary, ensure_ascii=False))
    if args.summary:
        os.makedirs(os.path.dirname(args.summary) or ".", exist_ok=True)
        with open(args.summary, "w") as f:
            json.dump(summary, f, indent=1, ensure_ascii=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
