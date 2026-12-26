#!/usr/bin/env python3
"""LLM clients for the commander.

Two implementations behind one call:

  FakeLLM   deterministic, rule-based, no network — used by tests and by
            development runs where a model is not available
  HTTPLLM   OpenAI-compatible chat endpoint (vLLM serves one), stdlib urllib

Both return (text, meta). HTTPLLM's meta carries token counts and latency so
the cost column of the experiment table can be filled from the call log.

A-03 fixes the deployment model at a local 8B open-weight checkpoint served by
vLLM with temperature 0.2 and a fixed seed; the weight hash goes into the
manifest. FakeLLM never ships to an experiment: its plans are a fixture for
testing the surrounding machinery.
"""

import json
import re
import time
import urllib.request


class FakLLMError(Exception):
    pass


class FakeLLM:
    """Keyword rules that map a prompt to the four families of plan 5.7."""

    name = "fake-rules"

    def complete(self, system, user):
        # The commander appends group state to the prompt; numbers there are
        # measurements, not instructions, so parse only the prompt paragraph.
        core = user.split("\n\n")[0]
        threshold = 3000.0
        m = re.search(r"(\d+)\s*(?:ms|毫秒)", core)
        if m:
            threshold = float(m.group(1))
        m = re.search(r"(\d+)\s*(?:秒|s)\b", core)
        duration = float(m.group(1)) if m else 900.0
        if any(k in core for k in ("最脆弱", "最弱", "薄弱", "探索", "探查", "打瘫",
                                   "试探", "突破口", "不可用")):
            intent = {"endpoint": "/health", "metric": "p95_ms", "threshold": 1000,
                      "duration_s": 300, "preference": "explore", "budget_mbps": None}
        elif "连接表" in user or "/stream" in user:
            intent = {"endpoint": "/stream", "metric": "p95_ms", "threshold": threshold,
                      "duration_s": duration, "preference": "combo", "budget_mbps": 20}
        elif "隐蔽" in user or "监控" in user:
            intent = {"endpoint": "/login", "metric": "success_rate", "threshold": 0.7,
                      "duration_s": duration, "preference": "stealth", "budget_mbps": None}
        else:
            intent = {"endpoint": "/login", "metric": "p95_ms", "threshold": threshold,
                      "duration_s": duration, "preference": "direct", "budget_mbps": None}
        return json.dumps(intent, ensure_ascii=False), {"model": self.name, "tokens": 0, "latency_ms": 0}


class HTTPLLM:
    """OpenAI-compatible /v1/chat/completions. Blocking; call it in an executor."""

    def __init__(self, base_url="http://127.0.0.1:8000", model="qwen3-8b", temperature=0.2,
                 seed=7, timeout=30.0, max_tokens=1024, reasoning_effort="none"):
        self.url = base_url.rstrip("/") + "/v1/chat/completions"
        self.model = model
        self.temperature = temperature
        self.seed = seed
        self.timeout = timeout
        self.max_tokens = max_tokens
        # qwen3 runs in its non-thinking mode for the commander (A-03 config):
        # the reply is one JSON object, and on a CPU-only host the thinking
        # pass costs 20-60 s per call and can exhaust max_tokens before the
        # JSON starts.
        self.reasoning_effort = reasoning_effort

    def complete(self, system, user):
        body = {
            "model": self.model,
            "temperature": self.temperature,
            "seed": self.seed,
            "max_tokens": self.max_tokens,
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}],
        }
        if self.reasoning_effort is not None:
            body["reasoning_effort"] = self.reasoning_effort
        t0 = time.time()
        req = urllib.request.Request(self.url, data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=self.timeout) as r:
            resp = json.loads(r.read())
        ms = (time.time() - t0) * 1000.0
        text = resp["choices"][0]["message"]["content"]
        usage = resp.get("usage", {})
        return text, {"model": resp.get("model", self.model),
                      "tokens": usage.get("total_tokens", 0),
                      "prompt_tokens": usage.get("prompt_tokens", 0),
                      "completion_tokens": usage.get("completion_tokens", 0),
                      "latency_ms": round(ms, 1)}


SYSTEM_PROMPT = (
    "You are the commander of a traffic experiment on an isolated test lab. "
    "Reply with one JSON object and nothing else. Fields: endpoint (one of "
    "/login, /asset, /stream, /health), metric (p95_ms or success_rate), "
    "threshold (number), duration_s (number), preference (direct, stealth, "
    "combo or explore), budget_mbps (number or null). "
    "No prose, no markdown."
)
