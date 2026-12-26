#!/usr/bin/env python3
"""Background client for the anti-d testbed.

Two roles, one binary:

  session mode  mimic user sessions against the victim at a Poisson arrival
                rate; endpoint mix and think time come from environment
                variables, later from MAWI-derived distributions.
  probe mode    (PROBE_MODE=1) a synthetic prober that measures end-to-end
                latency on /health, /login, /asset and /stream and writes one
                JSONL line per probe. Its traffic is accounted separately.

Output: one JSON summary per SUMMARY_S seconds on stdout, and an optional
JSONL file when OUT_FILE is set.
"""

import http.client
import json
import os
import random
import socket
import time

VICTIM = os.environ.get("VICTIM_IP", "10.20.100.10")
PORT = int(os.environ.get("VICTIM_PORT", "8080"))
DURATION = float(os.environ.get("BG_DURATION_S", "600"))
RATE_PER_MIN = float(os.environ.get("BG_RATE_PER_MIN", "60"))
MIX = os.environ.get("BG_MIX", "login:0.55,health:0.35,asset:0.10")
OUT_FILE = os.environ.get("OUT_FILE", "")
SUMMARY_S = float(os.environ.get("SUMMARY_S", "10"))
SEED = int(os.environ.get("BG_SEED", "0"))
PROBE_MODE = os.environ.get("PROBE_MODE", "0") == "1"

HEALTH_S = float(os.environ.get("PROBE_HEALTH_S", "0.2"))
LOGIN_S = float(os.environ.get("PROBE_LOGIN_S", "1.0"))
ASSET_S = float(os.environ.get("PROBE_ASSET_S", "30"))
STREAM_S = float(os.environ.get("PROBE_STREAM_S", "5"))

stats = {"ok": 0, "err": 0, "bytes": 0, "lat": []}
# Line buffered: the host-side prober publisher tails this file every second.
# With the old 8 KB block buffer the records reached the tail in bursts about
# every 40 s, so the 30 s rolling P95 the commander reads was stale and often
# empty (plan.md P-22).
_fh = open(OUT_FILE, "a", buffering=1) if OUT_FILE else None


def emit(rec):
    if _fh:
        _fh.write(json.dumps(rec) + "\n")


def request(path, method="GET", body=None, timeout=10.0):
    t0 = time.perf_counter()
    conn = http.client.HTTPConnection(VICTIM, PORT, timeout=timeout)
    try:
        conn.request(method, path, body=body,
                     headers={"Content-Type": "application/x-www-form-urlencoded"} if body else {})
        resp = conn.getresponse()
        data = resp.read()
        return (time.perf_counter() - t0) * 1000.0, len(data), resp.status
    finally:
        conn.close()


def stream_once(hold_s=3.0, timeout=15.0):
    """Read a few chunks of /stream, then close: measures handshake plus first bytes."""
    t0 = time.perf_counter()
    s = socket.create_connection((VICTIM, PORT), timeout=timeout)
    try:
        s.sendall(b"GET /stream HTTP/1.1\r\nHost: x\r\n\r\n")
        got = 0
        deadline = time.time() + hold_s
        while time.time() < deadline and got < 3:
            chunk = s.recv(4096)
            if not chunk:
                break
            got += 1
        return (time.perf_counter() - t0) * 1000.0, got
    finally:
        s.close()


def parse_mix(spec):
    names, weights = [], []
    for part in spec.split(","):
        name, w = part.split(":")
        names.append(name)
        weights.append(float(w))
    return names, weights


def run_sessions(deadline):
    names, weights = parse_mix(MIX)
    rate = RATE_PER_MIN / 60.0
    next_t = time.monotonic()
    last_summary = time.monotonic()
    # Each container gets its own stream: the hostname mixes into the seed so
    # twenty clients with the same run seed do not fire in lockstep.
    rng = random.Random("%d:%s" % (SEED, os.environ.get("HOSTNAME", "")))
    while time.monotonic() < deadline:
        next_t += rng.expovariate(rate) if rate > 0 else 1.0
        now = time.monotonic()
        if next_t > now:
            time.sleep(next_t - now)
        name = rng.choices(names, weights=weights, k=1)[0]
        try:
            if name == "login":
                ms, n, code = request("/login", "POST", b"user=u&pass=p")
            elif name == "asset":
                ms, n, code = request("/asset/%d" % rng.randint(1, 999))
            else:
                ms, n, code = request("/health")
            stats["ok" if code == 200 else "err"] += 1
            stats["bytes"] += n
            stats["lat"].append(ms)
            emit({"t": round(time.time(), 3), "ep": name, "ms": round(ms, 3), "bytes": n, "code": code})
        except Exception as e:
            stats["err"] += 1
            emit({"t": round(time.time(), 3), "ep": name, "error": type(e).__name__})
        if time.monotonic() - last_summary >= SUMMARY_S:
            summary()
            last_summary = time.monotonic()


def run_probe(deadline):
    schedule = [("health", HEALTH_S), ("login", LOGIN_S), ("asset", ASSET_S), ("stream", STREAM_S)]
    next_t = {name: time.monotonic() for name, _ in schedule}
    last_summary = time.monotonic()
    while time.monotonic() < deadline:
        now = time.monotonic()
        due = [n for n, _ in schedule if next_t[n] <= now]
        for name in due:
            try:
                if name == "health":
                    ms, n, code = request("/health", timeout=5.0)
                elif name == "login":
                    ms, n, code = request("/login", "POST", b"user=u&pass=p", timeout=5.0)
                elif name == "asset":
                    ms, n, code = request("/asset/1", timeout=30.0)
                else:
                    ms, n = stream_once()
                    code = 200
                stats["ok"] += 1
                stats["bytes"] += n
                stats["lat"].append(ms)
                emit({"t": round(time.time(), 3), "ep": "probe_" + name, "ms": round(ms, 3), "bytes": n, "code": code})
            except Exception as e:
                stats["err"] += 1
                emit({"t": round(time.time(), 3), "ep": "probe_" + name, "error": type(e).__name__})
            step = dict(schedule)[name]
            next_t[name] = now + step
        if time.monotonic() - last_summary >= SUMMARY_S:
            summary()
            last_summary = time.monotonic()
        time.sleep(0.01)


def summary():
    lat = sorted(stats["lat"][-4096:])
    rec = {"ok": stats["ok"], "err": stats["err"], "bytes": stats["bytes"]}
    if lat:
        rec["p50"] = round(lat[int(0.5 * len(lat))], 1)
        rec["p95"] = round(lat[int(0.95 * len(lat))], 1)
    print(json.dumps(rec), flush=True)
    emit({"t": round(time.time(), 3), "summary": rec})


def main():
    deadline = time.monotonic() + DURATION
    if PROBE_MODE:
        run_probe(deadline)
    else:
        run_sessions(deadline)
    summary()


if __name__ == "__main__":
    main()
