#!/usr/bin/env python3
"""Docker-free smoke test: run the victim and the background client as local
processes and check the three resource endpoints behave as specified.

Covers M2 acceptance item 3 (one command reproduces a run) at the component
level, before the containers exist. The full acceptance (link utilization,
P95 stability, `make run`) needs the deployed testbed.
"""

import json
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PORT = 18080
ASSET_BYTES = 1 << 20
results = []


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print("%s %s%s" % ("PASS" if ok else "FAIL", name, (" — " + detail) if detail else ""))


def http(path, method="GET", body=None, timeout=10):
    req = urllib.request.Request("http://127.0.0.1:%d%s" % (PORT, path), method=method, data=body)
    t0 = time.perf_counter()
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read()
    return r.status, data, (time.perf_counter() - t0) * 1000.0


def wait_health(deadline_s=15):
    end = time.time() + deadline_s
    while time.time() < end:
        try:
            if http("/health", timeout=1)[0] == 200:
                return True
        except Exception:
            time.sleep(0.2)
    return False


def main():
    env = dict(os.environ, PORT=str(PORT), LOGIN_TARGET_MS="20", ASSET_BYTES=str(ASSET_BYTES),
               STREAM_HOLD_S="20")
    victim = subprocess.Popen([sys.executable, "-u", os.path.join(ROOT, "lab/images/victim/app.py")],
                              env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        if not wait_health():
            out = victim.stdout.read() if victim.poll() is not None else ""
            check("victim starts", False, out[:300])
            return finish()

        status, body, _ = http("/health")
        check("GET /health", status == 200 and b"ok" in body)

        status, body, ms = http("/login", "POST", b"user=u&pass=p")
        check("POST /login costs CPU", status == 200 and ms >= 15,
              "%.1f ms at LOGIN_TARGET_MS=20" % ms)

        status, body, ms = http("/asset/1", timeout=30)
        check("GET /asset returns the full body", status == 200 and len(body) == ASSET_BYTES,
              "%d bytes in %.1f ms" % (len(body), ms))

        s = socket.create_connection(("127.0.0.1", PORT), timeout=5)
        s.sendall(b"GET /stream HTTP/1.1\r\nHost: x\r\n\r\n")
        t0 = time.time()
        first = s.recv(4096)
        alive_at = time.time() + 1.5
        held = True
        while time.time() < alive_at:
            time.sleep(0.2)
        s.settimeout(0.1)
        try:
            more = s.recv(4096)
            held = more != b""
        except socket.timeout:
            held = True
        s.close()
        check("GET /stream holds the connection", b"200" in first and held,
              "first bytes after %.0f ms" % ((time.time() - t0) * 1000))

        status, body, _ = http("/metrics")
        check("/metrics exports text", status == 200 and b"victim_latency_ms" in body)

        bg = subprocess.run([sys.executable, os.path.join(ROOT, "lab/images/bgclient/bgclient.py")],
                            env=dict(os.environ, VICTIM_IP="127.0.0.1", VICTIM_PORT=str(PORT),
                                     BG_DURATION_S="3", BG_RATE_PER_MIN="1200", SUMMARY_S="1",
                                     BG_SEED="7"),
                            capture_output=True, text=True, timeout=30)
        last = [ln for ln in bg.stdout.splitlines() if ln.startswith("{")]
        summary = json.loads(last[-1]) if last else {}
        check("bgclient drives benign sessions", summary.get("ok", 0) > 10 and summary.get("err", 0) == 0,
              json.dumps(summary))
    finally:
        victim.send_signal(signal.SIGINT)
        try:
            victim.wait(timeout=5)
        except subprocess.TimeoutExpired:
            victim.kill()
    return finish()


def finish():
    failed = [n for n, ok, _ in results if not ok]
    print("\n%d checks, %d failed" % (len(results), len(failed)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
