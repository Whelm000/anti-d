#!/usr/bin/env python3
"""Local integration test for txgen, no docker required.

Starts the victim and the generator on loopback, issues a 20 rps HTTP flood for
5 s, and checks three things:

  1. the whitelist refuses a target outside LAB_CIDR (403),
  2. the achieved send rate matches the requested rate within 10%,
  3. the generator's own stats and the victim's counters agree on volume.

Loopback is allowed through ANTI_D_ALLOW only for this test; the deployed
testbed leaves that empty.
"""

import json
import os
import signal
import subprocess
import sys
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
VPORT = 18082
CPORT = 19002
RATE = 20.0
DURATION = 5.0
results = []


def check(name, ok, detail=""):
    results.append((name, ok, detail))
    print("%s %s%s" % ("PASS" if ok else "FAIL", name, (" — " + detail) if detail else ""))


def post(path, obj, timeout=10):
    req = urllib.request.Request("http://127.0.0.1:%d%s" % (CPORT, path), method="POST",
                                 data=json.dumps(obj).encode(), headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def get(path, timeout=10):
    with urllib.request.urlopen("http://127.0.0.1:%d%s" % (CPORT, path), timeout=timeout) as r:
        return json.loads(r.read())


def wait(url, deadline_s=15):
    end = time.time() + deadline_s
    while time.time() < end:
        try:
            urllib.request.urlopen(url, timeout=1).read()
            return True
        except urllib.error.HTTPError:
            return True
        except Exception:
            time.sleep(0.2)
    return False


def main():
    venv_env = dict(os.environ, PORT=str(VPORT), LOGIN_TARGET_MS="10", ASSET_BYTES=str(1 << 18))
    tenv = dict(os.environ, CONTROL_PORT=str(CPORT), ANTI_D_ALLOW="127.0.0.1/32")
    victim = subprocess.Popen([sys.executable, "-u", os.path.join(ROOT, "lab/images/victim/app.py")],
                              env=venv_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    txgen = subprocess.Popen([sys.executable, "-u", os.path.join(ROOT, "lab/images/txgen/txgen.py")],
                             env=tenv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        ok = wait("http://127.0.0.1:%d/health" % VPORT) and wait("http://127.0.0.1:%d/v1/stats" % CPORT)
        if not ok:
            check("services start", False)
            return finish()

        status, body = post("/v1/issue", {"mode": "http-flood", "targets": ["8.8.8.8"], "port": VPORT,
                                          "rate": 1, "duration": 1})
        check("whitelist refuses out-of-lab target", status == 403, str(body))

        base = get("/v1/stats")
        t0 = time.time()
        status, body = post("/v1/issue", {
            "mode": "http-flood", "targets": ["127.0.0.1"], "port": VPORT,
            "rate": RATE, "duration": DURATION,
            "url_weights": {"/health": 0.5, "/login": 0.3, "/asset/1": 0.2},
            "concurrency": 32,
        })
        check("issue accepted", status == 200, str(body))
        while time.time() - t0 < DURATION + 2.0:
            time.sleep(0.5)
        s = get("/v1/stats")
        elapsed = time.time() - t0
        sent = s["sent"] - base["sent"]
        expected = RATE * DURATION
        check("send rate within 10%% of target", abs(sent - expected) <= 0.10 * expected,
              "sent %d, expected %.0f in %.1fs" % (sent, expected, elapsed))
        check("no send-side errors", s["errors"] == 0, "errors=%d" % s["errors"])
        check("requests completed", s["completed"] > 0.8 * sent,
              "completed %d of %d, in_flight %d" % (s["completed"], sent, s["in_flight"]))

        with urllib.request.urlopen("http://127.0.0.1:%d/stats" % VPORT, timeout=5) as r:
            v = json.loads(r.read())
        total = sum(v["counts"].values())
        check("victim saw the traffic", total > 0.5 * sent,
              "victim counted %d requests: %s" % (total, v["counts"]))
    finally:
        for p in (txgen, victim):
            p.send_signal(signal.SIGINT)
        for p in (txgen, victim):
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
    return finish()


def finish():
    failed = [n for n, ok, _ in results if not ok]
    print("\n%d checks, %d failed" % (len(results), len(failed)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
