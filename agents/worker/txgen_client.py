#!/usr/bin/env python3
"""Thin client for txgen's control plane (same machine, loopback).

txgen v0.1 has issue/stop/stats but no rate-update call, so changing the rate
is stop-then-issue. `/v1/issue` always ADDS a job: issuing a second rate
without stopping the first leaves both loops sending and the machine sends the
sum of every issue it ever made. (The third campaign did exactly that: after
the first rotation attacker-02 stacked a dozen jobs and reached about 330 rps.)
`set_rate` is the only call the worker should use to change rate; `stop` ends
everything. One agent owns one txgen process, so the stop is local to this
machine and costs at most the in-flight requests. When txgen grows a
`/v1/update`, only `set_rate` changes here.
"""

import json
import urllib.request


class TxgenClient:
    def __init__(self, host="127.0.0.1", port=9000, timeout=5.0):
        self.base = "http://%s:%d" % (host, port)
        self.timeout = timeout
        self.last = {"mode": "http-flood", "targets": [], "port": 8080,
                     "url_weights": {"/login": 1}}

    def _post(self, path, obj):
        req = urllib.request.Request(self.base + path, data=json.dumps(obj).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=self.timeout) as r:
            return json.loads(r.read() or b"{}")

    def _get(self, path):
        with urllib.request.urlopen(self.base + path, timeout=self.timeout) as r:
            return json.loads(r.read())

    def stats(self):
        return self._get("/v1/stats")

    def stop(self):
        return self._post("/v1/stop", {})

    def issue(self, rate, duration, mode=None, targets=None, port=None, url_weights=None):
        body = {"mode": mode or self.last["mode"],
                "targets": targets or self.last["targets"],
                "port": port or self.last["port"],
                "rate": rate,
                "duration": duration,
                "url_weights": url_weights or self.last["url_weights"]}
        self.last.update({"mode": body["mode"], "targets": body["targets"],
                          "port": body["port"], "url_weights": body["url_weights"]})
        return self._post("/v1/issue", body)

    def set_rate(self, rate, duration, targets=None, port=None, url_weights=None):
        """Replace the running rate: stop every job, then issue the new one."""
        self.stop()
        return self.issue(rate, duration, targets=targets, port=port, url_weights=url_weights)
