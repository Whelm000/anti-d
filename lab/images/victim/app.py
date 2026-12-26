#!/usr/bin/env python3
"""Victim service for the anti-d testbed.

Three endpoints push the attack effect onto three different resources:

    POST /login      CPU          key derivation, calibrated to LOGIN_TARGET_MS
    GET  /asset/<n>  bandwidth    ASSET_BYTES body (default 5 MB)
    GET  /stream     conn table   chunked, one 64 B chunk per second, 60 s hold

/health and /metrics serve the prober and the collector. /stats returns a
compact JSON snapshot.

Only the standard library is used, so the image is reproducible and the
service behaves the same on any Python >= 3.8.
"""

import asyncio
import hashlib
import json
import os
import socket
import time
from collections import deque

LOGIN_TARGET_MS = float(os.environ.get("LOGIN_TARGET_MS", "60"))
ASSET_BYTES = int(os.environ.get("ASSET_BYTES", str(5 * 1024 * 1024)))
STREAM_HOLD_S = float(os.environ.get("STREAM_HOLD_S", "60"))
PORT = int(os.environ.get("PORT", "8080"))
HISTORY = int(os.environ.get("LATENCY_HISTORY", "8192"))

_login_iterations = 100000
_base_salt = b"anti-d-victim"


def calibrate_login():
    """Pick a pbkdf2 iteration count that costs about LOGIN_TARGET_MS.

    LOGIN_ITERATIONS pins the count instead of measuring it. The startup
    measurement taken while eight lab copies start at once ranged from 297k
    to 330k iterations, which gave the login pools capacities of 63-74 rps
    and moved the saturation point between instances. A pinned count makes
    every instance do the same CPU work per login.
    """
    global _login_iterations
    fixed = os.environ.get("LOGIN_ITERATIONS")
    if fixed:
        _login_iterations = int(fixed)
        t0 = time.perf_counter()
        hashlib.pbkdf2_hmac("sha256", b"pw", _base_salt, _login_iterations)
        dt = (time.perf_counter() - t0) * 1000.0
        print("login calibration: fixed %d iterations, %.1f ms" % (_login_iterations, dt), flush=True)
        return
    lo, hi = 1000, 2000000
    while lo < hi:
        mid = (lo + hi) // 2
        t0 = time.perf_counter()
        hashlib.pbkdf2_hmac("sha256", b"pw", _base_salt, mid)
        dt = (time.perf_counter() - t0) * 1000.0
        if dt < LOGIN_TARGET_MS:
            lo = mid + 1
        else:
            hi = mid
    _login_iterations = lo
    t0 = time.perf_counter()
    hashlib.pbkdf2_hmac("sha256", b"pw", _base_salt, _login_iterations)
    dt = (time.perf_counter() - t0) * 1000.0
    print("login calibration: %d iterations, %.1f ms" % (_login_iterations, dt), flush=True)


ASSET_BODY = (b"0123456789abcdef" * 4096)  # 64 KiB tile, repeated to ASSET_BYTES
ASSET_CHUNKS = max(1, ASSET_BYTES // len(ASSET_BODY))


class Metrics:
    def __init__(self):
        self.counts = {}
        self.errors = 0
        self.bytes_out = 0
        self.latencies = deque(maxlen=HISTORY)
        self.active = 0
        self.peak_active = 0

    def hit(self, name):
        self.counts[name] = self.counts.get(name, 0) + 1

    def observe(self, ms):
        self.latencies.append(ms)

    def percentiles(self):
        if not self.latencies:
            return {"p50": None, "p95": None, "p99": None, "n": 0}
        xs = sorted(self.latencies)
        n = len(xs)

        def q(p):
            return xs[min(n - 1, int(p * n))]

        return {"p50": q(0.50), "p95": q(0.95), "p99": q(0.99), "n": n}

    def snapshot(self):
        pct = self.percentiles()
        return {
            "counts": dict(self.counts),
            "errors": self.errors,
            "bytes_out": self.bytes_out,
            "active": self.active,
            "peak_active": self.peak_active,
            "latency_ms": pct,
        }


METRICS = Metrics()
_pool = None


def _login_sync(body):
    hashlib.pbkdf2_hmac("sha256", body or b"pw", _base_salt, _login_iterations)


async def read_head(reader):
    """Read request head. An incomplete head holds the connection (slowloris)."""
    try:
        head = await reader.readuntil(b"\r\n\r\n")
    except asyncio.IncompleteReadError:
        return None
    except asyncio.LimitOverrunError:
        return None
    return head


def parse_head(head):
    lines = head.split(b"\r\n")
    method, path, _ = lines[0].decode("latin-1").split(" ", 2)
    headers = {}
    for line in lines[1:]:
        if b":" in line:
            k, v = line.split(b":", 1)
            headers[k.strip().lower().decode("latin-1")] = v.strip().decode("latin-1")
    return method, path, headers


def http_response(status, body, ctype="application/json", extra=""):
    reason = {200: "OK", 404: "Not Found", 413: "Payload Too Large", 405: "Method Not Allowed"}.get(status, "OK")
    head = "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %d\r\n%sConnection: keep-alive\r\n\r\n" % (
        status, reason, ctype, len(body), extra)
    return head.encode("latin-1") + body


async def handle(reader, writer):
    t0 = time.perf_counter()
    METRICS.active += 1
    METRICS.peak_active = max(METRICS.peak_active, METRICS.active)
    try:
        while True:
            head = await asyncio.wait_for(read_head(reader), timeout=STREAM_HOLD_S)
            if head is None:
                break
            method, path, headers = parse_head(head)
            if path == "/health":
                writer.write(http_response(200, b'{"ok":true}'))
                await writer.drain()
                METRICS.hit("health")
            elif path == "/stats":
                writer.write(http_response(200, json.dumps(METRICS.snapshot()).encode()))
                await writer.drain()
            elif path == "/metrics":
                writer.write(http_response(200, prometheus_text().encode(), "text/plain"))
                await writer.drain()
            elif path.startswith("/asset"):
                METRICS.hit("asset")
                writer.write(("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
                              "Content-Length: %d\r\nConnection: keep-alive\r\n\r\n"
                              % (ASSET_CHUNKS * len(ASSET_BODY))).encode("latin-1"))
                for _ in range(ASSET_CHUNKS):
                    writer.write(ASSET_BODY)
                    await writer.drain()
                    METRICS.bytes_out += len(ASSET_BODY)
            elif path.startswith("/stream"):
                METRICS.hit("stream")
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                             b"Transfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n")
                await writer.drain()
                deadline = time.monotonic() + STREAM_HOLD_S
                try:
                    while time.monotonic() < deadline:
                        writer.write(b"%x\r\n%s\r\n" % (64, b"x" * 64))
                        await writer.drain()
                        await asyncio.sleep(1.0)
                        METRICS.bytes_out += len(b"x" * 64)
                    writer.write(b"0\r\n\r\n")
                    await writer.drain()
                except (ConnectionResetError, BrokenPipeError):
                    pass
                break  # one stream per connection, as a long-poll would be
            elif path == "/login" and method == "POST":
                METRICS.hit("login")
                length = int(headers.get("content-length", "0"))
                if length > 1 << 20:
                    writer.write(http_response(413, b'{"error":"too large"}'))
                    await writer.drain()
                    break
                body = await reader.readexactly(length) if length else b""
                loop = asyncio.get_event_loop()
                await loop.run_in_executor(_pool, _login_sync, body)
                writer.write(http_response(200, b'{"ok":true,"token":"t"}'))
                await writer.drain()
            else:
                METRICS.hit("other")
                writer.write(http_response(404, b'{"error":"not found"}'))
                await writer.drain()
            METRICS.observe((time.perf_counter() - t0) * 1000.0)
    except (asyncio.TimeoutError, ConnectionResetError, BrokenPipeError, ValueError):
        METRICS.errors += 1
    finally:
        METRICS.active -= 1
        try:
            writer.close()
        except Exception:
            pass


def prometheus_text():
    s = METRICS.snapshot()
    out = []
    for k, v in s["counts"].items():
        out.append('victim_requests_total{endpoint="%s"} %d' % (k, v))
    out.append("victim_errors_total %d" % s["errors"])
    out.append("victim_active_connections %d" % s["active"])
    out.append("victim_bytes_out_total %d" % s["bytes_out"])
    for q in ("p50", "p95", "p99"):
        if s["latency_ms"][q] is not None:
            out.append('victim_latency_ms{quantile="%s"} %.3f' % (q, s["latency_ms"][q]))
    return "\n".join(out) + "\n"


async def main():
    global _pool
    calibrate_login()
    # bcrypt-class CPU cost runs off the loop; 4 workers leave the loop free to accept.
    _pool = __import__("concurrent.futures", fromlist=["ThreadPoolExecutor"]).ThreadPoolExecutor(max_workers=4)
    server = await asyncio.start_server(handle, "0.0.0.0", PORT, backlog=2048)
    print("victim listening on :%d asset=%d bytes stream_hold=%.0fs" % (PORT, ASSET_CHUNKS * len(ASSET_BODY), STREAM_HOLD_S), flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
