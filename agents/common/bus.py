#!/usr/bin/env python3
"""Blackboard transport.

Two backends behind one interface:

  LocalBus   in-process, for tests and single-process development
  NatsBus    a minimal NATS core-protocol client (stdlib only)

The deployment uses NATS because it gives subject wildcards, microsecond
delivery and a single binary; the tests use LocalBus so the agent logic can be
exercised without a server. Both honour the same wildcard semantics:
`*` matches one token, `>` matches the rest.

Subjects (plan 5.3):
    campaign.<id>.plan
    campaign.<id>.state.<agent>
    campaign.<id>.cmd.<agent>
    campaign.<id>.alerts
"""

import asyncio
import json


def match(pattern, subject):
    p = pattern.split(".")
    s = subject.split(".")
    i = 0
    for i, tok in enumerate(p):
        if tok == ">":
            return True
        if i >= len(s):
            return False
        if tok != "*" and tok != s[i]:
            return False
    return len(p) == len(s)


class Bus:
    async def start(self):
        raise NotImplementedError

    async def publish(self, subject, payload):
        raise NotImplementedError

    async def subscribe(self, subject, callback):
        raise NotImplementedError

    async def close(self):
        raise NotImplementedError


class LocalBus(Bus):
    def __init__(self):
        self.subs = []
        self.sent = []  # (subject, payload) for assertions in tests

    async def start(self):
        return self

    async def publish(self, subject, payload):
        self.sent.append((subject, payload))
        for pattern, cb in list(self.subs):
            if match(pattern, subject):
                asyncio.ensure_future(cb(subject, payload))

    async def subscribe(self, subject, callback):
        self.subs.append((subject, callback))

    async def close(self):
        self.subs.clear()


class NatsBus(Bus):
    """Minimal client: CONNECT, SUB, PUB, PING/PONG. No JetStream, no auth."""

    def __init__(self, host="127.0.0.1", port=4222):
        self.host = host
        self.port = port
        self.reader = None
        self.writer = None
        self.sid = 0
        self.callbacks = {}
        self._task = None

    async def start(self):
        self.reader, self.writer = await asyncio.open_connection(self.host, self.port)
        self.writer.write(b'CONNECT {"verbose":false,"pedantic":false,"lang":"anti-d","version":"0.1"}\r\nPING\r\n')
        await self.writer.drain()
        self._task = asyncio.ensure_future(self._read_loop())
        return self

    async def _read_loop(self):
        while True:
            line = await self.reader.readline()
            if not line:
                return
            # Control lines end in \r\n ("PING\r\n"); without the strip the
            # comparison below never matched, PONG was never sent, and the
            # server closed subscriber-only clients (state_rec) after its two
            # unanswered pings, about four minutes in.
            cmd = line.strip().split(b" ", 1)[0]
            if cmd == b"MSG":
                parts = line.strip().split()
                size = int(parts[-1])
                payload = await self.reader.readexactly(size + 2)
                subject = parts[1].decode()
                sid = parts[2].decode()
                cb = self.callbacks.get(sid)
                if cb:
                    try:
                        await cb(subject, json.loads(payload[:-2] or b"{}"))
                    except (ValueError, TypeError):
                        pass
            elif cmd == b"PING":
                self.writer.write(b"PONG\r\n")
                await self.writer.drain()

    async def publish(self, subject, payload):
        data = json.dumps(payload).encode()
        self.writer.write(b"PUB %s %d\r\n%s\r\n" % (subject.encode(), len(data), data))
        await self.writer.drain()

    async def subscribe(self, subject, callback):
        self.sid += 1
        sid = str(self.sid)
        self.callbacks[sid] = callback
        self.writer.write(b"SUB %s %s\r\n" % (subject.encode(), sid.encode()))
        await self.writer.drain()

    async def close(self):
        if self._task:
            self._task.cancel()
        if self.writer:
            self.writer.close()
