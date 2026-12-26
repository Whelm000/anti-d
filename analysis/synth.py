#!/usr/bin/env python3
"""Synthetic pcaps for validating the replay pipeline before real runs exist.

Three traces share one timeline: 60 s of benign traffic, 120 s of attack, 60 s
of benign tail. Benign is 20 clients at about 3 packets per second. The attack
is 320 aliases (10 attackers x 32) sending SYNs to /login at the same average
rate in both variants:

    pulse      every alias sends 2 packets/s throughout the attack window
    staggered  every alias concentrates its packets into a 6 s window per 20 s,
               at 1/duty the rate, with each attacker offset by 2 s

The average rate is therefore identical and only the rhythm changes — the same
knob the M6 mechanisms turn. These traces exist to exercise D1/D2 and the
statistics end to end; they are not evidence about real traffic.
"""

import argparse
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "detectors"))

from common.pcapio import ethernet_ipv4_tcp, write_pcap  # noqa: E402

T0 = 1700000000.0
VICTIM = "10.20.100.10"
BENIGN_SOURCES = ["10.20.200.%d" % (11 + i) for i in range(20)]
ATTACKERS = ["10.20.%d" % (20 + a) for a in range(10)]
ALIASES_PER_ATTACKER = 32
DUTY = 0.3
PERIOD = 20.0
PULSE_PPS = 2.0


def benign_frames(rng, seconds):
    frames = []
    for t in range(seconds):
        for i, src in enumerate(BENIGN_SOURCES):
            n = 2 + (1 if rng.random() < 0.6 else 0)
            for k in range(n):
                ts = T0 + t + rng.random()
                dport = 8080 if (t + i + k) % 3 else 8081
                frame = ethernet_ipv4_tcp(src, VICTIM, 40000 + i, dport,
                                          flags=0x18, payload=b"x" * 16)
                frames.append((ts, frame))
    return frames


def alias(src_a, k):
    return "%s.%d" % (src_a, k + 1)


def attack_frames(rng, kind, start, end, seconds):
    frames = []
    cycles = int((end - start) // PERIOD)
    per_cycle = int(PULSE_PPS * PERIOD)  # 40 packets per alias per cycle
    for a, net in enumerate(ATTACKERS):
        phase = (a * PERIOD / len(ATTACKERS)) % PERIOD
        for k in range(ALIASES_PER_ATTACKER):
            src = alias(net, k)
            sport = 1024 + (a * ALIASES_PER_ATTACKER + k) % 60000
            if kind == "pulse":
                n = int(PULSE_PPS * (end - start))
                for j in range(n):
                    ts = T0 + start + (j + 0.5) * (end - start) / n + rng.uniform(-0.2, 0.2)
                    frames.append((ts, ethernet_ipv4_tcp(src, VICTIM, sport, 8080, flags=0x02)))
            else:
                width = PERIOD * DUTY
                for c in range(cycles):
                    w0 = start + c * PERIOD + phase
                    for j in range(per_cycle):
                        ts = T0 + w0 + (j + 0.5) * width / per_cycle + rng.uniform(-0.05, 0.05)
                        if start <= ts - T0 < end:
                            frames.append((ts, ethernet_ipv4_tcp(src, VICTIM, sport, 8080,
                                                                 flags=0x02)))
    frames.sort(key=lambda f: f[0])
    return frames


def make_case(out_dir, name, kind, rng, start, end, seconds):
    frames = benign_frames(rng, seconds)
    if kind != "benign":
        frames += attack_frames(rng, kind, start, end, seconds)
        frames.sort(key=lambda f: f[0])
    pcap = os.path.join(out_dir, name + ".pcap")
    write_pcap(pcap, frames)
    truth = {"case": name, "kind": kind, "pcap": pcap,
             "attack_start": start, "attack_end": end,
             "seconds": seconds, "frames": len(frames)}
    with open(os.path.join(out_dir, name + ".json"), "w") as f:
        json.dump(truth, f, indent=1)
    return truth


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="runs/synth")
    ap.add_argument("--seconds", type=int, default=240)
    ap.add_argument("--attack-start", type=int, default=60)
    ap.add_argument("--attack-end", type=int, default=180)
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    cases = []
    for i, kind in enumerate(["benign", "pulse", "staggered"]):
        rng = random.Random(args.seed * 101 + i)
        name = kind if kind == "benign" else "%s_s%02d" % (kind, args.seed)
        cases.append(make_case(args.out, name, kind, rng, args.attack_start,
                               args.attack_end, args.seconds))
    print(json.dumps(cases, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
