#!/usr/bin/env python3
"""Per-run post-processing: window metrics from counters and probes, D1/D2
scores from the capture, then the pcap is dropped (plan 3.9: replay, extract,
delete; keep only the example runs).

    python3 analysis/post_run.py runs/2026-12-20T08-12_t2_login_bg40_s17 [--keep-pcap]

Writes run_metrics.json and scores.json into the run directory. The D1/D2
scores are raw: thresholds are fixed later on the benign calibration runs, so
this step never needs a calibration file.
"""

import argparse
import datetime
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

import scores  # noqa: E402

CAPACITY_BPS = 100e6


def parse_utc(s):
    return datetime.datetime.strptime(s.replace("Z", ""), "%Y-%m-%dT%H:%M:%S.%f").replace(
        tzinfo=datetime.timezone.utc).timestamp()


def first_packet_ts(pcap):
    with open(pcap, "rb") as f:
        gh = f.read(24)
        if len(gh) < 24:
            return None
        magic = struct.unpack("<I", gh[:4])[0]
        if magic in (0xA1B2C3D4, 0xA1B23C4D):
            endian, scale = "<", (1e9 if magic == 0xA1B23C4D else 1e6)
        else:
            endian = ">"
            m = struct.unpack(">I", gh[:4])[0]
            scale = 1e9 if m == 0xA1B23C4D else 1e6
        ph = f.read(16)
        if len(ph) < 16:
            return None
        sec, frac = struct.unpack(endian + "II", ph[:8])
        return sec + frac / scale


def load_counters(path):
    rows = []
    with open(path) as f:
        head = f.readline().strip().split(",")
        for line in f:
            parts = line.strip().split(",")
            if len(parts) != len(head):
                continue
            rows.append(dict(zip(head, parts)))
    return rows


def pct(xs, p):
    xs = sorted(x for x in xs if x is not None)
    if not xs:
        return None
    return round(xs[min(len(xs) - 1, int(p * len(xs)))], 2)


def probe_windows(probe_path, t_attack, t_end):
    """Success rate and latency per endpoint and window from the prober log."""
    out = {}
    if not os.path.exists(probe_path):
        return out
    recs = []
    with open(probe_path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if "ep" in r and r["ep"].startswith("probe_"):
                recs.append(r)
    windows = {"pre": (None, t_attack), "attack": (t_attack, t_end), "post": (t_end, None)}
    for wname, (a, b) in windows.items():
        sel = [r for r in recs if (a is None or r["t"] >= a) and (b is None or r["t"] < b)]
        eps = sorted({r["ep"] for r in sel})
        per = {}
        for ep in eps:
            rs = [r for r in sel if r["ep"] == ep]
            ok = [r for r in rs if r.get("code") == 200 and "ms" in r]
            per[ep] = {"n": len(rs), "ok": len(ok),
                       "success_rate": round(len(ok) / len(rs), 4) if rs else None,
                       "p50_ms": pct([r.get("ms") for r in ok], 0.50),
                       "p95_ms": pct([r.get("ms") for r in ok], 0.95),
                       "p99_ms": pct([r.get("ms") for r in ok], 0.99)}
        allok = [r for r in sel if r.get("code") == 200 and "ms" in r]
        out[wname] = {"n": len(sel), "ok": len(allok),
                      "success_rate": round(len(allok) / len(sel), 4) if sel else None,
                      "p95_ms": pct([r.get("ms") for r in allok], 0.95), "per_endpoint": per}
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("run_dir")
    ap.add_argument("--keep-pcap", action="store_true")
    ap.add_argument("--no-scores", action="store_true")
    args = ap.parse_args()
    rd = args.run_dir
    man = json.load(open(os.path.join(rd, "manifest.json")))
    scn = man["scenario"]
    pre = float(scn["capture"]["pre_s"])
    dur = float(scn["attack"]["duration_s"])
    t_start = parse_utc(man["started_utc"])
    t_attack = t_start + pre
    t_end = t_attack + dur

    metrics = {"run_id": os.path.basename(rd), "scenario": scn["name"], "seed": man["seed"],
               "mode": scn.get("control_mode"), "family": scn.get("family") or scn["attack"]["mode"],
               "background": "bg%02d" % round(100 * scn["background"]["target_utilization"])}

    # counters: tc bytes on the victim uplink, cumulative; deltas per window
    cpath = os.path.join(rd, "counters.csv")
    if os.path.exists(cpath):
        rows = load_counters(cpath)
        if len(rows) >= 2:
            def tc(i):
                return float(rows[i]["tc_victim_bytes"])
            def at(t):
                best = min(range(len(rows)), key=lambda i: abs(float(rows[i]["t"]) - t))
                return best
            i0 = 0
            ia = at(pre)
            ie = at(pre + dur)
            il = len(rows) - 1
            def util(a, b):
                dt = float(rows[b]["t"]) - float(rows[a]["t"])
                if dt <= 0:
                    return None
                return round((tc(b) - tc(a)) * 8.0 / (CAPACITY_BPS * dt), 4)
            metrics["uplink_utilization"] = {"pre": util(i0, ia), "attack": util(ia, ie), "post": util(ie, il)}
            metrics["victim_latency_p95_max"] = max((float(r["victim_p95"]) for r in rows if r["victim_p95"]), default=None)
            metrics["victim_errors_end"] = rows[-1]["victim_err"]
    # Achieved rates over the attack window: stats_start.json is taken just
    # before the attack is issued, stats_end.json at the end of the window.
    s0p, s1p = os.path.join(rd, "stats_start.json"), os.path.join(rd, "stats_end.json")
    if os.path.exists(s0p) and os.path.exists(s1p):
        try:
            s0, s1 = json.load(open(s0p)), json.load(open(s1p))
            delta = {"attacker_sent": 0, "attacker_completed": 0, "attacker_errors": 0,
                     "attacker_bytes_out": 0, "n_attackers": 0}
            for name, e in (s1.get("attackers") or {}).items():
                b = (s0.get("attackers") or {}).get(name)
                if not e or not b:
                    continue
                delta["n_attackers"] += 1
                for k in ("sent", "completed", "errors", "bytes_out"):
                    delta["attacker_" + k] += int(e.get(k, 0)) - int(b.get(k, 0))
            v0, v1 = s0.get("victim") or {}, s1.get("victim") or {}
            c0, c1 = v0.get("counts") or {}, v1.get("counts") or {}
            delta["victim_counts"] = {k: int(c1.get(k, 0)) - int(c0.get(k, 0)) for k in sorted(set(c0) | set(c1))}
            delta["victim_bytes_out"] = int(v1.get("bytes_out", 0)) - int(v0.get("bytes_out", 0))
            delta["victim_errors"] = int(v1.get("errors", 0)) - int(v0.get("errors", 0))
            delta["window_s"] = dur
            metrics["window_deltas"] = delta
        except (ValueError, OSError):
            pass
    metrics["probe"] = probe_windows(os.path.join(rd, "probe.jsonl"), t_attack, t_end)

    pcap = os.path.join(rd, "mirror.pcap")
    if os.path.exists(pcap) and not args.no_scores:
        # Capture integrity (plan 3.13): bytes written to the pcap against the
        # victim uplink tc counter for the same span. The pcap adds a 16-byte
        # record header per packet, so a clean single-count capture sits a
        # little above 1.0; a stray 2.0 means every packet was mirrored twice.
        pcap_bytes = os.path.getsize(pcap)
        integ = {"pcap_bytes": pcap_bytes}
        if os.path.exists(cpath):
            rows = load_counters(cpath)
            if len(rows) >= 2:
                tc_total = float(rows[-1]["tc_victim_bytes"]) - float(rows[0]["tc_victim_bytes"])
                integ["tc_bytes"] = int(tc_total)
                integ["ratio"] = round(pcap_bytes / tc_total, 4) if tc_total > 0 else None
        metrics["capture_integrity"] = integ
        t0 = first_packet_ts(pcap)
        times, s1 = scores.d1_series(pcap)
        w2 = scores.d2_series(pcap)
        with open(os.path.join(rd, "scores.json"), "w") as f:
            json.dump({"t0_epoch": t0, "attack_start_rel": round(t_attack - t0, 3),
                       "attack_end_rel": round(t_end - t0, 3),
                       "d1_times": times, "d1_scores": [round(s, 4) for s in s1],
                       "d2_windows": [[round(a, 3), round(b, 4), round(c, 4), d] for a, b, c, d in w2]}, f)
        metrics["d1_windows"] = len(times)
        metrics["d1_max"] = round(max(s1), 4) if s1 else None
        metrics["d2_windows"] = len(w2)

    with open(os.path.join(rd, "run_metrics.json"), "w") as f:
        json.dump(metrics, f, indent=1, sort_keys=True)

    keep = args.keep_pcap or bool((man.get("scenario") or {}).get("keep_pcap", False))
    if os.path.exists(pcap) and not keep:
        os.remove(pcap)
        metrics["pcap_deleted"] = True
    print(json.dumps({k: metrics.get(k) for k in ("run_id", "uplink_utilization", "d1_max")}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
