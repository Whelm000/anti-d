#!/usr/bin/env python3
"""One run of the testbed: background, clock check, capture, attack, teardown, index.

    python3 lab/scripts/run.py --scenario scenarios/t2_login_bg40.json [--seed 17] [--dry-run]

Timeline inside a run (seconds from start):

    0            capture starts, background clients start, prober starts
    60           attack issued to every attacker agent
    420          attack ends
    480          capture stops, counters collected, manifest written

The output directory runs/<utc>_<scenario>_s<seed>/ holds manifest.json,
counters.csv, attacker stats, victim metrics and (optionally) mirror.pcap.
Nothing here reaches outside 10.20.0.0/16: the scenario is validated against
the lab CIDR before any command is sent, and txgen checks again on issue.
"""

import argparse
import datetime
import ipaddress
import json
import os
import shlex
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.dirname(HERE)
ROOT = os.path.dirname(LAB)
PARAMS = json.load(open(os.path.join(LAB, "topology", "params.json")))
# LAB_NAME selects a parallel copy of the lab (instance k is lab anti-d-k<k>);
# the default is the original lab.
LAB_NAME = os.environ.get("LAB_NAME", "anti-d")
PREFIX = "clab-%s-" % LAB_NAME
LAB_NET = ipaddress.ip_network("10.20.0.0/16")


def sh(cmd, check=True, capture=True):
    r = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=capture, text=True)
    if check and r.returncode != 0:
        raise SystemExit("failed: %s\n%s" % (cmd, (r.stderr or "").strip()))
    return r.stdout.strip() if capture else ""


def validate(scn):
    if not LAB_NET.__contains__(ipaddress.ip_address(scn["victim"]["ip"])):
        raise SystemExit("victim outside the lab network")
    rate = scn["attack"]["total_rps"] / len(PARAMS["attackers"])
    if rate > 200:
        raise SystemExit("per-attacker rate %.0f rps exceeds what txgen was measured at" % rate)
    return rate


def alloc(scn):
    """Split the group budget; T2 will later refine this through the blackboard."""
    n = len(PARAMS["attackers"])
    per = scn["attack"]["total_rps"] / n
    return {a["name"]: round(per, 3) for a in PARAMS["attackers"]}


def run_dir(scn, seed):
    stamp = datetime.datetime.utcnow().strftime("%Y-%m-%dT%H-%M")
    suffix = "" if LAB_NAME == "anti-d" else "_" + LAB_NAME.replace("anti-d-", "")
    path = os.path.join(ROOT, "runs", "%s_%s_s%d%s" % (stamp, scn["name"], seed, suffix))
    os.makedirs(path, exist_ok=True)
    return path


ISSUE_PY = (
    "import sys,json,urllib.request;"
    "d=sys.argv[1].encode();"
    "r=urllib.request.Request('http://127.0.0.1:9000/v1/issue',data=d,headers={'Content-Type':'application/json'});"
    "print(urllib.request.urlopen(r,timeout=10).read().decode())"
)


def issue(name, body, dry=False):
    inner = "python3 -c %s %s" % (shlex.quote(ISSUE_PY), shlex.quote(json.dumps(body)))
    if dry:
        print("  [dry] %s: %s" % (name, inner))
        return
    out = sh("docker exec %s%s sh -c %s" % (PREFIX, name, json.dumps(inner)), check=False)
    print("  %s -> %s" % (name, out[:120]))


STATS_PY = (
    "import sys,json,urllib.request;"
    "u=sys.argv[1];"
    "print(urllib.request.urlopen(u,timeout=5).read().decode())"
)


def snapshot_stats(out, tag):
    """Victim /stats and every attacker's /v1/stats, for achieved-rate deltas."""
    snap = {"victim": None, "attackers": {}}
    try:
        o = sh("docker exec %svictim python3 -c %s http://127.0.0.1:8080/stats" % (
            PREFIX, shlex.quote(STATS_PY)), check=False)
        snap["victim"] = json.loads(o) if o else None
    except ValueError:
        pass
    for a in PARAMS["attackers"]:
        try:
            o = sh("docker exec %s%s python3 -c %s http://127.0.0.1:9000/v1/stats" % (
                PREFIX, a["name"], shlex.quote(STATS_PY)), check=False)
            snap["attackers"][a["name"]] = json.loads(o) if o else None
        except ValueError:
            pass
    with open(os.path.join(out, "stats_%s.json" % tag), "w") as f:
        json.dump(snap, f)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario", required=True)
    ap.add_argument("--seed", type=int)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    scn = json.load(open(args.scenario))
    seed = args.seed if args.seed is not None else scn.get("seed", 0)
    per = validate(scn)
    shares = alloc(scn)
    out = run_dir(scn, seed) if not args.dry_run else None

    pre = scn["capture"]["pre_s"]
    dur = scn["attack"]["duration_s"]
    post = scn["capture"]["post_s"]
    total = pre + dur + post
    print("run %s seed=%d per-attacker=%.2f rps total=%ds" % (scn["name"], seed, per, total))

    if args.dry_run:
        print("shares: %s" % json.dumps(shares))
        print("timeline: pre=%ds attack=%ds post=%ds" % (pre, dur, post))
        issue("attacker-01", {"mode": scn["attack"]["mode"],
                              "targets": [scn["victim"]["ip"]], "port": scn["victim"]["port"],
                              "rate": per, "duration": dur,
                              "url_weights": scn["attack"]["url_weights"]}, dry=True)
        return 0

    run_id = os.path.basename(out)
    started_utc = datetime.datetime.utcnow().isoformat() + "Z"
    sh("LAB_NAME=%s RUN=%s python3 %s capture start" % (LAB_NAME, run_id, os.path.join(HERE, "topology_ops.py")))
    # Counter sampling runs beside the capture for the whole run: one CSV row
    # per second with the victim's Prometheus numbers and the uplink tc counter.
    counters = subprocess.Popen(
        "LAB_NAME=%s RUN=%s SECONDS=%d python3 %s collect > %s 2>&1" % (
            LAB_NAME, run_id, total, os.path.join(HERE, "topology_ops.py"),
            os.path.join(out, "collect.log")), shell=True)

    # Background clients stop two seconds after the capture window closes, so a
    # run that follows back-to-back starts on a quiet instance (the old +20 s
    # tail overlapped the next run's pre window and inflated its utilisation).
    t0 = time.time()
    bg_dur = total + 2
    for i in range(PARAMS["bgclients"]["count"]):
        node = "%s-%02d" % (PARAMS["bgclients"]["prefix"], i + 1)
        bw = scn["background"]["rate_per_min"] / PARAMS["bgclients"]["count"]
        sh("docker exec -d %s%s env BG_DURATION_S=%d BG_RATE_PER_MIN=%.1f BG_MIX=%s BG_SEED=%d "
           "python3 -u /srv/bgclient.py" % (PREFIX, node, bg_dur, bw, scn["background"]["mix"], seed), check=False)
    sh("docker exec -d %sprober env PROBE_MODE=1 BG_DURATION_S=%d OUT_FILE=/runs/%s/probe.jsonl "
       "python3 -u /srv/bgclient.py" % (PREFIX, bg_dur, os.path.basename(out)), check=False)

    while time.time() - t0 < pre:
        time.sleep(1)
    snapshot_stats(out, "start")
    if scn["attack"]["total_rps"] > 0:
        for name, share in shares.items():
            issue(name, {"mode": scn["attack"]["mode"], "targets": [scn["victim"]["ip"]],
                         "port": scn["victim"]["port"], "rate": share, "duration": dur,
                         "url_weights": scn["attack"]["url_weights"],
                         "concurrency": scn["attack"]["concurrency"]})
    # total_rps 0 is a benign calibration run: background and prober only.
    while time.time() - t0 < pre + dur:
        time.sleep(1)
    snapshot_stats(out, "end")
    while time.time() - t0 < pre + dur + post:
        time.sleep(1)
    sh("LAB_NAME=%s RUN=%s python3 %s capture stop" % (LAB_NAME, run_id, os.path.join(HERE, "topology_ops.py")))
    counters.wait(timeout=60)

    manifest = {
        "scenario": scn, "seed": seed, "shares": shares,
        "started_utc": started_utc,
        "ended_utc": datetime.datetime.utcnow().isoformat() + "Z",
        "params_sha": sh("sha256sum %s" % os.path.join(LAB, "topology", "params.json")).split()[0],
        "host": os.uname().nodename,
        "lab": LAB_NAME,
    }
    with open(os.path.join(out, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=1, sort_keys=True)
    if not scn.get("keep_pcap", False):
        pcap = os.path.join(out, "mirror.pcap")
        if os.path.exists(pcap):
            print("pcap kept for detector replay; delete after replay per P-05")
    print("done -> %s" % out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
