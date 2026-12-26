#!/usr/bin/env python3
"""One closed-loop campaign on the real lab: same timeline as run.py, but the
attack is driven by the real agent code instead of a fixed issue().

    python3 lab/scripts/run_campaign.py --config scenarios/campaign/t2_p1_bg40.json [--seed 0] [--dry-run]

What runs where (all on the host, which reaches the lab's management network):

    prober_pub.py      tails probe.jsonl, publishes state.prober on NATS
    state_rec.py       records every campaign.<id>.state.> message to states.jsonl
    commander/main.py  LLM decision every tick, publishes campaign.<id>.plan
    worker/agent.py    one per attacker, reads its txgen over the mgmt network
                       and sets the rate every second through /v1/stop+/v1/issue

The background clients, prober, capture and counter sampling are the same
commands run.py sends to the lab containers, so the manifest and the
post-run metrics have the same shape for both kinds of run.

A campaign config is a scenario-shaped JSON with a "campaign" block:

    {"name": "t2_p1_bg40", "family": "http-flood", "control_mode": "t2",
     "campaign": {"mode": "t2", "prompt": "把 /login 的 P95 打到 3 秒以上，持续 15 分钟。",
                  "llm": "http", "model": "qwen3:8b", "llm_url": "http://127.0.0.1:11434",
                  "tick_s": 10, "nats": "127.0.0.1:4222", "target_rps": 0},
     "background": {...}, "capture": {"pre_s": 60, "post_s": 60},
     "attack": {"duration_s": 360}}
"""

import argparse
import datetime
import json
import os
import socket
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.dirname(HERE)
ROOT = os.path.dirname(LAB)
sys.path.insert(0, HERE)
import run as labrun  # noqa: E402

PREFIX = labrun.PREFIX
PARAMS = labrun.PARAMS


def mgmt_ip(container):
    out = labrun.sh("docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' %s"
                    % container, check=False)
    return out.split()[0] if out.split() else None


def port_open(host, port):
    try:
        s = socket.create_connection((host, port), timeout=2.0)
        s.close()
        return True
    except OSError:
        return False


def stop_attacker(ip):
    try:
        req = urllib.request.Request("http://%s:9000/v1/stop" % ip, data=b"{}",
                                     headers={"Content-Type": "application/json"}, method="POST")
        urllib.request.urlopen(req, timeout=3).read()
    except Exception:
        pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    cfg = json.load(open(args.config))
    camp = cfg["campaign"]
    mode = camp.get("mode", cfg.get("control_mode", "t2"))
    pre = float(cfg["capture"]["pre_s"])
    dur = float(cfg["attack"]["duration_s"])
    post = float(cfg["capture"]["post_s"])
    total = pre + dur + post
    seed = args.seed
    cid = "%s_s%d" % (cfg["name"], seed)
    agents = ["attacker-%02d" % (i + 1) for i in range(len(PARAMS["attackers"]))]
    ips = {}
    for a in agents:
        ip = mgmt_ip(PREFIX + a)
        if not ip:
            raise SystemExit("cannot find management address of %s%s" % (PREFIX, a))
        ips[a] = ip
    nats_host, _, nats_port = camp.get("nats", "127.0.0.1:4222").partition(":")
    if not port_open(nats_host or "127.0.0.1", int(nats_port or 4222)):
        raise SystemExit("NATS server not reachable at %s" % camp.get("nats"))
    if args.dry_run:
        print(json.dumps({"campaign": cid, "mode": mode, "agents": ips, "timeline": [pre, dur, post]}, indent=1))
        return 0

    scn = {
        "name": cfg["name"], "seed": seed, "control_mode": cfg.get("control_mode", mode),
        "family": cfg.get("family", "http-flood"), "campaign": camp,
        "victim": {"ip": PARAMS["victim"]["ip"], "port": PARAMS["victim"]["port"]},
        "background": cfg["background"], "capture": {"pre_s": pre, "post_s": post},
        "attack": {"mode": "campaign-%s" % camp.get("attack_mode", "http-flood"), "total_rps": float(camp.get("target_rps", 0)),
                   "duration_s": dur, "url_weights": camp.get("url_weights", {"/login": 1.0}),
                   "concurrency": 64, "sources_per_attacker": 32},
        "keep_pcap": bool(cfg.get("keep_pcap", False)),
    }
    out = labrun.run_dir(scn, seed)
    run_id = os.path.basename(out)
    started_utc = datetime.datetime.utcnow().isoformat() + "Z"
    print("campaign %s mode=%s lab=%s total=%ds" % (cid, mode, labrun.LAB_NAME, total))

    labrun.sh("LAB_NAME=%s RUN=%s python3 %s capture start" % (labrun.LAB_NAME, run_id, os.path.join(HERE, "topology_ops.py")))
    counters = subprocess.Popen(
        "LAB_NAME=%s RUN=%s SECONDS=%d python3 %s collect > %s 2>&1" % (
            labrun.LAB_NAME, run_id, total, os.path.join(HERE, "topology_ops.py"),
            os.path.join(out, "collect.log")), shell=True)
    t0 = time.time()
    bg_dur = total + 2
    for i in range(PARAMS["bgclients"]["count"]):
        node = "%s-%02d" % (PARAMS["bgclients"]["prefix"], i + 1)
        bw = cfg["background"]["rate_per_min"] / PARAMS["bgclients"]["count"]
        labrun.sh("docker exec -d %s%s env BG_DURATION_S=%d BG_RATE_PER_MIN=%.1f BG_MIX=%s BG_SEED=%d "
                  "python3 -u /srv/bgclient.py" % (PREFIX, node, bg_dur, bw, cfg["background"]["mix"], seed), check=False)
    labrun.sh("docker exec -d %sprober env PROBE_MODE=1 BG_DURATION_S=%d OUT_FILE=/runs/%s/probe.jsonl "
              "python3 -u /srv/bgclient.py" % (PREFIX, bg_dur, run_id), check=False)

    procs = {}
    while time.time() - t0 < pre:
        time.sleep(1)

    env = dict(os.environ)
    env["LLM_URL"] = camp.get("llm_url", "http://127.0.0.1:11434")
    env["LLM_MODEL"] = camp.get("model", "qwen3-8b")

    def spawn(name, cmd):
        lf = open(os.path.join(out, name + ".log"), "w")
        procs[name] = (subprocess.Popen(cmd, cwd=ROOT, stdout=lf, stderr=subprocess.STDOUT, env=env), lf)

    spawn("prober_pub", [sys.executable, os.path.join(ROOT, "agents", "worker", "probe_pub.py"),
                         "--probe", os.path.join(out, "probe.jsonl"), "--nats", camp.get("nats", "127.0.0.1:4222"),
                         "--campaign", cid, "--duration", str(int(dur)), "--log", os.path.join(out, "prober_state.jsonl")])
    spawn("state_rec", [sys.executable, os.path.join(ROOT, "agents", "worker", "state_rec.py"),
                        "--nats", camp.get("nats", "127.0.0.1:4222"), "--campaign", cid,
                        "--duration", str(int(dur) + 15), "--out", os.path.join(out, "states.jsonl")])
    for a in agents:
        spawn("worker-" + a, [sys.executable, os.path.join(ROOT, "agents", "worker", "agent.py"),
                              "--nats", camp.get("nats", "127.0.0.1:4222"), "--name", a, "--campaign", cid,
                              "--mode", mode, "--txgen", "%s:9000" % ips[a],
                              "--target", scn["victim"]["ip"], "--duration", str(int(dur)),
                              "--url-weights", json.dumps(scn["attack"]["url_weights"])])
    time.sleep(2.0)
    cmd = [sys.executable, os.path.join(ROOT, "agents", "commander", "main.py"),
           "--nats", camp.get("nats", "127.0.0.1:4222"), "--campaign", cid,
           "--prompt", camp["prompt"], "--mode", mode, "--tick", str(camp.get("tick_s", 10)),
           "--duration", str(int(dur)), "--log", os.path.join(out, "commander.jsonl")]
    if camp.get("llm", "http") == "fake":
        cmd.append("--fake")
    spawn("commander", cmd)
    t_attack = time.time()

    # Run until the attack window closes; the agent loops end by themselves.
    while time.time() - t_attack < dur + 1.0:
        time.sleep(1)
    for a in agents:
        stop_attacker(ips[a])
    for name, (p, lf) in procs.items():
        try:
            p.wait(timeout=8)
        except subprocess.TimeoutExpired:
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
        lf.close()
    # Any worker may still hold a rate: stop every attacker twice to be sure.
    time.sleep(0.5)
    for a in agents:
        stop_attacker(ips[a])
    while time.time() - t0 < pre + dur + post:
        time.sleep(1)
    labrun.sh("LAB_NAME=%s RUN=%s python3 %s capture stop" % (labrun.LAB_NAME, run_id, os.path.join(HERE, "topology_ops.py")))
    counters.wait(timeout=60)

    calls, legal = 0, 0
    cl = os.path.join(out, "commander.jsonl")
    if os.path.exists(cl):
        for line in open(cl):
            try:
                r = json.loads(line)
            except ValueError:
                continue
            calls += 1
            legal += 1 if r.get("ok") else 0
    manifest = {
        "scenario": scn, "seed": seed, "shares": {}, "campaign_id": cid,
        "started_utc": started_utc,
        "ended_utc": datetime.datetime.utcnow().isoformat() + "Z",
        "params_sha": labrun.sh("sha256sum %s" % os.path.join(LAB, "topology", "params.json")).split()[0],
        "host": os.uname().nodename, "lab": labrun.LAB_NAME,
        "commander": {"calls": calls, "legal": legal, "legality": round(legal / calls, 4) if calls else None},
    }
    with open(os.path.join(out, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=1, sort_keys=True)
    print("commander calls=%d legal=%d" % (calls, legal))
    print("done -> %s" % out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
